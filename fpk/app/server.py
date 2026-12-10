#!/usr/bin/env python3
"""
fnOS Cleaner V1.0.0 (Safe Whitelist Cleaner + Read-Only Audit Backend)
Zero-dependency Python 3.11 stdlib service listening on Unix Domain Socket (app.sock).
"""

import glob
import http.client
import json
import os
import re
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import quote, urlparse

APP_VERSION = "1.0.0"
APP_MODE = "full"

SOCKET_PATH = os.environ.get("CLEANER_SOCKET", "/tmp/fnos-cleaner.sock")
GATEWAY_PREFIX = os.environ.get("CLEANER_PREFIX", "/app/fnos-cleaner").rstrip("/")
UI_DIR = os.environ.get("CLEANER_UI_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui"))
DATA_DIR = os.environ.get("CLEANER_DATA_DIR", "/tmp/fnos-cleaner-var")
DOCKER_SOCK = "/var/run/docker.sock"
JOURNAL_DROPIN_DIR = "/etc/systemd/journald.conf.d"
JOURNAL_DROPIN_FILE = os.path.join(JOURNAL_DROPIN_DIR, "zz-fnos-cleaner.conf")

DEFAULT_SETTINGS = {
    "warnRemainGB": 5,
    "journalMaxMB": 500,
    "protectSleep": True,
}

_audit_lock = threading.Lock()
_write_lock = threading.Lock()
_audit_cache = None


def run_cmd(cmd, timeout=15):
    try:
        res = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.returncode, res.stdout, res.stderr
    except Exception as e:
        return -1, "", str(e)


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_socket_path, timeout=15):
        super().__init__("localhost", timeout=timeout)
        self.unix_socket_path = unix_socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_socket_path)
        self.sock = sock


def docker_request(method, path, timeout=20):
    if not os.path.exists(DOCKER_SOCK):
        return 0, None
    try:
        conn = UnixHTTPConnection(DOCKER_SOCK, timeout=timeout)
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        conn.close()
        parsed = None
        if body.strip():
            try:
                parsed = json.loads(body)
            except Exception:
                parsed = {"raw": body[:300]}
        return resp.status, parsed
    except Exception as e:
        return -1, {"error": str(e)}


def docker_get(path, timeout=8):
    code, data = docker_request("GET", path, timeout=timeout)
    return data if code == 200 else None


def du_bytes(path, timeout=6, one_fs=False):
    if not os.path.exists(path):
        return 0
    cmd = ["du", "-s", "-B1"]
    if one_fs:
        cmd.append("-x")
    cmd.append(path)
    rc, out, _ = run_cmd(cmd, timeout=timeout)
    if rc == 0 and out.strip():
        try:
            return int(out.strip().split()[0])
        except ValueError:
            return 0
    return 0


def parse_human_bytes(val_str):
    s = val_str.strip()
    m = re.match(r"^([0-9.]+)\s*([KMGTPE]?i?B?)?$", s, re.I)
    if not m:
        return 0
    num = float(m.group(1))
    unit = (m.group(2) or "").upper()
    mult = {
        "": 1, "B": 1,
        "K": 1024, "KB": 1024, "KIB": 1024,
        "M": 1024**2, "MB": 1024**2, "MIB": 1024**2,
        "G": 1024**3, "GB": 1024**3, "GIB": 1024**3,
        "T": 1024**4, "TB": 1024**4, "TIB": 1024**4,
    }.get(unit, 1)
    return int(num * mult)


def map_path_to_disk_label(path):
    m = re.match(r"^/vol([1-9][0-9]*)(/|$)", path or "")
    if m:
        return f"存储空间 {m.group(1)}"
    return "系统盘"


def load_json_file(filename, default):
    fp = os.path.join(DATA_DIR, filename)
    if not os.path.isfile(fp):
        return default
    try:
        with open(fp, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json_file(filename, data):
    os.makedirs(DATA_DIR, exist_ok=True)
    fp = os.path.join(DATA_DIR, filename)
    tmp = fp + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, fp)


def load_settings():
    saved = load_json_file("settings.json", {})
    out = dict(DEFAULT_SETTINGS)
    if isinstance(saved, dict):
        for k in DEFAULT_SETTINGS:
            if k in saved:
                out[k] = saved[k]
    return out


def load_history():
    h = load_json_file("history.json", [])
    return h if isinstance(h, list) else []


def append_history(entry):
    h = load_history()
    h.insert(0, entry)
    save_json_file("history.json", h[:50])


def apply_journal_dropin(max_mb):
    os.makedirs(JOURNAL_DROPIN_DIR, exist_ok=True)
    content = (
        "# Managed by fnos-cleaner (removed automatically on uninstall)\n"
        "[Journal]\n"
        f"SystemMaxUse={int(max_mb)}M\n"
    )
    with open(JOURNAL_DROPIN_FILE, "w", encoding="utf-8") as f:
        f.write(content)
    run_cmd(["systemctl", "restart", "systemd-journald"], timeout=8)


def snapshot_avail_bytes(local_vols):
    snap = {"系统盘": os.statvfs("/").f_bavail * os.statvfs("/").f_frsize}
    for v in local_vols:
        mp = v["mount"]
        try:
            st = os.statvfs(mp)
            snap[map_path_to_disk_label(mp)] = st.f_bavail * st.f_frsize
        except OSError:
            pass
    return snap


def collect_guards():
    raid_resync = False
    md_arrays = []
    if os.path.exists("/proc/mdstat"):
        try:
            txt = open("/proc/mdstat", "r", encoding="utf-8", errors="replace").read()
            if any(k in txt for k in ("resync", "recovery", "reshape")):
                raid_resync = True
            for line in txt.splitlines():
                if line.startswith("md"):
                    md_arrays.append(line.strip())
        except Exception:
            pass

    dpkg_locked = False
    rc, out, _ = run_cmd(["fuser", "/var/lib/dpkg/lock-frontend"], timeout=3)
    if rc == 0 and out.strip():
        dpkg_locked = True

    isolated_mounts = []
    local_vols = []
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                dev, mp, fstype = parts[0], parts[1], parts[2]
                if fstype.startswith("fuse") or fstype in ("cifs", "nfs", "nfs4", "trimafs"):
                    isolated_mounts.append({"mount": mp, "fstype": fstype})
                elif fstype in ("btrfs", "ext4", "xfs") and re.match(r"^/vol[1-9][0-9]*$", mp):
                    if not any(v["mount"] == mp for v in local_vols):
                        local_vols.append({"dev": dev, "mount": mp, "fstype": fstype})
    except Exception:
        pass

    local_vols.sort(key=lambda x: int(re.sub(r"^/vol", "", x["mount"])))
    return {
        "raidResync": raid_resync,
        "mdArrays": md_arrays,
        "dpkgLocked": dpkg_locked,
        "isolatedMountsCount": len(isolated_mounts),
        "isolatedMounts": isolated_mounts[:15],
        "localVolsMeta": local_vols,
    }


def collect_system_disk(local_vols):
    st = os.statvfs("/")
    total = st.f_blocks * st.f_frsize
    free = st.f_bfree * st.f_frsize
    avail = st.f_bavail * st.f_frsize
    used = max(0, total - free)
    reserved = max(0, free - avail)

    rc, root_dev, _ = run_cmd(["findmnt", "-n", "-o", "SOURCE", "/"], timeout=3)
    root_dev = root_dev.strip()
    if root_dev.startswith("/dev/"):
        rc2, t_out, _ = run_cmd(["tune2fs", "-l", root_dev], timeout=3)
        if rc2 == 0:
            rb, bs = 0, 4096
            for line in t_out.splitlines():
                if line.startswith("Reserved block count:"):
                    rb = int(line.split(":")[1].strip())
                elif line.startswith("Block size:"):
                    bs = int(line.split(":")[1].strip())
            if rb > 0:
                reserved = rb * bs

    dir_sizes = {}
    rc, out, _ = run_cmd(["du", "-x", "-B1", "--max-depth=1", "/"], timeout=12)
    if rc == 0:
        for line in out.splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2:
                try:
                    dir_sizes[parts[1].strip()] = int(parts[0].strip())
                except ValueError:
                    pass

    os_bytes = dir_sizes.get("/usr", 0) + dir_sizes.get("/boot", 0) + dir_sizes.get("/etc", 0)
    home_bytes = dir_sizes.get("/home", 0) + dir_sizes.get("/root", 0)
    opt_bytes = dir_sizes.get("/opt", 0)
    var_tmp_bytes = dir_sizes.get("/var", 0) + dir_sizes.get("/tmp", 0)
    other_bytes = max(0, used - (os_bytes + home_bytes + opt_bytes + var_tmp_bytes))

    journal_bytes = 0
    rc, j_out, _ = run_cmd(["journalctl", "--disk-usage"], timeout=4)
    if rc == 0:
        m = re.search(r"take up\s+([0-9.]+\s*[KMGTPE]?i?B?)", j_out, re.I)
        if m:
            journal_bytes = parse_human_bytes(m.group(1))
    rotated_log_bytes = 0
    for root_d, _, files in os.walk("/var/log"):
        for fn in files:
            if fn.endswith(".gz") or re.search(r"\.\d+$", fn):
                fp = os.path.join(root_d, fn)
                if not os.path.islink(fp):
                    try:
                        rotated_log_bytes += os.path.getsize(fp)
                    except OSError:
                        pass

    apt_bytes = 0
    if os.path.isdir("/var/cache/apt/archives"):
        for fn in os.listdir("/var/cache/apt/archives"):
            fp = os.path.join("/var/cache/apt/archives", fn)
            if fn.endswith(".deb") and os.path.isfile(fp) and not os.path.islink(fp):
                try:
                    apt_bytes += os.path.getsize(fp)
                except OSError:
                    pass

    app_dl_split = {}
    for v in local_vols:
        dl_dir = os.path.join(v["mount"], "appcenter-downloads")
        b = du_bytes(dl_dir, timeout=4)
        if b > 0:
            app_dl_split[map_path_to_disk_label(v["mount"])] = b

    pkg_split = {}
    if apt_bytes > 0:
        pkg_split["系统盘"] = apt_bytes
    for k, b in app_dl_split.items():
        pkg_split[k] = pkg_split.get(k, 0) + b
    pkg_total = sum(pkg_split.values())
    pkg_disk_label = " / ".join(pkg_split.keys()) if pkg_split else "系统盘"

    sys_items = [
        {
            "id": "sys-log",
            "name": "系统旧日志",
            "desc": "已归档的系统运行日志，清理后自动续写",
            "disk": "系统盘",
            "sizeBytes": journal_bytes + rotated_log_bytes,
            "splitBytes": {"系统盘": journal_bytes + rotated_log_bytes},
            "path": "/var/log/journal 及 /var/log 下已轮转归档 (*.gz)",
            "rule": "仅收缩历史归档日志并清理已轮转压缩包，绝不触碰正在写入的活动日志句柄。",
        },
        {
            "id": "pkg-cache",
            "name": "安装包缓存",
            "desc": "系统更新与应用下载完成后留下的缓存包",
            "disk": pkg_disk_label,
            "sizeBytes": pkg_total,
            "splitBytes": pkg_split,
            "path": "/var/cache/apt/archives 与 /vol*/appcenter-downloads",
            "rule": "检测到系统更新或应用安装锁时自动跳过，禁止执行 apt autoremove。",
        },
    ]

    breakdown = [
        {
            "id": "os", "name": "系统本体与运行环境", "sizeBytes": os_bytes,
            "color": "#2B7AFB", "grad": "linear-gradient(135deg,#3B8BFF,#1D68E8)",
            "tag": "不可清理", "path": "/usr、/boot、/etc",
            "advice": "飞牛系统核心程序与硬件驱动，占系统盘一定比例属正常现象。",
            "canOpenFM": False,
        },
        {
            "id": "other", "name": "其他系统与应用文件", "sizeBytes": other_bytes,
            "color": "#60A5FA", "grad": "linear-gradient(135deg,#60A5FA,#3B82F6)",
            "tag": "只读", "path": "根分区其余系统基础目录",
            "advice": "系统正常运转所需数据，无需手动干预。",
            "canOpenFM": False,
        },
        {
            "id": "home", "name": "个人文件（存放在系统盘）", "sizeBytes": home_bytes,
            "color": "#6366F1", "grad": "linear-gradient(135deg,#818CF8,#4F46E5)",
            "tag": "建议挪走", "path": "/home 与 /root",
            "advice": "如存在手动备份或脚本数据，建议迁移至大容量存储空间。",
            "canOpenFM": True,
        },
        {
            "id": "res", "name": "系统预留空间", "sizeBytes": reserved,
            "color": "#64748B", "grad": "linear-gradient(135deg,#94A3B8,#64748B)",
            "tag": "不可清理", "path": f"{root_dev or '/'} ext4 安全预留块",
            "advice": "防止系统盘写满导致网页打不开、无法登录的救命缓冲。",
            "canOpenFM": False,
        },
        {
            "id": "tmp", "name": "系统临时与日志", "sizeBytes": var_tmp_bytes,
            "color": "#10B981", "grad": "linear-gradient(135deg,#34D399,#059669)",
            "tag": "部分可清", "path": "/var 与 /tmp",
            "advice": "旧日志与安装缓存可在「智能清理」安全释放；/tmp 含活跃服务目录，不暴力清空。",
            "canOpenFM": False,
        },
        {
            "id": "opt", "name": "第三方程序直装", "sizeBytes": opt_bytes,
            "color": "#0EA5E9", "grad": "linear-gradient(135deg,#38BDF8,#0284C7)",
            "tag": "只读", "path": "/opt",
            "advice": "部分第三方运行环境或服务直接安装在系统盘，如需释放请通过对应应用卸载。",
            "canOpenFM": True,
        },
    ]
    breakdown.sort(key=lambda x: x["sizeBytes"], reverse=True)

    return {
        "device": root_dev,
        "totalBytes": total,
        "usedBytes": used,
        "availBytes": avail,
        "reservedBytes": reserved,
        "items": sys_items,
        "breakdown": breakdown,
    }


def collect_ghost_files():
    ghosts = []
    rc, out, _ = run_cmd(["lsof", "+L1", "-nP"], timeout=6)
    if rc != 0:
        return ghosts
    seen = set()
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        cmd_name, pid, dev, size_s = parts[0], parts[1], parts[5], parts[6]
        name = " ".join(parts[8:])
        if any(name.startswith(p) for p in ("/memfd:", "/dev/", "/run/", "/proc/", "/sys/", "anon_inode")):
            continue
        if dev.startswith("0,"):
            continue
        try:
            size_b = int(size_s)
        except ValueError:
            continue
        if size_b < 10 * 1024 * 1024:
            continue
        key = (pid, name)
        if key in seen:
            continue
        seen.add(key)
        ghosts.append({
            "proc": f"{cmd_name} (PID {pid})",
            "sizeBytes": size_b,
            "disk": map_path_to_disk_label(name),
            "path": name,
            "advice": "该文件已被删除，但进程仍占着句柄导致空间未释放。重启对应服务或容器即可立刻拿回空间。",
        })
    ghosts.sort(key=lambda x: x["sizeBytes"], reverse=True)
    return ghosts[:10]


def collect_docker():
    info = docker_get("/info", timeout=4)
    if not info:
        return {"available": False}
    root_dir = info.get("DockerRootDir", "/var/lib/docker")
    disk_label = map_path_to_disk_label(root_dir)
    df = docker_get("/system/df", timeout=10) or {}
    containers_raw = docker_get("/containers/json?all=1&size=1", timeout=10) or []

    used_image_ids = set()
    containers = []
    writable_total = 0
    for c in containers_raw:
        cid = c.get("Id", "")
        names = c.get("Names") or []
        cname = names[0].lstrip("/") if names else cid[:12]
        img_id = c.get("ImageID", "")
        if img_id:
            used_image_ids.add(img_id)
        rw = int(c.get("SizeRw") or 0)
        writable_total += rw
        state_s = "运行中" if c.get("State") == "running" else "已停止"

        log_bytes = 0
        log_rotated = False
        insp = docker_get(f"/containers/{cid}/json", timeout=3)
        if insp:
            lc = (insp.get("HostConfig") or {}).get("LogConfig") or {}
            cfg = lc.get("Config") or {}
            if lc.get("Type") == "local" or ("max-size" in cfg):
                log_rotated = True
            lp = insp.get("LogPath") or ""
            if lp and os.path.exists(lp):
                for f in glob.glob(lp + "*"):
                    try:
                        log_bytes += os.path.getsize(f)
                    except OSError:
                        pass

        warn = rw >= 2 * 1024**3
        containers.append({
            "name": cname,
            "writableBytes": rw,
            "logBytes": log_bytes,
            "logRotated": log_rotated,
            "status": state_s,
            "warn": warn,
            "advice": (
                "该容器内部写入体积异常偏大，通常是未将下载/缓存目录挂载到外部存储空间，请检查容器卷挂载配置，切勿直接删除容器以免丢数据。"
                if warn else
                ("运行正常，日志轮转已开启。" if log_rotated else "建议在 Docker Compose 中为该容器配置日志大小上限。")
            ),
        })
    containers.sort(key=lambda x: x["writableBytes"], reverse=True)

    images_df = df.get("Images") or []
    images_total = 0
    dangling_bytes = 0
    unused_images = []
    for img in images_df:
        sz = int(img.get("Size") or 0)
        shared = int(img.get("SharedSize") or 0)
        unique_sz = max(0, sz - shared) if shared >= 0 else sz
        images_total += unique_sz
        iid = img.get("Id", "")
        tags = img.get("RepoTags") or []
        cnt = int(img.get("Containers") or 0)
        if cnt <= 0 and iid not in used_image_ids:
            if not tags or tags == ["<none>:<none>"]:
                dangling_bytes += unique_sz
            else:
                unused_images.append({
                    "id": iid,
                    "shortId": iid.replace("sha256:", "")[:12],
                    "name": tags[0],
                    "sizeBytes": unique_sz if unique_sz > 0 else sz,
                })
    unused_images.sort(key=lambda x: x["sizeBytes"], reverse=True)

    bc_list = df.get("BuildCache") or []
    bc_bytes = sum(int(b.get("Size") or 0) for b in bc_list if not b.get("InUse"))
    vols_list = df.get("Volumes") or []
    vols_bytes = sum(int((v.get("UsageData") or {}).get("Size") or 0) for v in vols_list if (v.get("UsageData") or {}).get("Size", -1) >= 0)

    total_docker_bytes = images_total + writable_total + bc_bytes + vols_bytes
    return {
        "available": True,
        "rootDir": root_dir,
        "disk": disk_label,
        "totalBytes": total_docker_bytes,
        "imagesTotalBytes": images_total,
        "imagesCount": len(images_df),
        "unusedImagesTotalBytes": sum(x["sizeBytes"] for x in unused_images),
        "unusedImages": unused_images[:40],
        "unusedImagesCount": len(unused_images),
        "cacheBytes": bc_bytes + dangling_bytes,
        "cacheItemsCount": len(bc_list),
        "writableTotalBytes": writable_total,
        "warnContainersCount": sum(1 for c in containers if c["warn"]),
        "containers": containers[:25],
        "volumesTotalBytes": vols_bytes,
        "volumesCount": len(vols_list),
    }


def collect_volumes(local_vols_meta, docker_root_dir):
    vols = []
    trash_total = 0
    old_residues = []

    for v in local_vols_meta:
        mp = v["mount"]
        fstype = v["fstype"]
        label = map_path_to_disk_label(mp)
        st = os.statvfs(mp)
        total = st.f_blocks * st.f_frsize
        free = st.f_bfree * st.f_frsize
        used = max(0, total - free)

        meta_bytes = 0
        snapshot_bytes = 0
        folders = []

        if fstype == "btrfs":
            rc, u_out, _ = run_cmd(["btrfs", "filesystem", "usage", "-b", mp], timeout=5)
            if rc == 0:
                for line in u_out.splitlines():
                    if line.strip().startswith("Metadata,"):
                        m = re.search(r"Used:(\d+)", line)
                        if m:
                            meta_bytes = int(m.group(1))
            rc, q_out, _ = run_cmd(["btrfs", "qgroup", "show", "--raw", "-r", mp], timeout=5)
            if rc == 0:
                for line in q_out.splitlines()[2:]:
                    parts = line.split()
                    if len(parts) >= 5:
                        excl, path_name = int(parts[2]), parts[-1]
                        if path_name.startswith("@snapshot"):
                            snapshot_bytes += excl
                        elif excl > 1024 * 1024:
                            disp = "系统与应用共享层" if path_name == "<toplevel>" else f"用户目录 ({path_name})"
                            folders.append({
                                "name": disp,
                                "sizeBytes": excl,
                                "pct": round((excl / used) * 100, 2) if used > 0 else 0,
                                "path": mp if path_name == "<toplevel>" else os.path.join(mp, path_name),
                                "desc": "直接读取 Btrfs 卷配额，零磁盘扫描负载",
                            })

        vol_trash = 0
        for td in glob.glob(os.path.join(mp, "[0-9]*", ".@#local", "trash")):
            vol_trash += du_bytes(td, timeout=5)
        trash_total += vol_trash

        if meta_bytes > 0:
            folders.append({
                "name": "文件系统元数据",
                "sizeBytes": meta_bytes,
                "pct": round((meta_bytes / used) * 100, 2) if used > 0 else 0,
                "path": f"{mp} ({fstype} 元数据)",
                "desc": "用于维护存储卷文件索引与数据校验",
            })
        if vol_trash > 0:
            folders.append({
                "name": "回收站",
                "sizeBytes": vol_trash,
                "pct": round((vol_trash / used) * 100, 2) if used > 0 else 0,
                "path": f"{mp}/*/.@#local/trash",
                "desc": "已删除但尚未彻底清空的文件",
            })
        folders.sort(key=lambda x: x["sizeBytes"], reverse=True)

        cand_docker = os.path.join(mp, "docker")
        if os.path.isdir(cand_docker) and os.path.realpath(cand_docker) != os.path.realpath(docker_root_dir or ""):
            db = du_bytes(cand_docker, timeout=6)
            if db > 10 * 1024 * 1024:
                old_residues.append({
                    "name": f"旧位置 Docker 目录 ({label})",
                    "sizeBytes": db,
                    "disk": label,
                    "path": cand_docker,
                    "desc": f"当前 Docker 存储位置已在 {map_path_to_disk_label(docker_root_dir)}，此为迁移前残留目录，确认无依赖后可手动清理。",
                })

        vols.append({
            "id": mp.lstrip("/"),
            "name": label,
            "mount": mp,
            "fstype": fstype,
            "totalBytes": total,
            "usedBytes": used,
            "availBytes": st.f_bavail * st.f_frsize,
            "metaBytes": meta_bytes,
            "snapshotBytes": snapshot_bytes,
            "trashBytes": vol_trash,
            "folders": folders,
        })

    for rb in glob.glob("/var/apps/.appstore-upgrade-rollback-*"):
        b = du_bytes(rb, timeout=3)
        if b > 0:
            old_residues.append({
                "name": "应用升级回滚残留",
                "sizeBytes": b,
                "disk": "系统盘",
                "path": rb,
                "desc": "应用升级过程中遗留的临时目录，仅只读展示。",
            })

    return vols, trash_total, old_residues


def run_full_audit():
    t0 = time.time()
    guards = collect_guards()
    sys_disk = collect_system_disk(guards["localVolsMeta"])
    ghosts = collect_ghost_files()
    docker_info = collect_docker()
    vols, trash_total, residues = collect_volumes(
        guards["localVolsMeta"],
        docker_info.get("rootDir", "") if docker_info.get("available") else "",
    )
    elapsed_ms = int((time.time() - t0) * 1000)
    return {
        "version": APP_VERSION,
        "mode": APP_MODE,
        "hostname": socket.gethostname(),
        "scannedAt": time.strftime("%Y-%m-%d %H:%M:%S"),
        "elapsedMs": elapsed_ms,
        "settings": load_settings(),
        "guards": {
            "raidResync": guards["raidResync"],
            "mdArrays": guards["mdArrays"],
            "dpkgLocked": guards["dpkgLocked"],
            "isolatedMountsCount": guards["isolatedMountsCount"],
            "isolatedMounts": guards["isolatedMounts"],
        },
        "systemDisk": sys_disk,
        "ghostFiles": ghosts,
        "docker": docker_info,
        "volumes": vols,
        "trashTotalBytes": trash_total,
        "oldResidues": residues,
    }


def get_audit(force=False):
    global _audit_cache
    with _audit_lock:
        if _audit_cache is None or force:
            _audit_cache = run_full_audit()
        else:
            _audit_cache["settings"] = load_settings()
        return _audit_cache


def safe_clean_dir_files(dir_path):
    """Remove regular non-symlink old files (>10min) inside a whitelisted cache directory."""
    if not os.path.isdir(dir_path) or os.path.islink(dir_path):
        return 0
    removed = 0
    now = time.time()
    for root_d, dirs, files in os.walk(dir_path, followlinks=False):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root_d, d))]
        for fn in files:
            if fn.endswith((".part", ".tmp", ".downloading", ".lock")):
                continue
            fp = os.path.join(root_d, fn)
            if os.path.islink(fp) or not os.path.isfile(fp):
                continue
            try:
                st = os.lstat(fp)
                if now - st.st_mtime < 600:
                    continue
            except OSError:
                continue
            rc, out, _ = run_cmd(["fuser", fp], timeout=2)
            if rc == 0 and out.strip():
                continue
            try:
                os.unlink(fp)
                removed += st.st_size
            except OSError:
                pass
    return removed


def execute_sys_clean(ids):
    allowed = {"sys-log", "pkg-cache"}
    target_ids = [i for i in (ids or []) if i in allowed]
    if not target_ids:
        return 400, {"error": "未选择有效的白名单清理项"}

    with _write_lock:
        guards = collect_guards()
        if guards["raidResync"]:
            return 409, {"error": "存储阵列正在重建校验中，已全局锁定清理操作"}
        if guards["dpkgLocked"] and "pkg-cache" in target_ids:
            return 409, {"error": "检测到系统正在更新或安装应用，已暂停安装包缓存清理"}

        before_audit = get_audit(force=False)
        est_by_disk = {}
        item_names = []
        for it in before_audit["systemDisk"]["items"]:
            if it["id"] in target_ids:
                item_names.append(it["name"])
                for d_label, b in (it.get("splitBytes") or {}).items():
                    if b > 0:
                        est_by_disk[d_label] = est_by_disk.get(d_label, 0) + b

        before_avail = snapshot_avail_bytes(guards["localVolsMeta"])
        details = []

        if "sys-log" in target_ids:
            run_cmd(["journalctl", "--rotate"], timeout=8)
            run_cmd(["journalctl", "--vacuum-size=32M"], timeout=12)
            gz_removed = 0
            for root_d, _, files in os.walk("/var/log"):
                for fn in files:
                    if fn.endswith(".gz") or re.search(r"\.\d+$", fn):
                        fp = os.path.join(root_d, fn)
                        if os.path.isfile(fp) and not os.path.islink(fp):
                            try:
                                sz = os.path.getsize(fp)
                                os.unlink(fp)
                                gz_removed += sz
                            except OSError:
                                pass
            details.append(f"已收缩系统旧日志（归档清理 {gz_removed} B）")

        if "pkg-cache" in target_ids:
            run_cmd(["apt-get", "clean"], timeout=15)
            for v in guards["localVolsMeta"]:
                dl_dir = os.path.join(v["mount"], "appcenter-downloads")
                if os.path.isdir(dl_dir):
                    safe_clean_dir_files(dl_dir)
            details.append("已清理系统与应用安装包缓存")

        os.sync()
        time.sleep(2)
        after_avail = snapshot_avail_bytes(guards["localVolsMeta"])

        actual_by_disk = {}
        for d_label in set(list(est_by_disk.keys()) + ["系统盘"]):
            if d_label in before_avail and d_label in after_avail:
                diff = max(0, after_avail[d_label] - before_avail[d_label])
                if d_label in est_by_disk or diff > 0:
                    actual_by_disk[d_label] = diff

        est_total = sum(est_by_disk.values())
        act_total = sum(actual_by_disk.values())
        note = "已通过 statfs 核验真实释放量"
        if est_total > 20 * 1024 * 1024 and abs(act_total - est_total) / est_total > 0.2:
            note = "实测与预估存在差异（可能因后台进程同时写入或 Btrfs 事务异步回收）"

        record = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "scope": "智能清理",
            "items": "、".join(item_names),
            "estimatedByDisk": est_by_disk,
            "actualByDisk": actual_by_disk,
            "note": note,
        }
        append_history(record)
        new_audit = get_audit(force=True)
        return 200, {"ok": True, "record": record, "details": details, "audit": new_audit}


def execute_docker_clean(clean_cache, image_ids):
    if not clean_cache and not image_ids:
        return 400, {"error": "未选择任何 Docker 清理项"}

    with _write_lock:
        guards = collect_guards()
        if guards["raidResync"]:
            return 409, {"error": "存储阵列正在重建校验中，已全局锁定清理操作"}

        before_audit = get_audit(force=False)
        dk = before_audit.get("docker") or {}
        if not dk.get("available"):
            return 400, {"error": "Docker 服务未运行"}

        disk_label = dk["disk"]
        before_avail = snapshot_avail_bytes(guards["localVolsMeta"])
        est_bytes = 0
        names = []
        reclaimed_api = 0
        deleted_imgs = 0

        if clean_cache:
            est_bytes += int(dk.get("cacheBytes") or 0)
            names.append("构建缓存与悬空镜像")
            _, r1 = docker_request("POST", "/build/prune", timeout=60)
            if isinstance(r1, dict):
                reclaimed_api += int(r1.get("SpaceReclaimed") or 0)
            f_param = quote('{"dangling":["true"]}')
            _, r2 = docker_request("POST", f"/images/prune?filters={f_param}", timeout=60)
            if isinstance(r2, dict):
                reclaimed_api += int(r2.get("SpaceReclaimed") or 0)

        # Only allow deleting images verified as unused in current audit
        valid_unused = {img["id"]: img for img in (dk.get("unusedImages") or [])}
        for iid in (image_ids or []):
            if iid in valid_unused:
                est_bytes += int(valid_unused[iid]["sizeBytes"] or 0)
                code, _ = docker_request("DELETE", f"/images/{quote(iid, safe='')}", timeout=30)
                if code in (200, 204):
                    deleted_imgs += 1
        if deleted_imgs > 0:
            names.append(f"未用镜像 ×{deleted_imgs}")

        os.sync()
        time.sleep(2)
        after_avail = snapshot_avail_bytes(guards["localVolsMeta"])
        statfs_diff = max(0, after_avail.get(disk_label, 0) - before_avail.get(disk_label, 0))
        actual_bytes = statfs_diff if statfs_diff > 0 else reclaimed_api

        note = "已通过 statfs 与 Docker API 核验释放量"
        if est_bytes > 50 * 1024 * 1024 and abs(actual_bytes - est_bytes) / est_bytes > 0.25:
            note = "实测与预估有差异（可能因镜像共享层或 Btrfs 异步空间回收）"

        record = {
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "scope": "Docker 瘦身",
            "items": "、".join(names) or "Docker 清理",
            "estimatedByDisk": {disk_label: est_bytes},
            "actualByDisk": {disk_label: actual_bytes},
            "note": note,
        }
        append_history(record)
        new_audit = get_audit(force=True)
        return 200, {"ok": True, "record": record, "audit": new_audit}


class CleanerHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] {fmt % args}\n")

    def _norm_path(self):
        path = urlparse(self.path).path
        if GATEWAY_PREFIX and path.startswith(GATEWAY_PREFIX):
            path = path[len(GATEWAY_PREFIX):] or "/"
        return path

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > 65536:
            raise ValueError("Payload too large")
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return json.loads(raw) if raw.strip() else {}

    def _send_json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, filepath, ctype):
        if not os.path.isfile(filepath):
            self._send_json(404, {"error": "not found"})
            return
        with open(filepath, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self._norm_path()
        if path == "/api/health":
            self._send_json(200, {"ok": True, "version": APP_VERSION, "mode": APP_MODE})
        elif path == "/api/audit":
            self._send_json(200, get_audit(force=False))
        elif path == "/api/history":
            self._send_json(200, {"history": load_history()})
        elif path == "/api/settings":
            self._send_json(200, {"settings": load_settings()})
        elif path in ("/", "/index.html"):
            self._send_file(os.path.join(UI_DIR, "index.html"), "text/html; charset=utf-8")
        else:
            self._send_json(404, {"error": "not found", "path": path})

    def do_POST(self):
        path = self._norm_path()
        if path in ("/api/clean", "/api/clean-docker", "/api/settings"):
            if self.headers.get("X-Requested-With") != "fnos-cleaner":
                self._send_json(403, {"error": "缺少安全请求头，拒绝写操作"})
                return
        try:
            body = self._read_json_body()
        except Exception as e:
            self._send_json(400, {"error": f"无效请求: {e}"})
            return

        if path == "/api/scan":
            self._send_json(200, get_audit(force=True))
        elif path == "/api/clean":
            code, res = execute_sys_clean(body.get("ids"))
            self._send_json(code, res)
        elif path == "/api/clean-docker":
            code, res = execute_docker_clean(bool(body.get("cleanCache")), body.get("imageIds") or [])
            self._send_json(code, res)
        elif path == "/api/settings":
            cur = load_settings()
            if body.get("warnRemainGB") in (3, 5, 10):
                cur["warnRemainGB"] = int(body["warnRemainGB"])
            if body.get("journalMaxMB") in (200, 500, 1024):
                new_max = int(body["journalMaxMB"])
                if new_max != cur["journalMaxMB"] or not os.path.exists(JOURNAL_DROPIN_FILE):
                    apply_journal_dropin(new_max)
                cur["journalMaxMB"] = new_max
            if isinstance(body.get("protectSleep"), bool):
                cur["protectSleep"] = body["protectSleep"]
            save_json_file("settings.json", cur)
            self._send_json(200, {"ok": True, "settings": cur})
        else:
            self._send_json(404, {"error": "unknown endpoint"})


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(SOCKET_PATH) or ".", exist_ok=True)
    if os.path.exists(SOCKET_PATH):
        os.unlink(SOCKET_PATH)

    server = ThreadingUnixHTTPServer(SOCKET_PATH, CleanerHandler)
    try:
        import grp
        gid = grp.getgrnam("www-data").gr_gid
        os.chown(SOCKET_PATH, 0, gid)
        os.chmod(SOCKET_PATH, 0o660)
    except Exception:
        os.chmod(SOCKET_PATH, 0o666)

    def handle_sig(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    sys.stderr.write(f"fnos-cleaner {APP_VERSION} ({APP_MODE}) listening on {SOCKET_PATH}\n")
    sys.stderr.flush()
    try:
        server.serve_forever()
    finally:
        server.server_close()
        if os.path.exists(SOCKET_PATH):
            try:
                os.unlink(SOCKET_PATH)
            except OSError:
                pass


if __name__ == "__main__":
    main()
