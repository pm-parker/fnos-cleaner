# 飞牛空间清理（fnOS Cleaner）· MVP 产品方案（PRD v2.0）

> **定位**：面向飞牛 NAS 小白用户的原生 `.fpk` 安全空间清理与透明账单工具（Mole 仪器级视觉 + 飞牛原生安全边界）。  
> **分阶段交付**：
> - **V0.1（当前阶段）**：纯只读体检 `.fpk`，实机跑通系统盘对账、Docker 诊断、Btrfs 卷配额、休眠/阵列保护采集与 Mole 风格 WebUI，核验所有数字 100% 真实准确；
> - **V1.0（下一阶段）**：开放白名单安全清理写操作 + `statfs` 按盘实测回报。

---

## 1. 视觉与信息架构（Mole 仪器级四模块左导航）

- **布局**：左侧 `224px` 磨砂侧边栏 + 右侧沉浸式工作台（随模块切换柔和光晕），默认飞牛原生浅色主题，支持暗夜模式切换；全站零 Emoji + 内联 Lucide SVG。
- **侧边栏 4 模块 + 底部常驻水位卡**：
  1. **智能清理（首页）**：大号环形系统盘容量仪（只展示可验证真值，不设虚假“健康分”）+ 终端风 1:1 诚实扫描日志条 + 系统级可重建清理项（V0.1 只读预览）+ 空间大户与异常提醒卡（Docker 汇总入口、回收站跳转、已删未释放幽灵文件、旧位置/卸载残留）。
  2. **空间透视（纯只读）**：默认透视系统盘，支持 **矩形树图（Treemap）/ 排行列表** 双视图切换，账面 100% 闭合（`已用 + 系统预留 + 可用 = 总容量`）；切换存储空间 1/2 时直读 Btrfs 配额，绝不主动唤醒休眠硬盘；可挪动目录提供「在文件管理中打开」出口。
  3. **Docker 瘦身（独立工作台）**：与首页彻底解耦，专管构建缓存与悬空镜像、未使用镜像逐项勾选（无全选，标注重新下载风险）、运行中容器内部写入异常预警（>2 GB 高亮）与日志轮转体检。
  4. **存储守卫**：以红绿灯人话展示与安全清理直接相关的底层保护——阵列同步状态（`/proc/mdstat`）、硬盘休眠保护（只读缓存）、升级/安装锁、网盘挂载隔离白名单、网关零端口鉴权；原始设备码折叠进详情抽屉。
- **全局禁写横幅**：检测到 RAID 重建/校验或系统升级锁时，全站顶部常驻保护横幅并锁定全部清理动作；系统盘剩余 `< 5 GB` 时全站顶部浮出红色急救横幅。

---

## 2. 技术架构（V0.1 原生 FPK 零依赖实现）

- **运行形态**：原生 `.fpk`（`platform = all`，天然通吃 x86_64 与 arm64），基于飞牛 Debian 12 内置 `/usr/bin/python3`（3.11 标准库零外部依赖，内存占用 ~15 MB）。
- **网关与鉴权**：`ui/config` 配置 `"gatewaySocket": "app.sock"`、`"gatewayPrefix": "/app/fnos-cleaner"`、`"allUsers": false`；后端仅监听 `${TRIM_APPDEST}/app.sock` Unix Domain Socket，**不监听任何 TCP 端口**，通过飞牛 `trim_nginx` 网关复用管理员登录态。
- **权限**：`config/privilege` 声明 `"run-as": "root"`，用于读取 `/var/log/journal`、`tune2fs`、`/root`、`btrfs` 配额、`lsof`、`hdparm` 与 `/var/run/docker.sock`。
- **实机采集口径（100% 只读）**：
  - 系统盘：`os.statvfs('/')` + `tune2fs -l` 精确保留块 + `du -x -B1 --max-depth=1 /` + `journalctl --disk-usage` + `/var/cache/apt/archives` + `/vol*/appcenter-downloads`；
  - 幽灵句柄：`lsof +L1 -nP` 严格过滤 `/memfd:`、`/dev/shm`、`/run` 等内存文件系统，仅保留真实磁盘挂载点；
  - Docker：直连 `/var/run/docker.sock` HTTP API（`/info`、`/system/df`、`/containers/json?all=1&size=1`、`/images/json`）；
  - 存储空间：按本地文件系统白名单（`ext4`/`btrfs`/`xfs`）扫描 `/vol[0-9]*`，彻底跳过 `/fs` 与 `/vol02`（`fuse.rclone`/`cifs`/`nfs`）；Btrfs 卷直读 `btrfs filesystem usage -b` 与 `btrfs qgroup show --raw -r`；回收站统计加超时保护；
  - 保护状态：解析 `/proc/mdstat` 检测 `resync`/`recovery`，检查 `/var/lib/dpkg/lock-frontend` 锁状态，通过 `hdparm -C` 读取硬盘电源状态（仅在缓存/按需时）。
