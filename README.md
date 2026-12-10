# 飞牛空间清理（fnOS Cleaner）

面向飞牛 NAS（fnOS）用户的原生 `.fpk` 安全空间清理与透明账单工具，采用 Mole 仪器级视觉设计，零外部依赖（基于飞牛 Debian 12 内置 Python 3.11 标准库，`platform = all` 通吃 x86 / ARM）。

## 核心特性（V1.0.0）

- **智能清理**：环形系统盘容量仪 + 4 项白名单安全清理（系统旧日志、安装包缓存、Docker 构建缓存与悬空镜像、逐项确认的未用 Docker 镜像），清理后延迟 2 秒通过 `statfs` 按盘回报真实释放量。
- **空间透视**：系统盘交互式矩形树图（Treemap）与排行列表切换，账面 100% 闭合（已用 + 系统预留 + 可用 = 总容量）；存储空间直读 Btrfs `qgroup` 配额，零扫描负载、不唤醒休眠硬盘。
- **Docker 瘦身**：直连 `/var/run/docker.sock` API，精准扣除镜像共享层（`Size - SharedSize`），置顶预警内部写入异常偏大的运行中容器；绝不碰数据卷与已停容器。
- **存储守卫与安全边界**：
  - 走飞牛原生 `trim_nginx` + Unix Socket（`app.sock`），零独立 TCP 端口，仅管理员可见（`allUsers: false`）；
  - 写操作强制校验 `X-Requested-With`（防 CSRF）、白名单动作 ID（绝不接前端路径）、`/proc/mdstat` 阵列重建锁与 `dpkg` 升级锁；
  - 自动隔离 `/fs` 与 `/vol02` 远程网盘挂载；卸载时 `cmd/uninstall_init` 自动回收自建 `journald` drop-in 配置。

## 目录结构

```text
fnos-cleaner/
├── docs/PRD-V1.0-MVP.md        # 产品方案文档（V2）
├── demo/fnos-cleaner-demo.html # 可独立打开的交互原型
└── fpk/                        # 原生 FPK 打包源码
    ├── manifest
    ├── ICON.PNG / ICON_256.PNG
    ├── config/                 # privilege (run-as: root) & resource
    ├── cmd/                    # main & 生命周期/卸载回收脚本
    └── app/
        ├── server.py           # 零依赖后端服务（只读采集 + 白名单清理）
        └── ui/                 # 飞牛网关入口配置与前端界面
```

## 构建与安装

```bash
# 本地调试打包（免签名）
mkdir -p dist && cd dist
fnpack build --nosign --directory ../fpk

# 正式发布打包（需先通过 fnpack cert import 导入开发者证书）
fnpack build --directory ../fpk
```

在飞牛 NAS 应用中心点击「手动安装」上传 `fnos-cleaner.fpk`，或通过 SSH 安装：

```bash
sudo appcenter-cli install-fpk fnos-cleaner.fpk -v 1
sudo appcenter-cli start fnos-cleaner
```
