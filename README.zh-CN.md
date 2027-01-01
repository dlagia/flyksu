# FlyKSU Guard & Diagnostics

[English](README.md) | [Bahasa Indonesia](README.id.md) | **简体中文**

专为 `aarch64` Android 设备（完整兼容 Linux `4.14` 内核）打造的纯 Rust（**零外部依赖 crate**）一体化 KernelSU 模块。

## 核心功能 (`flyksu`)

1. **`flyksu audit`** — 全面诊断 `/proc/mounts`、`SELinux`、SUSFS 状态、`/data/adb` 权限、环境变量、启动属性、`/proc/cmdline` 与 `kptr_restrict`，输出 0–100 评分与优化建议。
2. **`flyksu props check | sync [--apply]`** — 检查跨分区 fingerprint、型号/品牌/设备名/厂商、安全补丁日期与安全启动属性的一致性（默认仅预览，通过 `--apply` 显式调用 `resetprop -n` 同步）。
3. **`flyksu watch`** — 兼容 4.14 内核的轻量监控：`/proc/<pid>/mountinfo` 变更对比、`dmesg`/`logcat` `avc: denied` 解析，以及带 RAII 与信号保护的可选 `tracefs` 采集。
4. **`flyksu guard`** — 两阶段防卡米与 AVC 防护（`smart` 优先禁用新增或近期变更模块，若连续失败自动升级为 `all` 禁用非保护模块），支持一键 `guard recover` 恢复。
5. **`flyksu overlay`** — 统计各模块挂载目录与文件数量，检测多模块重叠文件冲突，支持单模块 `skip_mount` 开关与配置切换（`stealth`、`full` 或自定义）。
6. **`flyksu config` 与 `flyksu logs`** — 白名单校验的 `0600` 权限配置管理与有界日志查看，配套 6 标签页 KernelSU WebUI（支持 English / Bahasa Indonesia / 简体中文）。

## 安装方式

1. 从 [GitHub Releases](https://github.com/dlagia/flyksu/releases/latest) 下载 `flyksu-v1.1.3-arm64.zip`。
2. 在 KernelSU Manager 中刷入并重启。
3. 打开 FlyKSU WebUI 或点击模块 Action 按钮即可使用。

## 本地编译

```bash
chmod +x build.sh
./build.sh
```

编译产物位于 `dist/flyksu-v1.1.3-arm64.zip` 及 `.sha256` 校验文件。

## 开源协议

[GNU General Public License v3.0 or later](LICENSE)（`dlagia`）。
