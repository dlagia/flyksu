# FlyKSU Guard & Diagnostics

[English](README.md) | [Bahasa Indonesia](README.id.md) | **简体中文**

专为 `aarch64` Android 设备打造的纯 Rust（**零外部依赖 crate**）一体化 KernelSU 模块，完整兼容无 eBPF CO-RE/BTF 的 Linux `4.14` 内核。

- 零 `/system` 挂载痕迹（启用 `skip_mount`）。
- 单一精简 Android bionic 可执行文件（仅依赖系统 `libc.so` 与 `libdl.so`）。
- 私有状态目录 `/data/adb/flyksu` 严格 `0700` 权限，所有配置/状态/日志均 `0600`。
- 内置 6 标签页 KernelSU WebUI，支持 **EN / ID / 中文** 实时切换。

---

## 环境要求

- Root 管理器：**KernelSU**（推荐）、KernelSU-Next、APatch 或 Magisk v20.4+
- 架构：**`arm64-v8a` (`aarch64`)**
- 内核：**Linux 4.14+**（Android 9+）

---

## 安装、升级与卸载

### 首次安装
1. 从 [GitHub Releases](https://github.com/dlagia/flyksu/releases/latest) 下载 `flyksu-v1.3.1-arm64.zip`。
2. 在 KernelSU Manager 中刷入压缩包。
3. 重启一次。

### 覆盖升级
- **无需卸载旧版本。** 直接在 KernelSU Manager 点击 **更新** 或刷入新版本覆盖安装，然后重启一次即可。
- `/data/adb/flyksu/` 中的配置与状态会自动保留。

### 卸载
- 在 KernelSU Manager 卸载模块时，`uninstall.sh` 会自动清理 `/data/adb/flyksu/`。

---

## 快速上手（推荐日常配置）

1. 打开 **KernelSU Manager -> 模块 -> FlyKSU -> WebUI**（或点击模块 **Action** 按钮查看快速报告）。
2. 在右上角下拉框切换语言（`EN`、`ID`、`中文`）。
3. 进入 **设置** 页：
   - 将 **开机自动同步属性** 设为 `开启`（开机自动修复高危属性泄漏，不改动原厂 OEM 属性）。
   - 将 **开机自动内核加固** 设为 `开启`（自动应用 `dmesg_restrict=1`、`kptr_restrict=2`、`/data/adb 0700`）。
   - 按需在 **受保护模块** 填写关键模块 ID（逗号分隔，如 `flyksu,rezygisk`；`flyksu` 始终受保护）。
   - 点击 **保存**。
4. 进入 **属性** 页 -> 点击 **立即同步**（立即修复高危泄漏项）。
5. 进入 **检测** 页 -> 点击 **一键加固** -> 查看评分与检测项。

---

## WebUI 使用说明（6 标签页）

> **说明：** 右上角 **刷新** 按钮仅用于重新扫描当前页面数据，**不会**重启手机。

| 标签页 | 功能说明 | 常用按钮 |
| --- | --- | --- |
| **检测** | 系统状态综合评分（0–100，A–F 级）：SUSFS、`/proc/mounts`、SELinux、虚拟 `su`、`/data/adb`、环境变量、核心安全属性、Recovery/调试指纹泄漏、`adbd`、`/proc/cmdline`、`kptr_restrict`、`dmesg_restrict`、活跃 `tracefs`、`/data/local/tmp`。 | **一键加固**（立即执行安全加固）、**复制 JSON**（复制检测报告）。 |
| **属性** | 检查跨分区属性（`system`、`vendor`、`product`、`odm`、`bootimage`）与安全标志，明确区分 `高`（真实泄漏）与 `提示`（原厂 OEM 差异）。 | **预览**（重新扫描）、**立即同步**（仅通过 `resetprop -n` 修复 `高` 项并自动刷新列表）。 |
| **监控** | 兼容 4.14 内核的轻量快照：`/proc/self/mountinfo`、`dmesg`/`logcat` 中的 `avc: denied` 汇总，以及可用 `tracefs` 跟踪点。 | **立即快照**（采集当前状态并记录至 `watch.jsonl`）。 |
| **防护** | 查看开机失败计数、救砖阶段、受保护模块、救砖已禁用列表以及每周期 `增量` / `累计` AVC 与阈值。 | **重置计数**（清零启动与阶段计数）、**恢复模块**（一键恢复被救砖禁用的模块）。 |
| **挂载** | 扫描所有已安装 KSU 模块的挂载分区、文件数以及活跃模块间的文件重叠冲突。 | **跳过挂载 / 启用挂载**（单模块开关）、**极简配置**（跳过所有覆盖挂载）、**完整配置**（启用所有覆盖挂载）。挂载变更需重启生效。 |
| **设置** | 严格白名单校验编辑 `flyksu.conf` 与 `guard.conf`，并查看近期日志。 | **保存**、**防护日志**、**监控日志**。 |

---

## 防卡米与 AVC 防护机制

1. `post-fs-data.sh` 调用 `flyksu guard boot-start` 递增 `boot_count`。
2. 系统启动完成后（`sys.boot_completed=1`），`boot-completed.sh` 调用 `flyksu guard boot-ok` 清零 `boot_count` 与 `consecutive_rescues`，并保存健康模块快照（`last_good_modules.state`）。
3. 若连续未完成启动次数超过 `max_boot_failures`（默认 `3`）：
   - **第一阶段 (`smart`)**：仅禁用自上次正常开机后新增或修改的模块。
   - **第二阶段 (`all-escalated`)**：若仍无法完成开机，自动升级为禁用所有非保护模块，确保系统顺利启动。
   - 所有被禁用模块均记录在 `rescue_disabled.list`，可通过 WebUI **恢复模块** 或 `flyksu guard recover` 一键恢复。
4. `service.sh` 以单实例后台循环检测每周期新增 **AVC 增量**（`avc_delta`），避免长时间运行累计误报。

---

## CLI 命令参考

可执行文件路径：`/data/adb/modules/flyksu/bin/flyksu`（需通过 `su -c` 以 root 权限运行）。

```bash
# 全局参数（置于子命令前）：
#   --json                 输出结构化 JSON
#   --dry-run              仅预览，不修改文件或属性
#   --state-dir <路径>     默认：/data/adb/flyksu
#   --modules-dir <路径>   默认：/data/adb/modules

flyksu status
flyksu audit
flyksu props check
flyksu props sync                     # 预览（仅 HIGH 项）
flyksu props sync --apply             # 安全同步（仅 HIGH 项）
flyksu props sync --apply --all       # 同步 HIGH + OEM INFO 差异
flyksu harden                         # 预览内核加固
flyksu harden --apply                 # 应用 dmesg_restrict=1、kptr_restrict=2、/data/adb 0700
flyksu watch --once
flyksu watch --duration 10 --interval 2 [--pid <pid>] [--enable-tracefs]
flyksu guard status
flyksu guard reset
flyksu guard recover
flyksu guard avc-check
flyksu overlay list
flyksu overlay toggle <模块ID> --skip-mount | --mount
flyksu overlay profile list
flyksu overlay profile save <配置名>
flyksu overlay profile apply <stealth|full|配置名>
flyksu config get
flyksu config set <键> <值>
flyksu logs --source guard|watch --tail 50
```

---

## 配置文件说明（`/data/adb/flyksu/`）

| 文件 | 配置项 | 默认值 | 有效值 | 说明 |
| --- | --- | --- | --- | --- |
| `flyksu.conf` | `auto_props_sync` | `false` | `true` / `false` | 在 `post-fs-data` 与 `boot-completed` 自动执行安全 `props sync --apply`。 |
| `flyksu.conf` | `auto_kernel_harden` | `false` | `true` / `false` | 在 `post-fs-data` 与 `boot-completed` 自动执行 `harden --apply`。 |
| `flyksu.conf` | `service_avc_interval` | `120` | `30..86400`（秒） | 后台 `guard avc-check` 检测间隔。 |
| `guard.conf` | `max_boot_failures` | `3` | `1..10` | 触发救砖前允许的连续启动失败次数。 |
| `guard.conf` | `rescue_mode` | `smart` | `smart` / `all` | `smart` 优先禁用新增/变更模块（第二阶段自动升级为 `all`）。 |
| `guard.conf` | `avc_threshold` | `60` | `5..10000` | 单周期内触发 AVC 激增告警的增量阈值。 |
| `guard.conf` | `auto_disable_on_avc` | `false` | `true` / `false` | AVC 激增时是否自动禁用新增/变更模块（默认关闭）。 |
| `guard.conf` | `protected_modules` | `flyksu` | 逗号分隔模块 ID | 救砖时永不禁用的模块列表（始终包含 `flyksu`）。 |
| `props.conf` | `<属性名>` | *（空）* | `属性名=值` | `props sync --apply` 时生效的可选自定义属性覆盖。 |

---

## 常见问题（FAQ）

**升级时需要先卸载旧版本吗？**
不需要。直接在 KernelSU Manager 点击 **更新** 或覆盖刷入新 zip，然后重启即可，配置不会丢失。

**“刷新”按钮会重启手机吗？**
不会，它只会重新扫描并更新当前打开的标签页数据。

**为什么部分原厂属性（如小米 `missi` 或 Android 12 vendor）显示为 `提示`？**
许多原厂 ROM 本身在不同分区存在合理差异。默认 **立即同步** 仅修复 `高` 风险泄漏（如 `twrp`/`eng`/`test-keys` 指纹或不安全启动标志），不会破坏原厂系统行为。

**为什么开启 SUSFS 伪装后 root 仍能看到 `/proc/cmdline` 中的 `orange`？**
SUSFS 仅对非 root 应用生效，root（`uid=0`）读取的是真实内核参数。当 `/proc/cmdline` 权限为 `0440` 或 `0400` 时，普通应用无法读取，检测页会显示 `通过`。

**为什么原厂只读覆盖挂载（如 `/mnt/vendor/mi_ext`）不会误报？**
严格位于原厂只读分区且无 `upperdir=` 的官方 overlay 已做精准区分；任何 root、模块、`/data/*` 或可写 `upperdir=` 挂载都会立即报警。

**FlyKSU 会修改 `/system` 吗？**
不会。模块内置 `skip_mount`，不会向 `/system` 挂载任何覆盖层。

---

## 本地编译

```bash
chmod +x build.sh
./build.sh
```

编译产物位于 `dist/flyksu-v1.3.1-arm64.zip` 与 `dist/flyksu-v1.3.1-arm64.zip.sha256`。

## 开源协议

[GNU General Public License v3.0 or later](LICENSE)（`dlagia`）。
