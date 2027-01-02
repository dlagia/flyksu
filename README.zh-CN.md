# FlyKSU Guard & Diagnostics

[English](README.md) | [Bahasa Indonesia](README.id.md) | **简体中文**

专为 `aarch64` Android 设备打造的纯 Rust（**零外部依赖 crate**）一体化 KernelSU 模块，完整兼容无 eBPF CO-RE/BTF 的 Linux `4.14` 内核。

- 零 `/system` 挂载痕迹（启用 `skip_mount`）。
- 单一精简 16KB 页对齐 Android bionic 可执行文件（仅依赖系统 `libc.so` 与 `libdl.so`）。
- 私有状态目录 `/data/adb/flyksu` 严格 `0700` 权限，所有配置/状态/日志均 `0600`。
- 内置 7 标签页 KernelSU WebUI，支持 **EN / ID / 中文** 实时切换。

### 通俗理解：FlyKSU 是什么、不是什么？
- **FlyKSU 是**：Root 设备的**健康体检仪、一键修复器与防卡米安全气囊**。它检查系统及运行中应用是否暴露 root/调试痕迹，一键应用安全修复，在模块异常导致卡米时自动救砖，并检测模块间的文件挂载冲突。
- **FlyKSU 不是**：它**不替代** KernelSU、SUSFS、Zygisk/ReZygisk 或 PlayIntegrityFix/TrickyStore，而是帮你**实测验证**这些组件是否配置干净，并在发生冲突或泄漏时第一时间告警。

---

## 环境要求

- Root 管理器：**KernelSU**（推荐）、KernelSU-Next、APatch 或 Magisk v20.4+
- 架构：**`arm64-v8a` (`aarch64`)**
- 内核：**Linux 4.14–6.6+ GKI**（Android 9–16+，支持 16KB 页大小设备）

---

## 安装、升级与卸载

### 首次安装
1. 从 [GitHub Releases](https://github.com/dlagia/flyksu/releases/latest) 下载 `flyksu-v2.0.4-arm64.zip`。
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
4. 进入 **检测** 页 -> 点击 **一键修复**（单步完成安全 `HIGH` 属性同步 + 内核加固 + 关闭残留 `tracefs`）-> 确认 `100/100 (A 级)` -> 点击 **保存基线**。

---

## 各功能模块详解

### 1. 系统检测 (`flyksu audit`)
只读方式全面评估系统状态并输出 0–100 评分（A–F 级）：
- **内核与启动**：检测 `SUSFS`、检查 `/proc/cmdline` 与 `/proc/bootconfig`（区分 `0440`/`0400` 权限）、`kernel.kptr_restrict`、`kernel.dmesg_restrict` 及活跃 `tracefs`（`tracing_on=1`）。
- **挂载表**：检查 `/proc/mounts` 中的 root/模块/可写覆盖挂载，同时自动排除原厂只读 OEM/GKI 分区（`mi_ext`、`pangu`、`my_*`、`*_dlkm`、`apex`），并检测是否同时启用多个 Zygisk 实现（`rezygisk`、`zygisksu`、`zygisk_next`、`neozygisk`）。
- **SELinux 与文件系统**：确认 SELinux 为 `Enforcing`，检查 `/data/adb`（`0700`），检测残留 `su`/Magisk 路径（兼容 KernelSU 虚拟 `/system/bin/su`），并扫描 `/data/local/tmp` 残留调试工具（`frida*`、`ksud`、`strace` 等）。
- **属性与环境**：校验核心启动安全属性，识别分区指纹中的 Recovery/调试标记（`twrp`、`eng`、`userdebug`、`test-keys`），检测 USB 调试（`adbd`）、`LD_PRELOAD` 泄漏，以及同时启用多个 Play Integrity / PIF 模块的冲突（`playintegrityfix`、`playintegrityfork`、`playintegritynext`、`pif_inject`、`autopif2`）。
- **一键修复 (`flyksu fix`)**：将安全 `HIGH` 属性同步、内核加固（`dmesg_restrict=1`、`kptr_restrict=2`、`/data/adb 0700`）以及关闭残留 `tracing_on=0` 合并为一步安全操作。
- **非 root 实测探针 (`uid=65534`)**：以 root 运行时自动拉起完全降权与清空附加组的 `nobody`（`uid=65534`）隔离探针，实测验证 `/system/bin/su` 已隐藏、`/data/adb` 已拦截、`/proc/cmdline` 与 `/proc/bootconfig` 已拦截或伪装干净，且 `dmesg` 不可读。
- **基线回归对比 (`audit --save-baseline`)**：将健康状态保存至 `/data/adb/flyksu/audit_baseline.state`（`0600`），每次扫描自动对比评分变化、`+新增` 风险与 `-已修复` 项。

### 1b. 单应用与批量隐身视角检测 (`flyksu inspect`)
- 直接从**正在运行的用户应用自身视角**检测 `/proc/<pid>/mountinfo`、`/proc/<pid>/maps`、`/proc/<pid>/environ`、`TracerPid` 与 SELinux 上下文，真实校验 KSU 卸载、SUSFS 与 Zygisk 隐藏是否生效。
- **一键批量扫描全部应用 (`flyksu inspect --all [--save-baseline]`)**：单次扫描全部运行中的用户应用，将存在异常的应用（`评分 < 100`）置顶并标注风险项，支持相对应用基线的 `+新增` / `-已修复` 回归对比（仅当应用实际运行且通过 `100/100` 才计入已修复），在 WebUI 点击 **详情** 即可展开完整报告。
- 绝不输出应用环境变量敏感值（仅匹配已知 root/注入键名），并自动排除常规 ART JIT memfd。

### 2. 属性一致性与自定义规则 (`flyksu props`)
- 扫描 `ro.build.fingerprint`、`ro.system.*`、`ro.vendor.*`、`ro.product.*`、`ro.odm.*`、`ro.bootimage.*` 及启动安全属性。
- 将真实风险项（`twrp`/`eng`/`test-keys`、不安全启动标志、`props.conf` 自定义规则）标记为 **`高` (`HIGH`)**，将原厂跨分区常规差异（如小米 `missi`）标记为 **`提示` (`INFO`)**。
- **安全同步 (`props sync --apply`)** 仅通过 `resetprop -n` 修复 `HIGH` 项，不破坏原厂系统行为（附加 `--all` 可一并同步 `INFO`）。
- **自定义规则 (`props custom list|set|del`)**：可在 WebUI **属性** 页或 CLI 直接管理 `/data/adb/flyksu/props.conf`。

### 3. 安全内核加固 (`flyksu harden`)
- 支持手动或开机自动（`auto_kernel_harden=true`）应用三项零副作用加固：
  - `kernel.dmesg_restrict=1`（阻止普通应用读取内核日志）。
  - `kernel.kptr_restrict=2`（隐藏 `/proc/kallsyms` 内核符号地址）。
  - `chmod 0700 /data/adb`（收紧目录权限防止非授权遍历）。

### 4. 4.14–6.6+ 轻量监控 (`flyksu watch`)
- 全兼容 Linux `4.14` 至 `6.6+`，无需 eBPF CO-RE/BTF。
- 对比 `/proc/<pid>/mountinfo` 增删变化，解析并聚合 `dmesg`/`logcat` 中的 `avc: denied`，支持可选按 PID 过滤的 `tracefs` 捕获，带 RAII 与 `SIGINT`/`SIGTERM` 保护（退出必恢复 `tracing_on=0`）。
- 自动轮转写入 `/data/adb/flyksu/watch.jsonl`（`0600`）。

### 5. 防卡米与 AVC 防护 (`flyksu guard`)
- **两阶段防卡米**：在 `post-fs-data` 累加启动计数并在 `boot-completed` 清零。第一阶段 (`smart`) 仅禁用新增/变更模块；若仍无法开机，第二阶段 (`all-escalated`) 自动禁用全部非保护模块。
- **受保护模块 (`protected_modules`)**：救砖白名单（逗号分隔模块 ID，如 `flyksu,rezygisk`），列表中的模块**永远不会被救砖禁用**（`flyksu` 始终自动包含；不确定时保持默认 `flyksu` 即可）。
- **一键恢复 (`guard recover`)**：恢复所有被救砖禁用的模块。
- **AVC 增量监控**：单实例 `service.sh` 按周期检测新增 **AVC 增量**（`avc_delta`，兼容环形缓冲区回绕），避免长时间开机累计误报。
- **模块完整性监控 (`guard verify [--update]`)**：流式计算 `/data/adb/modules/*` 下脚本与二进制的 64 位 FNV-1a 摘要并与 `0600` 基线（`module_integrity.state`）对比，精准识别新增、修改或删除文件。

### 6. 选择性挂载管理 (`flyksu overlay`)
- 列出全部 KSU 模块的可挂载分区（`system`、`vendor`、`product`、`system_ext`、`odm`）、文件数量及当前状态（防符号链接死循环）。
- **冲突检测**：精准定位被两个及以上活跃模块同时覆盖的目标文件。
- **开关与配置**：支持单模块切换 `skip_mount` 或一键切换配置（`stealth` 跳过全部挂载、`full` 启用全部挂载或自定义配置）。

### 7. 配置与日志 (`flyksu config` / `flyksu logs`)
- 对 `flyksu.conf` 与 `guard.conf` 进行严格白名单和范围校验，以 `0600` 权限原子写入。
- 无需终端且不在 `/sdcard` 留痕的校验备份与恢复：**复制备份**（剪贴板）、**导入文件**（Android 系统文件选择器）、**从文本恢复**（粘贴文本），以及私密本地备份（`/data/adb/flyksu/backup.conf` `0600`），全程两阶段原子校验。
- 有界读取 `guard.log` 与 `watch.jsonl` 末尾日志（单次最多 200 行）。

---

## WebUI 使用说明（7 标签页）

> **说明：** 右上角 **刷新** 按钮仅用于重新扫描当前页面数据，**不会**重启手机。

| 标签页 | 功能说明 | 常用按钮 |
| --- | --- | --- |
| **检测** | 系统状态综合评分（0–100，A–F 级）：SUSFS、`/proc/mounts`、SELinux、虚拟 `su`、`/data/adb`、环境变量、核心安全属性、Recovery/调试指纹泄漏、`adbd`、`/proc/cmdline`、`/proc/bootconfig`、`kptr_restrict`、`dmesg_restrict`、活跃 `tracefs`、`/data/local/tmp`、重复 Zygisk 与 Play Integrity 模块、非 root `uid=65534` 探针及自动 **回归对比**。 | **一键修复**、**一键加固**、**保存基线**、**复制 JSON**。 |
| **应用检测** | 检测单个应用或批量扫描**全部运行中用户应用**的 `/proc/<pid>/mountinfo`、`maps`、`environ`、`TracerPid` 与 SELinux 域，异常应用置顶并自动对比应用基线（`+新增` / `-已修复`）。 | **检测应用**、**扫描全部应用**、**刷新列表**、**保存基线**、**详情**。 |
| **属性** | 检查跨分区属性（`system`、`vendor`、`product`、`odm`、`bootimage`）、安全标志，并管理 `props.conf` 自定义规则。 | **预览**、**立即同步**、**添加 / 更新规则**、**删除**。 |
| **监控** | 兼容 4.14 内核的轻量快照：`/proc/self/mountinfo`、`dmesg`/`logcat` 中的 `avc: denied` 汇总，以及可用 `tracefs` 跟踪点。 | **立即快照**（采集当前状态并记录至 `watch.jsonl`）。 |
| **防护** | 查看开机失败计数、救砖阶段、受保护模块、救砖已禁用列表以及每周期 `增量` / `累计` AVC 与阈值。 | **重置计数**（清零启动与阶段计数）、**恢复模块**（一键恢复被救砖禁用的模块）。 |
| **挂载** | 扫描所有已安装 KSU 模块的挂载分区、文件数以及活跃模块间的文件重叠冲突。 | **跳过挂载 / 启用挂载**（单模块开关）、**极简配置**（跳过所有覆盖挂载）、**完整配置**（启用所有覆盖挂载）。挂载变更需重启生效。 |
| **设置** | 严格白名单校验编辑 `flyksu.conf` 与 `guard.conf`，并查看近期日志。 | **保存**、**防护日志**、**监控日志**。 |

### 各菜单优化建议与实际收益

| 菜单 | 推荐优化操作 | 实际收益 |
| --- | --- | --- |
| **1. 检测 (Audit)** | 点击一次 **一键修复** 同步解决高危属性、内核加固与残留 `tracefs`，确认 `100/100 (A 级)` 后点击 **保存基线**。 | 新手无需跨页即可一键达到 `100/100`，实证非 root（`uid=65534`）隔离，拦截重复 Zygisk/PIF 冲突，并在后续更新引发新泄漏时自动用 `+新增` 报警。 |
| **2. 应用检测 (Inspect)** | 打开日常/敏感应用后点击 **扫描全部应用**，确认无误后点击 **保存基线**（异常应用点 **详情**）。 | 一次性从**每个应用自身进程视角**全面排查，改动 Zygisk/LSPosed/SUSFS 后立即定位 `+新增` 异常应用，告别盲猜。 |
| **3. 属性 (Props)** | 点击 **立即同步**（安全模式仅修复 `高` 项），仅在确有需要时添加 `props.conf` 自定义规则。 | 修复 Recovery/调试指纹与不安全启动标志，同时保留原厂 OEM 分区属性（如 `missi`），绝不破坏系统原有功能。 |
| **4. 监控 (Watch)** | 安装或更新模块后点击 **立即快照**；仅在短时排查时通过 CLI 使用 `--enable-tracefs`。 | 无需 eBPF/BTF 即可在 Linux `4.14–6.6+` 掌握 SELinux `avc: denied` 与挂载变动；RAII + 信号保护确保退出必停用跟踪，不留痕迹不耗电。 |
| **5. 防护 (Guard)** | 保持 `rescue_mode=smart`、`max_boot_failures=3`、`protected_modules=flyksu`；改动模块后点击 **校验模块**（确认安全后点 **更新基线**）。 | 通过两阶段自动救砖避免刷错模块变砖/清数据，及时发现被篡改的模块脚本或二进制文件，并用增量 AVC 杜绝长时间开机误报。 |
| **6. 挂载 (Overlay)** | 检查 **挂载冲突**，对无需修改 `/system` 的模块点击 **跳过挂载**，或切换 **极简配置**。 | 缩减 `/proc/mounts` 活跃覆盖面，防止多模块同名文件互相覆盖冲突，排查问题更直观。 |
| **7. 设置 (Settings)** | 开启 **开机自动同步属性** + **开机自动内核加固**，保持 **AVC 激增时自动禁用** `关闭`，善用 **复制备份** / **本地备份**。 | 每次重启自动维持 `100/100` 最佳状态无需手动干预，换机或重刷 ROM 时零终端、零 `/sdcard` 残留一键迁移配置。 |

---

### 全页面按钮与状态指示器通俗说明（新手手册）

#### 顶部导航栏（常驻）
- **`EN / ID / 中文`**：实时切换整个 WebUI 语言并自动记住。
- **`刷新`**：重新拉取当前标签页的最新数据，**绝不会**重启手机。

#### 标签页 1 — 检测 (Audit，系统健康体检)
- **评分 (`0–100`) 与等级 (`A–F`)**：系统整体洁净度（`90–100 = A 级` 为最佳）。
- **`一键修复`**：单步执行全部安全修复（高危属性同步 + 内核加固 + 关闭残留 `tracefs`）并立即重算评分。
- **`一键加固`**：仅应用三项内核与目录权限加固（`dmesg_restrict=1`、`kptr_restrict=2`、`/data/adb 0700`）。
- **`保存基线`**：将当前干净的检测状态存为“健康参考快照”，后续更新模块或内核时自动标出新增泄漏（`+新增`）。
- **`复制 JSON`**：复制完整检测数据到剪贴板，便于排查或反馈。
- **回归对比卡片**：自动对比当前结果与基线（`+新增` = 出现新泄漏，`-已修复` = 旧问题已解决）。

#### 标签页 2 — 应用检测 (Inspect，应用自身视角)
- **`运行中的应用` 下拉框 / `包名 / PID` 输入框**：选择正在运行的应用或手动输入包名/PID。
- **`检测应用`**：从该应用**自身进程视角**执行 5 项实测：可见挂载（`mountinfo`）、内存映射（`maps`）、环境变量（`environ`）、调试器附加（`TracerPid`）与 SELinux 域。
- **`扫描全部应用`**：一次扫描**所有**运行中的用户应用，并将异常应用（`评分 < 100`）置顶显示。
- **`刷新列表`**：刷新当前正在运行的用户应用列表。
- **`保存基线`**：批量扫描并保存当前应用基线，供后续对比 `+新增` / `-已修复`。
- **`详情`** *（批量列表每行右侧）*：点击展开该应用的完整 5 项检测报告。

#### 标签页 3 — 属性 (Props，跨分区属性一致性)
- **`预览`**：仅检查属性差异，不改动任何数值。
- **`立即同步`**：安全模式仅修复 **`高` (`HIGH`)** 风险项（如 bootimage 指纹中的 `twrp`/`eng`/`test-keys` 或不安全启动标志），保留原厂 OEM **`提示` (`INFO`)** 属性。
- **`自定义规则 (props.conf)` -> `属性键`、`属性值`、`添加 / 更新规则`、`删除`**：可选手动覆盖规则（无特殊需求保持为空即可）。

#### 标签页 4 — 监控 (Watch，内核实时监控)
- **`立即快照`**：采集当前挂载数、近期 SELinux `avc: denied` 聚合统计及可用跟踪点（保存至 `watch.jsonl`），适合安装或更新模块后排查隐藏 SELinux 报错。

#### 标签页 5 — 防护 (Guard，防卡米气囊与完整性)
- **状态摘要（`启动计数`、`阶段`、`模式`、`已触发救砖`、`上次 AVC`）**：展示启动失败计数、救砖阶段以及每周期新增 SELinux 拒绝数（`增量`）。
- **`重置计数`**：手动将启动失败计数清零。
- **`恢复模块`**：一键恢复被防卡米救砖自动禁用的全部模块。
- **`校验模块`** *（模块完整性监控）*：对比 `/data/adb/modules/` 内脚本与二进制文件的校验和是否相对基线发生 `新增`、`修改` 或 `移除`。
- **`更新基线`**：主动安装或更新模块后点击此按钮，将当前模块文件保存为新的可信基线。

#### 标签页 6 — 挂载 (Overlay，选择性挂载管理)
- **`挂载冲突` (`重叠`)**：提示有两个及以上活跃模块同时覆盖了同一个系统文件。
- **模块状态徽章**：`已挂载`（正在覆盖系统分区）、`跳过挂载`（仅运行脚本，无系统覆盖）、`无挂载`（不含覆盖文件）、`已禁用`（模块已关闭）。
- **`跳过挂载` / `启用挂载`**：切换单个模块是否挂载覆盖 `/system`（需重启生效）。
- **`极简配置` / `完整配置`**：一键将所有覆盖模块设为 `skip_mount`（最小暴露面）或全部恢复挂载（需重启生效）。

#### 标签页 7 — 设置 (Settings，自动化、备份与日志)
- **`保存`**：校验并保存全部 8 项运行参数（详见下方设置说明表）。
- **`本地备份` / `本地恢复`**：在 `/data/adb/flyksu/backup.conf`（`0600`）私密保存或恢复配置。
- **`复制备份` / `导入文件` / `从文本恢复`**：通过剪贴板、系统文件选择器或粘贴文本迁移配置，不在 `/sdcard` 留痕。
- **`防护日志` / `监控日志`**：查看近期救砖/AVC 记录或监控快照。

### 基线与回归对比使用指南（新手必看）

可以把 **基线 (Baseline)** 理解为手机状态干净时拍下的一张**“健康参考快照”**，从此无需自己死记 14 项系统检测或几十个应用的状态。

1. **在状态干净时保存一次基线**：
   - 在 **检测** 页达到 `100/100 (A 级)`（或你认可的理想状态）后，点击 **保存基线**。
   - 在 **应用检测** 页（可选）：先打开常用/敏感应用，点击 **保存基线** 记录当前干净状态。
2. **每次安装或更新 KSU 模块、内核、SUSFS 或 Zygisk 后**：
   - 直接打开 **检测** 页（或在 **应用检测** 页点击 **扫描全部应用**），FlyKSU 会自动将当前结果与基线对比。
3. **如何看懂回归对比卡片**：
   - **`变化: +0` / `相对已保存基线无新增异常`**（绿色 `通过`）：本次更新没有破坏任何隐身配置。
   - **`+新增`**（橙色 `高`）：更新后出现了**新的泄漏项**（如 `props_fp_leaked` 或新暴露的应用包名），直接按提示精准修复即可。
   - **`-已修复`**（绿色 `通过`）：之前存在的问题或异常应用已被修复。*（对于应用，只有在该应用当前正在运行且实测 `100/100` 时才会显示 `-已修复`，已关闭的应用不会被误判为已修复。）*
   - 当你确认新的状态理想后，再次点击 **保存基线** 即可更新参考快照。

### 设置项通俗说明（新手必看）

| WebUI 设置名称 | 推荐值 | 通俗含义 |
| --- | --- | --- |
| **开机自动同步属性** | `开启` | 每次开机自动修复高风险属性泄漏（如 bootimage 指纹中的 `twrp`/`eng`/`test-keys`），不改动原厂 OEM 属性。 |
| **开机自动内核加固** | `开启` | 每次开机自动禁止普通应用读取内核日志（`dmesg_restrict=1`）、隐藏内核地址（`kptr_restrict=2`）并收紧 `/data/adb`（`0700`）。 |
| **后台 AVC 检测间隔 (秒)** | `120` | 后台防护检查 SELinux 拒绝激增的时间间隔（秒）；`120` 秒（2 分钟）轻量且省电。 |
| **最大开机失败次数** | `3` | 连续多少次未能正常进入系统后，自动触发防卡米救砖保护。 |
| **救砖模式** | `smart` | `smart` 优先仅禁用新安装或近期改动的模块（若仍卡米则自动升级禁用全部非保护模块）；`all` 首次触发即禁用全部非保护模块。 |
| **AVC 激增阈值** | `60` | `AVC`（`avc: denied`）是内核记录的 SELinux 权限拒绝日志，异常模块常会刷屏此日志；该项定义单个周期内新增多少条算作激增。 |
| **AVC 激增时自动禁用模块** | `关闭` | 开启后，当新增 SELinux 拒绝超过阈值时自动禁用新增/变更模块（跳过受保护模块）。日常建议保持 `关闭`，仅在 **防护日志** 中记录告警，避免误关模块。 |
| **受保护模块** | `flyksu` | 逗号分隔的救砖白名单模块目录 ID（如 `flyksu,rezygisk`），名单内的模块**永远不会被救砖禁用**。不确定时保持默认 `flyksu` 即可。 |

### 备份与恢复使用指南（WebUI）

进入 **设置 -> 备份与恢复**：

1. **同设备快速本地备份（私密）**：
   - 点击 **本地备份**，所有配置会以 `0600` 权限私密保存在 `/data/adb/flyksu/backup.conf`（普通应用不可见）。
   - 需要还原时，随时点击 **本地恢复** 即可。
2. **换机或重刷 ROM（无需终端，不在 `/sdcard` 留痕）**：
   - **刷机前 / 旧设备**：点击 **复制备份**，配置文本会自动复制到剪贴板（同时显示在文本框中），保存到备忘录、收藏夹或密码管理器即可。
   - **新设备 / 重装模块后**：进入 **设置 -> 备份与恢复**，将文本粘贴到文本框并点击 **从文本恢复**，系统会先完整校验再原子写入。
3. **从 `.conf` / `.txt` 文件恢复**：
   - 点击 **导入文件** 并通过 Android 系统文件选择器选中备份文件，FlyKSU 会通过 Base64 在内存中直接校验并恢复（不产生临时文件）。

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
flyksu audit [--save-baseline]        # 系统检测 + 自动对比已保存基线
flyksu fix [--apply | check]          # 一键安全修复（HIGH 属性 + 内核加固 + 关闭 tracefs）
flyksu inspect --list
flyksu inspect --all [--save-baseline] # 批量扫描全部用户应用 + 基线对比
flyksu inspect <包名或PID>
flyksu props check
flyksu props sync                     # 预览（仅 HIGH 项）
flyksu props sync --apply             # 安全同步（仅 HIGH 项）
flyksu props sync --apply --all       # 同步 HIGH + OEM INFO 差异
flyksu props custom list
flyksu props custom set <键> <值>
flyksu props custom del <键>
flyksu harden                         # 预览内核加固
flyksu harden --apply                 # 应用 dmesg_restrict=1、kptr_restrict=2、/data/adb 0700
flyksu watch --once
flyksu watch --duration 10 --interval 2 [--pid <pid>] [--enable-tracefs]
flyksu guard status
flyksu guard reset
flyksu guard recover
flyksu guard avc-check
flyksu guard verify [--update]
flyksu overlay list
flyksu overlay toggle <模块ID> --skip-mount | --mount
flyksu overlay profile list
flyksu overlay profile save <配置名>
flyksu overlay profile apply <stealth|full|配置名>
flyksu config get
flyksu config set <键> <值>
flyksu config export [--stdout | --out /data/adb/flyksu/backup.conf]
flyksu config import [--in /data/adb/flyksu/backup.conf | --b64 <base64>]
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

## 检测项快速修复指南

对照下表即可高效修复 **检测** 与 **挂载** 页中的所有警告项：

| 检测项 / ID | 级别 | 精准修复方案 |
| --- | --- | --- |
| `props_fp_leaked`（分区指纹含 `twrp`/`eng`/`test-keys`） | `高` | 打开 **属性 -> 立即同步**（`flyksu props sync --apply`），并在 **设置** 开启 **开机自动同步属性 -> 保存** 以持久生效。 |
| `props_security_mismatch`（`ro.debuggable`、`ro.boot.flash.locked` 等） | `高` | 打开 **属性 -> 立即同步**（`flyksu props sync --apply`）；如有特殊需求可在 `/data/adb/flyksu/props.conf` 添加自定义规则。 |
| `selinux_permissive`（SELinux 处于宽容模式） | `严重` | 切回强制模式（`su -c setenforce 1`），排查将 SELinux 设为宽容的模块并改用正确的 `sepolicy.rule`。 |
| `data_adb_world`（`/data/adb` 权限非 `0700`） | `高` | 打开 **检测 -> 一键加固**（`flyksu harden --apply`），并在 **设置** 开启 **开机自动内核加固**。 |
| `dmesg_unrestricted` / `kptr_exposed` | `低` | 打开 **检测 -> 一键加固**（`flyksu harden --apply`）应用 `dmesg_restrict=1` 与 `kptr_restrict=2`，并开启 **开机自动内核加固**。 |
| `mounts_exposed` / `mounts_exposed_susfs` | `高`–`低` | 打开 **挂载** -> 对无需修改 `/system` 的模块点击 **跳过挂载**（或应用 **极简配置**）-> 重启；保持 KernelSU **默认卸载模块** 开启（如内核支持 SUSFS，同时开启隐藏挂载）。 |
| `fs_su_exposed`（残留 `su`/`ksud`/`.magisk` 路径） | `高` | 清理 `/data/local/tmp` 残留文件，移除旧式 `su` 软链接，仅授予可信应用 KernelSU root 权限。 |
| `tmp_artifacts_found`（`/data/local/tmp` 残留调试工具） | `中` | 删除 `/data/local/tmp` 中不再使用的 `ksud`、`magisk*`、`frida*`、`strace`、`gdbserver` 或 `busybox`。 |
| `cmdline_unlocked` / `cmdline_unlocked_susfs` | `中`–`低` | 收紧 `/proc/cmdline` 权限（`0440`）或在 SUSFS/KSU 管理器中启用内核级 `cmdline` 伪装。权限为 `0440` 时普通应用无法读取，检测项自动显示 `通过`。 |
| `adb_active`（USB 调试已开启） | `低` | 非调试时在系统 **开发者选项** 中关闭 **USB 调试**。 |
| `tracefs_active`（`tracing_on=1`） | `低` | 关闭内核跟踪：`su -c 'echo 0 > /sys/kernel/tracing/tracing_on'`。 |
| `env_leaked`（全局 `LD_PRELOAD` / `PATH` 泄漏） | `高`–`低` | 移除全局 init 脚本或相关模块中导出的 `LD_PRELOAD` 或 `/data/adb`。 |
| `unpriv_probe_leaked`（非 root `uid=65534` 探针检测到泄漏） | `高` | 查看详情中标记为 `=exposed` 的项目：点击 **检测 -> 一键修复**（修复 `dmesg`/`data_adb`）、确认 KernelSU 隐藏（`su`），并开启 SUSFS 伪装或权限收紧（`cmdline`/`bootconfig`）。 |
| `pif_conflict`（同时启用 2+ 个 Play Integrity 模块） | `高` | 在 KernelSU Manager 中禁用重复的 Play Integrity / PIF 模块，仅保留一个后重启。 |
| **挂载冲突**（挂载页） | `重叠` | 两个活跃模块修改了同一目标文件；在 **挂载** 页对其中一个点击 **跳过挂载**（或禁用）后重启。 |

### 最快达到 100/100（A 级）的步骤
1. **设置**：开启 **开机自动同步属性** + **开机自动内核加固** -> **保存**。
2. **检测**：点击 **一键修复** -> 确认 `100/100` -> 点击 **保存基线**。
3. 调试结束后关闭 **USB 调试**，保持 `/data/local/tmp` 整洁，并在 **挂载** 页精简活跃覆盖挂载。

---

## 模块与数据文件全景说明

### 模块目录文件（`/data/adb/modules/flyksu/`）
| 路径 | 作用说明 |
| --- | --- |
| `bin/flyksu` | 单一纯 Rust 可执行文件，承担全部检测、应用扫描、一键修复、监控、防护、挂载与配置功能。 |
| `skip_mount` | 告知 KernelSU 不向 `/system` 挂载任何覆盖层（零系统挂载痕迹）。 |
| `module.prop` | 模块名称、版本、简介与 KernelSU 在线更新地址（`update.json`）。 |
| `customize.sh` | 刷入时运行一次，校验 `arm64-v8a` 架构、保留旧配置并设置 `0700`/`0755` 权限。 |
| `post-fs-data.sh` | 开机早期运行：递增防卡米计数（`boot-start`），并按设置执行开机属性同步与内核加固。 |
| `service.sh` | 单实例轻量后台循环，按 `service_avc_interval` 周期检查 AVC 增量激增。 |
| `boot-completed.sh` | 系统进入桌面后运行：清零防卡米计数（`boot-ok`）、记录健康模块快照，并在开启时执行开机后期同步/加固。 |
| `action.sh` | 在 KernelSU Manager 点击 **Action** 按钮时输出快速状态与检测摘要。 |
| `uninstall.sh` | 卸载模块时自动清理整个 `/data/adb/flyksu/` 目录。 |
| `webroot/` | 包含 7 标签页 WebUI 文件（`index.html`、`style.css`、`app.js`）。 |

### 私有状态与配置文件（`/data/adb/flyksu/`，目录 `0700` / 文件 `0600`）
| 文件名 | 作用说明 |
| --- | --- |
| `flyksu.conf` | 主开关配置（`auto_props_sync`、`auto_kernel_harden`、`service_avc_interval`）。 |
| `guard.conf` | 防卡米与 AVC 规则（`max_boot_failures`、`rescue_mode`、`avc_threshold`、`auto_disable_on_avc`、`protected_modules`）。 |
| `props.conf` | 可选自定义属性覆盖（`键=值`）。 |
| `guard.state` | 当前启动失败计数、救砖阶段与上次 AVC 统计。 |
| `last_good_modules.state` | 上次正常开机时的健康模块快照（供 `smart` 救砖模式使用）。 |
| `rescue_disabled.list` | 记录被救砖禁用的模块（供一键 **恢复模块** 使用）。 |
| `module_integrity.state` | 供 **校验模块** 使用的 FNV-1a 文件校验基线。 |
| `audit_baseline.state` | 供系统检测 **回归对比** 使用的基线（`+新增` / `-已修复`）。 |
| `inspect_baseline.state` | 供批量应用检测使用的应用基线。 |
| `backup.conf` | 点击 **本地备份** 生成的私密备份文件。 |
| `guard.log` / `watch.jsonl` | 自动轮转的有界日志文件，可在 **设置 -> 最近日志** 查看。 |

---

## 新手名词通俗词典

| 术语 | 通俗解释 |
| --- | --- |
| **KernelSU (KSU)** | 内核级 Root 管理器，仅向授权应用开放 root，并默认对普通应用卸载隐藏模块挂载。 |
| **SUSFS** | 可选内核补丁层，在内核层面直接向非 root 应用隐藏挂载、路径与启动参数。 |
| **SELinux (`Enforcing` / `Permissive`)** | Android 原生安全锁。`Enforcing`（强制）表示正常开启；`Permissive`（宽容）等于关闭安全锁，极易被检测且不安全。 |
| **`AVC` (`avc: denied`)** | 进程被 SELinux 拦截时内核输出的拒绝日志。偶发属正常，短时刷屏通常说明某模块异常。 |
| **Overlay / `skip_mount`** | 模块通过虚拟覆盖层修改 `/system`。添加 `skip_mount` 可禁止挂载覆盖层，减少挂载暴露面。 |
| **`resetprop`** | KernelSU/Magisk 内置工具，可在内存中修正只读系统属性而不破坏系统分区。 |
| **Fingerprint（指纹）** | 设备标识字符串（如 `Brand/Product/Device:...release-keys`）。第三方 Recovery 常会在 `ro.bootimage.build.fingerprint` 中残留 `twrp`/`eng`/`test-keys`。 |
| **`TracerPid`** | Linux 进程状态字段，用于判断应用是否正被 `strace`/`frida` 等调试器附加（`0` 表示干净）。 |
| **Zygisk** | 用于向 Android 应用注入模块功能的框架。同时启用 2 个 Zygisk 实现会引发冲突与双重内存痕迹。 |
| **PIF / Play Integrity** | 用于适配 Play Integrity 检测的模块。同时启用 2 个 PIF 模块会导致互相冲突。 |
| **Baseline（基线）** | 设备状态干净时保存的参考快照，便于后续一眼看出新增变化。 |
| **`0700` / `0600`** | 严格的 Linux 权限，表示**仅 `root`** 可进入目录（`0700`）或读写文件（`0600`），普通应用完全无法访问。 |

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

编译产物位于 `dist/flyksu-v2.0.4-arm64.zip` 与 `dist/flyksu-v2.0.4-arm64.zip.sha256`。

## 开源协议

[GNU General Public License v3.0 or later](LICENSE)（`dlagia`）。
