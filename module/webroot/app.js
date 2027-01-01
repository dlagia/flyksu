(() => {
  const BIN = "/data/adb/modules/flyksu/bin/flyksu";
  const SAFE_ID = /^[A-Za-z0-9_.-]{1,64}$/;
  const SAFE_CSV = /^[A-Za-z0-9_., -]{0,512}$/;
  const LANG_KEY = "flyksu_lang";

  const I18N = {
    en: {
      loading: "Loading status...",
      refresh: "Refresh",
      tab_audit: "Audit",
      tab_props: "Props",
      tab_watch: "Watch",
      tab_guard: "Guard",
      tab_overlay: "Overlay",
      tab_settings: "Settings",
      diag_score: "Diagnostics Score",
      copy_json: "Copy JSON",
      props_title: "Property Consistency",
      dry_run: "Dry-Run",
      sync_now: "Sync Now",
      watch_title: "Kernel 4.14 Mount / AVC / Tracefs",
      snapshot: "Snapshot",
      guard_title: "Bootloop & AVC Guard",
      reset_counter: "Reset Counter",
      recover_modules: "Recover Modules",
      overlay_title: "Selective Overlay & Conflicts",
      minimal_profile: "Minimal Profile",
      full_profile: "Full Profile",
      config_title: "Configuration",
      save: "Save",
      cfg_auto_props: "Auto Props Sync on boot",
      cfg_interval: "Service AVC Interval (sec, 30-86400)",
      cfg_max_boot: "Max Boot Failures (1-10)",
      cfg_rescue_mode: "Rescue Mode",
      cfg_avc_threshold: "AVC Spike Threshold (5-10000)",
      cfg_auto_disable_avc: "Auto-Disable on AVC Spike",
      cfg_protected: "Protected Modules (comma-separated)",
      opt_off: "Off",
      opt_on: "On",
      opt_smart: "smart (new/changed first)",
      opt_all: "all (non-protected)",
      logs_title: "Recent Logs",
      guard_log: "Guard Log",
      watch_log: "Watch Log",
      select_log: "Select a log source...",
      hint_label: "Hint",
      current_label: "current",
      expected_label: "expected",
      props_all_ok: "All checked partition & security properties are consistent.",
      tracepoints_title: "4.14 Tracepoints",
      no_avc: "No recent AVC denials detected in kernel log buffer.",
      protection_state: "Protection State",
      last_avc_label: "Last AVC count",
      threshold_label: "threshold",
      protected_label: "Protected modules",
      rescue_disabled_label: "Rescue-disabled",
      none: "none",
      mount_conflict: "Mount Conflict",
      overlap: "OVERLAP",
      enable_mount: "Enable Mount",
      skip_mount: "Skip Mount",
      files_unit: "file(s)",
      modules_unit: "module(s)",
      conflicts_unit: "conflict(s)",
      issues_unit: "issue(s)",
      mismatches_unit: "mismatch(es)",
      scanned_label: "Scanned",
      missing: "missing",
      mounts_label: "Mounts",
      no_log_entries: "No entries yet in",
      webui_hint: "Run inside KernelSU Manager WebUI",
      bridge_missing: "KernelSU WebUI bridge (window.ksu.exec) not available",
      toast_copied: "Audit JSON copied",
      toast_clipboard_err: "Clipboard unavailable in this WebView",
      toast_synced: "Synced",
      toast_updated_mod: "Updated. Reboot to apply mounts.",
      toast_invalid_protected: "Invalid characters in protected modules",
      toast_saved: "Settings saved",
      toast_reset_ok: "Boot counter reset",
      toast_recovered: "Recovered",
      toast_minimal_applied: "Minimal profile applied (reboot required)",
      toast_full_applied: "Full profile applied (reboot required)",
    },
    id: {
      loading: "Memuat status...",
      refresh: "Muat Ulang",
      tab_audit: "Audit",
      tab_props: "Properti",
      tab_watch: "Pantau",
      tab_guard: "Guard",
      tab_overlay: "Overlay",
      tab_settings: "Pengaturan",
      diag_score: "Skor Diagnostik",
      copy_json: "Salin JSON",
      props_title: "Konsistensi Properti",
      dry_run: "Simulasi",
      sync_now: "Sinkronkan",
      watch_title: "Monitor Mount / AVC / Tracefs 4.14",
      snapshot: "Ambil Snapshot",
      guard_title: "Proteksi Bootloop & AVC",
      reset_counter: "Reset Counter",
      recover_modules: "Pulihkan Modul",
      overlay_title: "Overlay Selektif & Konflik",
      minimal_profile: "Profil Minimal",
      full_profile: "Profil Penuh",
      config_title: "Konfigurasi",
      save: "Simpan",
      cfg_auto_props: "Sinkron Properti Otomatis saat Boot",
      cfg_interval: "Interval Cek AVC Servis (dtk, 30-86400)",
      cfg_max_boot: "Batas Gagal Boot (1-10)",
      cfg_rescue_mode: "Mode Penyelamatan",
      cfg_avc_threshold: "Ambang Lonjakan AVC (5-10000)",
      cfg_auto_disable_avc: "Nonaktifkan Otomatis saat Lonjakan AVC",
      cfg_protected: "Modul Terlindungi (pisah koma)",
      opt_off: "Nonaktif",
      opt_on: "Aktif",
      opt_smart: "smart (modul baru/berubah dulu)",
      opt_all: "all (semua modul non-terlindungi)",
      logs_title: "Log Terbaru",
      guard_log: "Log Guard",
      watch_log: "Log Pantau",
      select_log: "Pilih sumber log...",
      hint_label: "Saran",
      current_label: "saat ini",
      expected_label: "diharapkan",
      props_all_ok: "Semua properti partisi & keamanan yang diperiksa sudah konsisten.",
      tracepoints_title: "Tracepoint 4.14",
      no_avc: "Tidak ada AVC denied terbaru pada buffer log kernel.",
      protection_state: "Status Proteksi",
      last_avc_label: "Jumlah AVC terakhir",
      threshold_label: "ambang",
      protected_label: "Modul terlindungi",
      rescue_disabled_label: "Dinonaktifkan oleh Rescue",
      none: "tidak ada",
      mount_conflict: "Konflik Mount",
      overlap: "BENTROK",
      enable_mount: "Aktifkan Mount",
      skip_mount: "Lewati Mount",
      files_unit: "berkas",
      modules_unit: "modul",
      conflicts_unit: "konflik",
      issues_unit: "temuan",
      mismatches_unit: "ketidaksesuaian",
      scanned_label: "Dipindai",
      missing: "tidak ditemukan",
      mounts_label: "Mount",
      no_log_entries: "Belum ada catatan pada",
      webui_hint: "Jalankan di dalam KernelSU Manager WebUI",
      bridge_missing: "Bridge KernelSU WebUI (window.ksu.exec) tidak tersedia",
      toast_copied: "JSON Audit disalin",
      toast_clipboard_err: "Clipboard tidak tersedia di WebView ini",
      toast_synced: "Tersinkron",
      toast_updated_mod: "Diperbarui. Reboot untuk menerapkan mount.",
      toast_invalid_protected: "Karakter tidak valid pada daftar modul terlindungi",
      toast_saved: "Pengaturan tersimpan",
      toast_reset_ok: "Counter boot direset",
      toast_recovered: "Dipulihkan",
      toast_minimal_applied: "Profil minimal diterapkan (perlu reboot)",
      toast_full_applied: "Profil penuh diterapkan (perlu reboot)",
    },
    zh: {
      loading: "正在加载状态...",
      refresh: "刷新",
      tab_audit: "检测",
      tab_props: "属性",
      tab_watch: "监控",
      tab_guard: "防护",
      tab_overlay: "挂载",
      tab_settings: "设置",
      diag_score: "诊断评分",
      copy_json: "复制 JSON",
      props_title: "属性一致性",
      dry_run: "预览",
      sync_now: "立即同步",
      watch_title: "内核 4.14 挂载 / AVC / Tracefs 监控",
      snapshot: "立即快照",
      guard_title: "防卡米与 AVC 防护",
      reset_counter: "重置计数",
      recover_modules: "恢复模块",
      overlay_title: "选择性挂载与冲突检测",
      minimal_profile: "极简配置",
      full_profile: "完整配置",
      config_title: "参数配置",
      save: "保存",
      cfg_auto_props: "开机自动同步属性",
      cfg_interval: "后台 AVC 检测间隔 (秒, 30-86400)",
      cfg_max_boot: "最大开机失败次数 (1-10)",
      cfg_rescue_mode: "救砖模式",
      cfg_avc_threshold: "AVC 激增阈值 (5-10000)",
      cfg_auto_disable_avc: "AVC 激增时自动禁用模块",
      cfg_protected: "受保护模块 (逗号分隔)",
      opt_off: "关闭",
      opt_on: "开启",
      opt_smart: "smart (优先禁用新增/变更模块)",
      opt_all: "all (禁用所有非保护模块)",
      logs_title: "最近日志",
      guard_log: "防护日志",
      watch_log: "监控日志",
      select_log: "请选择日志来源...",
      hint_label: "建议",
      current_label: "当前值",
      expected_label: "期望值",
      props_all_ok: "所有已检查的分区与安全属性均一致。",
      tracepoints_title: "4.14 跟踪点",
      no_avc: "内核日志缓冲区中未发现近期 AVC 拒绝记录。",
      protection_state: "防护状态",
      last_avc_label: "上次 AVC 数量",
      threshold_label: "阈值",
      protected_label: "受保护模块",
      rescue_disabled_label: "救砖已禁用",
      none: "无",
      mount_conflict: "挂载冲突",
      overlap: "重叠",
      enable_mount: "启用挂载",
      skip_mount: "跳过挂载",
      files_unit: "个文件",
      modules_unit: "个模块",
      conflicts_unit: "处冲突",
      issues_unit: "项问题",
      mismatches_unit: "项不一致",
      scanned_label: "已扫描",
      missing: "未找到",
      mounts_label: "挂载数",
      no_log_entries: "暂无日志记录：",
      webui_hint: "请在 KernelSU Manager WebUI 中运行",
      bridge_missing: "KernelSU WebUI 接口 (window.ksu.exec) 不可用",
      toast_copied: "已复制检测 JSON",
      toast_clipboard_err: "当前 WebView 不支持剪贴板",
      toast_synced: "已同步",
      toast_updated_mod: "已更新，重启后生效。",
      toast_invalid_protected: "受保护模块列表包含非法字符",
      toast_saved: "设置已保存",
      toast_reset_ok: "启动计数已重置",
      toast_recovered: "已恢复",
      toast_minimal_applied: "已应用极简配置（需重启）",
      toast_full_applied: "已应用完整配置（需重启）",
    },
  };

  let cbSeq = 0;
  let lastAuditJson = "";
  let currentLang = detectInitialLang();
  let currentLogSource = "guard";

  function detectInitialLang() {
    try {
      const saved = localStorage.getItem(LANG_KEY);
      if (saved && I18N[saved]) return saved;
    } catch (_) {}
    const nav = String(navigator.language || "en").toLowerCase();
    if (nav.startsWith("id") || nav.startsWith("in")) return "id";
    if (nav.startsWith("zh")) return "zh";
    return "en";
  }

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
  }

  function applyI18n() {
    document.documentElement.lang = currentLang === "zh" ? "zh-CN" : currentLang;
    document.getElementById("langSelect").value = currentLang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key) el.textContent = t(key);
    });
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function shellQuote(val) {
    return `'${String(val).replace(/'/g, `'\\''`)}'`;
  }

  function toast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add("hidden"), 2800);
  }

  function ksuExec(cmd) {
    return new Promise((resolve, reject) => {
      if (typeof window.ksu === "undefined" || typeof window.ksu.exec !== "function") {
        reject(new Error(t("bridge_missing")));
        return;
      }
      const cb = `__flyksu_cb_${Date.now()}_${++cbSeq}`;
      window[cb] = (errno, stdout, stderr) => {
        delete window[cb];
        if (errno === 0) resolve(stdout);
        else reject(new Error(stderr || stdout || `exit ${errno}`));
      };
      try {
        window.ksu.exec(cmd, "{}", cb);
      } catch (err) {
        delete window[cb];
        reject(err);
      }
    });
  }

  async function runFlyJson(args) {
    const out = await ksuExec(`${BIN} --json ${args}`);
    return JSON.parse(out.trim());
  }

  async function loadAudit() {
    const data = await runFlyJson("audit");
    lastAuditJson = JSON.stringify(data, null, 2);
    document.getElementById("subtitle").textContent =
      `Kernel ${data.kernel} | ${data.issues} ${t("issues_unit")}`;
    document.getElementById("auditScore").textContent = `${data.score}/100`;
    document.getElementById("auditGrade").textContent = data.grade;
    const list = document.getElementById("auditList");
    list.innerHTML = data.findings.map((f) => `
      <div class="card">
        <div class="row-between">
          <strong>${esc(f.title)}</strong>
          <span class="badge ${esc(f.severity)}">${esc(f.severity)}</span>
        </div>
        <div class="muted">${esc(f.category)} &middot; <code>${esc(f.detail)}</code></div>
        ${f.severity !== "PASS" ? `<div class="muted">${esc(t("hint_label"))}: ${esc(f.hint)}</div>` : ""}
      </div>
    `).join("");
  }

  async function loadProps(apply = false) {
    const cmd = apply ? "props sync --apply" : "props check";
    const data = await runFlyJson(cmd);
    document.getElementById("propsMeta").textContent =
      `${t("scanned_label")} ${data.total_props} | HIGH: ${data.high_mismatch_count ?? 0} | ${data.mismatch_count} ${t("mismatches_unit")} | resetprop: ${data.resetprop || t("missing")}`;
    const list = document.getElementById("propsList");
    if (!data.mismatches.length) {
      list.innerHTML = `<div class="card">${esc(t("props_all_ok"))}</div>`;
    } else {
      list.innerHTML = data.mismatches.map((m) => `
        <div class="card">
          <div class="row-between">
            <code>${esc(m.key)}</code>
            <span class="badge ${m.severity === "HIGH" ? "HIGH" : "LOW"}">${esc(m.severity || "INFO")} &middot; ${esc(m.group)}</span>
          </div>
          <div class="muted">${esc(t("current_label"))}: <code>${esc(m.current)}</code></div>
          <div class="muted">${esc(t("expected_label"))}: <code>${esc(m.expected)}</code></div>
          <div class="muted">${esc(m.reason)}</div>
        </div>
      `).join("");
    }
    if (apply && Array.isArray(data.applied)) {
      const ok = data.applied.filter((x) => x.ok).length;
      toast(`${t("toast_synced")} ${ok}/${data.applied.length}`);
    }
  }

  async function loadWatch() {
    const data = await runFlyJson("watch --once");
    document.getElementById("watchMeta").textContent =
      `${t("mounts_label")}: ${data.mount_count} | AVC: ${data.avc_total} (${data.log_source}) | Tracefs: ${data.tracefs_root || t("none")}`;
    const list = document.getElementById("watchList");
    const tp = (data.tracefs_events || []).join(", ") || t("none");
    let html = `<div class="card"><div class="title">${esc(t("tracepoints_title"))}</div><div class="muted"><code>${esc(tp)}</code></div></div>`;
    if (data.avc_top && data.avc_top.length) {
      html += data.avc_top.map((item) => `
        <div class="card row-between">
          <code>${esc(item.signature)}</code>
          <span class="badge HIGH">${esc(item.count)}x</span>
        </div>
      `).join("");
    } else {
      html += `<div class="card muted">${esc(t("no_avc"))}</div>`;
    }
    list.innerHTML = html;
  }

  async function loadGuard() {
    const data = await runFlyJson("guard status");
    document.getElementById("guardMeta").textContent =
      `boot=${data.boot_count}/${data.max_boot_failures} | wave=${data.consecutive_rescues} | mode=${data.rescue_mode} | rescues=${data.rescue_triggers}`;
    const el = document.getElementById("guardDetails");
    el.innerHTML = `
      <div class="card">
        <div class="title">${esc(t("protection_state"))}</div>
        <div class="muted">${esc(t("last_avc_label"))}: ${esc(data.last_avc_count)} (${esc(t("threshold_label"))} ${esc(data.avc_threshold)})</div>
        <div class="muted">${esc(t("protected_label"))}: <code>${esc((data.protected_modules || []).join(", "))}</code></div>
        <div class="muted">${esc(t("rescue_disabled_label"))}: <code>${esc((data.rescue_disabled || []).join(", ") || t("none"))}</code></div>
      </div>
    `;
  }

  async function loadOverlay() {
    const data = await runFlyJson("overlay list");
    document.getElementById("overlayMeta").textContent =
      `${data.module_count} ${t("modules_unit")} | ${data.conflict_count} ${t("conflicts_unit")}`;
    const cbox = document.getElementById("conflictBox");
    cbox.innerHTML = (data.conflicts || []).map((c) => `
      <div class="card">
        <div class="row-between"><strong>${esc(t("mount_conflict"))}</strong><span class="badge CRITICAL">${esc(t("overlap"))}</span></div>
        <div class="muted"><code>${esc(c.path)}</code> &larr; ${esc(c.modules.join(", "))}</div>
      </div>
    `).join("");

    const list = document.getElementById("overlayList");
    list.innerHTML = (data.modules || []).map((m) => {
      const canToggle = m.id !== "flyksu" && !m.disabled && m.file_count > 0;
      const nextFlag = m.skip_mount ? "--mount" : "--skip-mount";
      const btnLabel = m.skip_mount ? t("enable_mount") : t("skip_mount");
      return `
        <div class="card row-between">
          <div>
            <strong>${esc(m.name)}</strong> <span class="badge ${esc(m.state)}">${esc(m.state)}</span>
            <div class="muted"><code>${esc(m.id)}</code> &middot; ${esc(m.file_count)} ${esc(t("files_unit"))} &middot; [${esc((m.partitions || []).join(", "))}]</div>
          </div>
          ${canToggle ? `<button class="btn toggle-mod" data-id="${esc(m.id)}" data-flag="${nextFlag}">${esc(btnLabel)}</button>` : ""}
        </div>
      `;
    }).join("");

    list.querySelectorAll(".toggle-mod").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        const flag = btn.dataset.flag;
        if (!SAFE_ID.test(id)) return;
        try {
          await runFlyJson(`overlay toggle ${shellQuote(id)} ${flag}`);
          toast(`${id}: ${t("toast_updated_mod")}`);
          await loadOverlay();
        } catch (err) {
          toast(`Error: ${err.message}`);
        }
      });
    });
  }

  async function loadSettings() {
    const cfg = await runFlyJson("config get");
    document.getElementById("cfgAutoProps").value = String(cfg.auto_props_sync);
    document.getElementById("cfgInterval").value = cfg.service_avc_interval;
    document.getElementById("cfgMaxBoot").value = cfg.max_boot_failures;
    document.getElementById("cfgRescueMode").value = cfg.rescue_mode;
    document.getElementById("cfgAvcThreshold").value = cfg.avc_threshold;
    document.getElementById("cfgAutoDisableAvc").value = String(cfg.auto_disable_on_avc);
    document.getElementById("cfgProtected").value = (cfg.protected_modules || []).join(",");
    await loadLogs(currentLogSource);
  }

  async function saveSettings() {
    const protectedVal = document.getElementById("cfgProtected").value.trim();
    if (!SAFE_CSV.test(protectedVal)) {
      toast(t("toast_invalid_protected"));
      return;
    }
    const pairs = [
      ["auto_props_sync", document.getElementById("cfgAutoProps").value],
      ["service_avc_interval", document.getElementById("cfgInterval").value],
      ["max_boot_failures", document.getElementById("cfgMaxBoot").value],
      ["rescue_mode", document.getElementById("cfgRescueMode").value],
      ["avc_threshold", document.getElementById("cfgAvcThreshold").value],
      ["auto_disable_on_avc", document.getElementById("cfgAutoDisableAvc").value],
      ["protected_modules", protectedVal || "flyksu"],
    ];
    for (const [k, v] of pairs) {
      await runFlyJson(`config set ${shellQuote(k)} ${shellQuote(v)}`);
    }
    toast(t("toast_saved"));
    await loadSettings();
  }

  async function loadLogs(source) {
    currentLogSource = source === "watch" ? "watch" : "guard";
    const data = await runFlyJson(`logs --source ${currentLogSource} --tail 50`);
    const box = document.getElementById("logView");
    box.textContent = (data.lines && data.lines.length)
      ? data.lines.join("\n")
      : `${t("no_log_entries")} ${data.path}`;
  }

  async function refreshActive() {
    const active = document.querySelector(".tab.active")?.dataset.tab || "audit";
    try {
      if (active === "audit") await loadAudit();
      else if (active === "props") await loadProps(false);
      else if (active === "watch") await loadWatch();
      else if (active === "guard") await loadGuard();
      else if (active === "overlay") await loadOverlay();
      else if (active === "settings") await loadSettings();
    } catch (err) {
      toast(err.message);
      document.getElementById("subtitle").textContent = t("webui_hint");
    }
  }

  document.getElementById("langSelect").addEventListener("change", (e) => {
    const next = e.target.value;
    if (!I18N[next]) return;
    currentLang = next;
    try { localStorage.setItem(LANG_KEY, currentLang); } catch (_) {}
    applyI18n();
    refreshActive();
  });

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((tEl) => tEl.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      tab.classList.add("active");
      document.getElementById(`panel-${tab.dataset.tab}`).classList.add("active");
      refreshActive();
    });
  });

  document.getElementById("refreshBtn").addEventListener("click", refreshActive);
  document.getElementById("copyAuditBtn").addEventListener("click", async () => {
    if (!lastAuditJson) return;
    try {
      await navigator.clipboard.writeText(lastAuditJson);
      toast(t("toast_copied"));
    } catch (_) {
      toast(t("toast_clipboard_err"));
    }
  });
  document.getElementById("propsPreviewBtn").addEventListener("click", () => loadProps(false).catch((e) => toast(e.message)));
  document.getElementById("propsSyncBtn").addEventListener("click", () => loadProps(true).catch((e) => toast(e.message)));
  document.getElementById("watchSnapBtn").addEventListener("click", () => loadWatch().catch((e) => toast(e.message)));
  document.getElementById("guardResetBtn").addEventListener("click", async () => {
    try { await runFlyJson("guard reset"); toast(t("toast_reset_ok")); await loadGuard(); }
    catch (e) { toast(e.message); }
  });
  document.getElementById("guardRecoverBtn").addEventListener("click", async () => {
    try {
      const res = await runFlyJson("guard recover");
      toast(`${t("toast_recovered")} ${(res.recovered_modules || []).length} ${t("modules_unit")}`);
      await loadGuard();
    } catch (e) { toast(e.message); }
  });
  document.getElementById("profileStealthBtn").addEventListener("click", async () => {
    try { await runFlyJson("overlay profile apply stealth"); toast(t("toast_minimal_applied")); await loadOverlay(); }
    catch (e) { toast(e.message); }
  });
  document.getElementById("profileFullBtn").addEventListener("click", async () => {
    try { await runFlyJson("overlay profile apply full"); toast(t("toast_full_applied")); await loadOverlay(); }
    catch (e) { toast(e.message); }
  });
  document.getElementById("saveCfgBtn").addEventListener("click", () => saveSettings().catch((e) => toast(e.message)));
  document.getElementById("logGuardBtn").addEventListener("click", () => loadLogs("guard").catch((e) => toast(e.message)));
  document.getElementById("logWatchBtn").addEventListener("click", () => loadLogs("watch").catch((e) => toast(e.message)));

  applyI18n();
  refreshActive();
})();
