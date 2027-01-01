(() => {
  const BIN = "/data/adb/modules/flyksu/bin/flyksu";
  const SAFE_ID = /^[A-Za-z0-9_.-]{1,64}$/;
  const SAFE_CSV = /^[A-Za-z0-9_., -]{0,512}$/;
  let cbSeq = 0;
  let lastAuditJson = "";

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
        reject(new Error("KernelSU WebUI bridge (window.ksu.exec) not available"));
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
    document.getElementById("subtitle").textContent = `Kernel ${data.kernel} | ${data.issues} issue(s)`;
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
        ${f.severity !== "PASS" ? `<div class="muted">Hint: ${esc(f.hint)}</div>` : ""}
      </div>
    `).join("");
  }

  async function loadProps(apply = false) {
    const cmd = apply ? "props sync --apply" : "props check";
    const data = await runFlyJson(cmd);
    document.getElementById("propsMeta").textContent =
      `Scanned ${data.total_props} props | ${data.mismatch_count} mismatch(es) | resetprop: ${data.resetprop || "missing"}`;
    const list = document.getElementById("propsList");
    if (!data.mismatches.length) {
      list.innerHTML = `<div class="card">All checked partition &amp; security properties are consistent.</div>`;
    } else {
      list.innerHTML = data.mismatches.map((m) => `
        <div class="card">
          <div class="row-between">
            <code>${esc(m.key)}</code>
            <span class="badge MEDIUM">${esc(m.group)}</span>
          </div>
          <div class="muted">current: <code>${esc(m.current)}</code></div>
          <div class="muted">expected: <code>${esc(m.expected)}</code></div>
          <div class="muted">${esc(m.reason)}</div>
        </div>
      `).join("");
    }
    if (apply && Array.isArray(data.applied)) {
      const ok = data.applied.filter((x) => x.ok).length;
      toast(`Synced ${ok}/${data.applied.length} properties`);
    }
  }

  async function loadWatch() {
    const data = await runFlyJson("watch --once");
    document.getElementById("watchMeta").textContent =
      `Mounts: ${data.mount_count} | AVC: ${data.avc_total} (${data.log_source}) | Tracefs: ${data.tracefs_root || "none"}`;
    const list = document.getElementById("watchList");
    const tp = (data.tracefs_events || []).join(", ") || "none";
    let html = `<div class="card"><div class="title">4.14 Tracepoints</div><div class="muted"><code>${esc(tp)}</code></div></div>`;
    if (data.avc_top && data.avc_top.length) {
      html += data.avc_top.map((item) => `
        <div class="card row-between">
          <code>${esc(item.signature)}</code>
          <span class="badge HIGH">${esc(item.count)}x</span>
        </div>
      `).join("");
    } else {
      html += `<div class="card muted">No recent AVC denials detected in kernel log buffer.</div>`;
    }
    list.innerHTML = html;
  }

  async function loadGuard() {
    const data = await runFlyJson("guard status");
    document.getElementById("guardMeta").textContent =
      `boot_count=${data.boot_count}/${data.max_boot_failures} | wave=${data.consecutive_rescues} | mode=${data.rescue_mode} | rescues=${data.rescue_triggers}`;
    const el = document.getElementById("guardDetails");
    el.innerHTML = `
      <div class="card">
        <div class="title">Protection State</div>
        <div class="muted">Last AVC count: ${esc(data.last_avc_count)} (threshold ${esc(data.avc_threshold)})</div>
        <div class="muted">Protected modules: <code>${esc((data.protected_modules || []).join(", "))}</code></div>
        <div class="muted">Rescue-disabled: <code>${esc((data.rescue_disabled || []).join(", ") || "none")}</code></div>
      </div>
    `;
  }

  async function loadOverlay() {
    const data = await runFlyJson("overlay list");
    document.getElementById("overlayMeta").textContent =
      `${data.module_count} module(s) | ${data.conflict_count} conflict(s)`;
    const cbox = document.getElementById("conflictBox");
    cbox.innerHTML = (data.conflicts || []).map((c) => `
      <div class="card">
        <div class="row-between"><strong>Mount Conflict</strong><span class="badge CRITICAL">OVERLAP</span></div>
        <div class="muted"><code>${esc(c.path)}</code> &larr; ${esc(c.modules.join(", "))}</div>
      </div>
    `).join("");

    const list = document.getElementById("overlayList");
    list.innerHTML = (data.modules || []).map((m) => {
      const canToggle = m.id !== "flyksu" && !m.disabled && m.file_count > 0;
      const nextFlag = m.skip_mount ? "--mount" : "--skip-mount";
      const btnLabel = m.skip_mount ? "Enable Mount" : "Skip Mount";
      return `
        <div class="card row-between">
          <div>
            <strong>${esc(m.name)}</strong> <span class="badge ${esc(m.state)}">${esc(m.state)}</span>
            <div class="muted"><code>${esc(m.id)}</code> &middot; ${esc(m.file_count)} file(s) &middot; [${esc((m.partitions || []).join(", "))}]</div>
          </div>
          ${canToggle ? `<button class="btn toggle-mod" data-id="${esc(m.id)}" data-flag="${nextFlag}">${btnLabel}</button>` : ""}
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
          toast(`Updated ${id} (${flag}). Reboot to apply mounts.`);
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
    await loadLogs("guard");
  }

  async function saveSettings() {
    const protectedVal = document.getElementById("cfgProtected").value.trim();
    if (!SAFE_CSV.test(protectedVal)) {
      toast("Invalid characters in protected modules");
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
    toast("Settings saved");
    await loadSettings();
  }

  async function loadLogs(source) {
    const src = source === "watch" ? "watch" : "guard";
    const data = await runFlyJson(`logs --source ${src} --tail 50`);
    const box = document.getElementById("logView");
    box.textContent = (data.lines && data.lines.length)
      ? data.lines.join("\n")
      : `No entries yet in ${data.path}`;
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
      document.getElementById("subtitle").textContent = "Run inside KernelSU Manager WebUI";
    }
  }

  document.querySelectorAll(".tab").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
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
      toast("Audit JSON copied");
    } catch (_) {
      toast("Clipboard unavailable in this WebView");
    }
  });
  document.getElementById("propsPreviewBtn").addEventListener("click", () => loadProps(false).catch((e) => toast(e.message)));
  document.getElementById("propsSyncBtn").addEventListener("click", () => loadProps(true).catch((e) => toast(e.message)));
  document.getElementById("watchSnapBtn").addEventListener("click", () => loadWatch().catch((e) => toast(e.message)));
  document.getElementById("guardResetBtn").addEventListener("click", async () => {
    try { await runFlyJson("guard reset"); toast("Boot counter reset"); await loadGuard(); }
    catch (e) { toast(e.message); }
  });
  document.getElementById("guardRecoverBtn").addEventListener("click", async () => {
    try {
      const res = await runFlyJson("guard recover");
      toast(`Recovered ${(res.recovered_modules || []).length} module(s)`);
      await loadGuard();
    } catch (e) { toast(e.message); }
  });
  document.getElementById("profileStealthBtn").addEventListener("click", async () => {
    try { await runFlyJson("overlay profile apply stealth"); toast("Minimal profile applied (reboot required)"); await loadOverlay(); }
    catch (e) { toast(e.message); }
  });
  document.getElementById("profileFullBtn").addEventListener("click", async () => {
    try { await runFlyJson("overlay profile apply full"); toast("Full profile applied (reboot required)"); await loadOverlay(); }
    catch (e) { toast(e.message); }
  });
  document.getElementById("saveCfgBtn").addEventListener("click", () => saveSettings().catch((e) => toast(e.message)));
  document.getElementById("logGuardBtn").addEventListener("click", () => loadLogs("guard").catch((e) => toast(e.message)));
  document.getElementById("logWatchBtn").addEventListener("click", () => loadLogs("watch").catch((e) => toast(e.message)));

  refreshActive();
})();
