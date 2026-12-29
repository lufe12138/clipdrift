(() => {
  "use strict";

  // ==================== Native Rust WebView RPC Bridge ====================
  let nextRpcId = 1;
  const pendingRpc = new Map();

  window.__clipdriftReply = (resp) => {
    const entry = pendingRpc.get(resp.id);
    if (!entry) return;
    pendingRpc.delete(resp.id);
    if (resp.ok) {
      entry.resolve(resp.data);
    } else {
      entry.reject(new Error(resp.error || "操作失败"));
    }
  };

  window.__clipdriftEvent = (ev) => {
    if (!ev || typeof ev !== "object") return;
    if (ev.event === "update_progress") {
      state.updateProgress = {
        stage: ev.stage || "downloading",
        downloaded_bytes: ev.downloaded_bytes || 0,
        total_bytes: ev.total_bytes || null,
        percent: typeof ev.percent === "number" ? ev.percent : null,
        message: ev.message || "正在处理更新...",
      };
      renderGeneralView();
    }
  };

  const hasNativeHost = Boolean(
    window.ipc && typeof window.ipc.postMessage === "function"
  );

  function invoke(action, payload = {}) {
    if (!hasNativeHost) {
      return invokeBrowserPreviewMock(action, payload);
    }
    return new Promise((resolve, reject) => {
      const id = nextRpcId++;
      pendingRpc.set(id, { resolve, reject });
      window.ipc.postMessage(JSON.stringify({ id, action, payload }));
    });
  }

  // ==================== Application State ====================
  // 严格遵守 AGENTS.md 红线：
  // 1) render*() 仅负责非表单视觉状态更新，绝不覆写用户正在输入的 <input>/<textarea>/<select> 值；
  // 2) 输入框回填仅在 bootstrap() 及显式保存成功后通过专门的 hydrate*() 执行；
  // 3) 测试或保存失败绝不清空用户输入，仅在保存成功后清空敏感密码/口令框。
  const state = {
    activeTab: "channel",
    version: "0.3.0",
    platform: "macos",
    systemDark: false,
    autostart: false,
    needsOnboarding: true,
    defaultManifestUrl: "",
    isInstalledMode: false,
    uninstallMode: "portable",
    appDataDirDisplay: "",
    selectedMode: "webdav",
    selectedAccent: "teal",
    config: null,
    credentials: {
      has_passphrase: false,
      has_webdav_password: false,
      has_relay_token: false,
      key_fingerprint: null,
    },
    diagnostics: {
      daemon_online: false,
      daemon: null,
      logs_dir_display: "",
      logs_bytes: 0,
      logs_cap_bytes: 4 * 1024 * 1024,
      log_lines: [],
      report_markdown: "",
    },
    editingWebdavSecret: true,
    editingRelaySecret: true,
    editingPassphrase: true,
    previewFingerprint: null,
    channelFeedback: null,
    securityFeedback: null,
    diagFeedback: null,
    generalFeedback: null,
    updateFeedback: null,
    uninstallFeedback: null,
    updateResult: null,
    updateProgress: null,
    confirmingUninstall: false,
    logFilter: "all",
    busyAction: null,
    copySuccessFlash: false,
    testSuccessFlash: false,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  // ==================== Explicit Form Hydration (Only on Bootstrap / Save Success) ====================
  function hydrateAllFormsFromConfig() {
    if (!state.config) return;
    hydrateChannelForm();
    hydrateSecurityForm();
    hydrateGeneralForm();
  }

  function hydrateChannelForm() {
    const cfg = state.config;
    if (!cfg) return;
    state.selectedMode = cfg.mode || "webdav";
    $("#webdav-url").value = cfg.webdav.endpoint_url || "";
    $("#webdav-username").value = cfg.webdav.username || "";
    const pollStr = String(cfg.webdav.poll_interval_secs || 5);
    const pollSelect = $("#webdav-poll-secs");
    if (Array.from(pollSelect.options).some((o) => o.value === pollStr)) {
      pollSelect.value = pollStr;
    } else {
      pollSelect.value = "5";
    }
    $("#relay-url").value = cfg.relay.endpoint_url || "";
    $("#relay-room").value = cfg.relay.room_id || "main";

    // 清空敏感凭据框，若系统凭据库已有保存则默认折叠为安全状态条
    $("#webdav-password").value = "";
    $("#relay-token").value = "";
    $("#onboard-passphrase").value = "";
    state.editingWebdavSecret = !state.credentials.has_webdav_password;
    state.editingRelaySecret = !state.credentials.has_relay_token;
  }

  function hydrateSecurityForm() {
    const cfg = state.config;
    if (!cfg) return;
    $("#sec-passphrase").value = "";
    state.previewFingerprint = null;
    state.editingPassphrase = !state.credentials.has_passphrase;

    const textKib = Math.max(16, Math.round((cfg.privacy.max_text_bytes || 262144) / 1024));
    const imgMib = Math.max(1, Math.round((cfg.privacy.max_image_bytes || 10485760) / (1024 * 1024)));
    $("#max-text-kib").value = String(textKib);
    $("#max-image-mib").value = String(imgMib);
    $("#pause-hotkey").value = cfg.pause_hotkey || "";
    $("#excluded-apps").value = (cfg.privacy.excluded_apps || []).join("\n");
  }

  function hydrateGeneralForm() {
    const cfg = state.config;
    if (!cfg) return;
    $("#device-name").value = cfg.device_name || "";
    $("#autostart-toggle").checked = Boolean(state.autostart);
    $("#theme-select").value = cfg.theme || "system";
    state.selectedAccent = cfg.accent || "teal";
    hydrateUpdatePrefsForm();
  }

  function hydrateUpdatePrefsForm() {
    const cfg = state.config;
    if (!cfg) return;
    const upd = cfg.updates || {};
    $("#update-auto-check").checked = upd.auto_check !== false;
    $("#update-manifest-url").value = upd.custom_manifest_url || "";
  }

  // ==================== Pure Visual Renderers (Never Overwrite Input Values) ====================
  function applyThemeAttributes() {
    const themePref = state.config ? state.config.theme : "system";
    const isDark =
      themePref === "dark" || (themePref === "system" && state.systemDark);
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
    document.documentElement.setAttribute("data-accent", state.selectedAccent || "teal");
  }

  function renderApp() {
    applyThemeAttributes();
    $("#app-version").textContent = `v${state.version}`;
    renderTabs();
    renderTopbar();
    renderChannelView();
    renderSecurityView();
    renderDiagnosticsView();
    renderGeneralView();
  }

  function renderTabs() {
    $$(".nav-item").forEach((btn) => {
      const active = btn.dataset.tab === state.activeTab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    ["channel", "security", "diagnostics", "general"].forEach((tab) => {
      const el = $(`#view-${tab}`);
      if (el) el.classList.toggle("hidden", tab !== state.activeTab);
    });
  }

  function renderTopbar() {
    const textEl = $("#daemon-status-text");
    const memEl = $("#daemon-mem-badge");
    const btnStart = $("#btn-start-daemon");
    const btnPull = $("#btn-pull-now");
    const btnPause = $("#btn-toggle-pause");

    const d = state.diagnostics.daemon;

    if (!state.diagnostics.daemon_online || !d) {
      textEl.textContent = "后台守护当前未运行";
      memEl.classList.add("hidden");
      btnStart.classList.remove("hidden");
      btnPull.classList.add("hidden");
      btnPause.classList.add("hidden");
      return;
    }

    btnStart.classList.add("hidden");
    btnPull.classList.remove("hidden");
    btnPause.classList.remove("hidden");

    textEl.textContent = `守护运行中 · ${d.status_text || "在线"}`;
    const memBytes = d.memory_bytes || d.rss_bytes || 0;
    if (memBytes > 0) {
      memEl.textContent = `${(memBytes / (1024 * 1024)).toFixed(2)} MiB`;
      memEl.classList.remove("hidden");
    } else {
      memEl.classList.add("hidden");
    }

    btnPause.textContent = d.paused ? "恢复同步" : "暂停同步";
    btnPull.disabled = Boolean(d.paused);
  }

  function renderChannelView() {
    $("#onboarding-banner").classList.toggle("hidden", !state.needsOnboarding);

    $$(".mode-card").forEach((card) => {
      const selected = card.dataset.mode === state.selectedMode;
      card.classList.toggle("selected", selected);
      card.setAttribute("aria-checked", selected ? "true" : "false");
    });

    $("#panel-webdav").classList.toggle("hidden", state.selectedMode !== "webdav");
    $("#panel-relay").classList.toggle("hidden", state.selectedMode !== "relay");

    // 折叠/展开已保存凭据状态条（不触碰 input.value）
    const showWebdavSaved =
      state.credentials.has_webdav_password && !state.editingWebdavSecret;
    $("#webdav-secret-saved").classList.toggle("hidden", !showWebdavSaved);
    $("#webdav-secret-editor").classList.toggle("hidden", showWebdavSaved);

    const showRelaySaved =
      state.credentials.has_relay_token && !state.editingRelaySecret;
    $("#relay-secret-saved").classList.toggle("hidden", !showRelaySaved);
    $("#relay-secret-editor").classList.toggle("hidden", showRelaySaved);

    const showQuickPass = !state.credentials.has_passphrase;
    $("#quick-passphrase-block").classList.toggle("hidden", !showQuickPass);
    $("#onboard-fp-badge").textContent =
      state.previewFingerprint || state.credentials.key_fingerprint || "----";

    renderFeedbackBanner("#channel-feedback", state.channelFeedback);

    $("#btn-test-channel").disabled = state.busyAction !== null;
    $("#btn-save-channel").disabled = state.busyAction !== null;
    $("#btn-test-channel").textContent =
      state.busyAction === "test"
        ? "正在探测连接..."
        : state.testSuccessFlash
          ? "✓ 连接正常"
          : "测试连接";
    $("#btn-save-channel").textContent =
      state.busyAction === "save_channel" ? "正在保存..." : "保存通道并生效";
  }

  function renderSecurityView() {
    const activeFp =
      state.previewFingerprint || state.credentials.key_fingerprint;
    $("#sec-fp-badge").textContent = activeFp || "未设置口令";

    const showPassSaved =
      state.credentials.has_passphrase && !state.editingPassphrase;
    $("#passphrase-saved").classList.toggle("hidden", !showPassSaved);
    $("#passphrase-editor").classList.toggle("hidden", showPassSaved);

    renderFeedbackBanner("#security-feedback", state.securityFeedback);
    $("#btn-save-security").disabled = state.busyAction !== null;
  }

  function renderDiagnosticsView() {
    const diag = state.diagnostics;
    const d = diag.daemon;

    if (diag.daemon_online && d) {
      $("#diag-health").textContent = d.status_text;
      $("#diag-pid").textContent = `PID ${d.pid} · v${d.version}`;
      const memBytes = d.memory_bytes || d.rss_bytes || 0;
      $("#diag-memory").textContent =
        memBytes > 0 ? `${(memBytes / (1024 * 1024)).toFixed(2)} MiB` : "< 3.0 MiB";
      $("#diag-fingerprint").textContent =
        d.key_fingerprint || state.credentials.key_fingerprint || "未设置";
      $("#diag-mode").textContent =
        d.mode === "relay" ? "通道：自建中继 (WSS)" : "通道：WebDAV (HTTPS)";
    } else {
      $("#diag-health").textContent = "守护离线";
      $("#diag-pid").textContent = "点击右上角可启动后台守护";
      $("#diag-memory").textContent = "0.00 MiB";
      $("#diag-fingerprint").textContent =
        state.credentials.key_fingerprint || "未设置";
      $("#diag-mode").textContent =
        state.config && state.config.mode === "relay"
          ? "配置通道：自建中继"
          : "配置通道：WebDAV";
    }

    const memSubEl = $("#diag-memory-sub");
    if (memSubEl) {
      memSubEl.textContent =
        state.platform === "macos"
          ? "活动监视器 · 零 WebView"
          : "专用工作集 · 目标 < 6 MiB";
    }

    $("#diag-log-size").textContent = formatBytes(diag.logs_bytes || 0);
    $("#diag-logs-path").textContent =
      diag.logs_dir_display || "~/Library/Application Support/ClipDrift/logs";
    $("#btn-copy-diag").textContent = state.copySuccessFlash
      ? "✓ 已复制诊断快照"
      : "一键复制诊断信息";

    renderFeedbackBanner("#diag-feedback", state.diagFeedback);

    // 最近 20 条脱敏同步事件
    const eventsContainer = $("#recent-events-list");
    const events = (d && d.recent_events) || [];
    if (events.length === 0) {
      eventsContainer.innerHTML =
        '<div class="empty-hint">本次守护运行期间暂无跨端同步动态（剪贴板正文永不记录）。</div>';
    } else {
      eventsContainer.innerHTML = events
        .map((ev) => {
          const isUp = ev.direction === "upload";
          const dirLabel = isUp ? "↑ 上传" : "↓ 接收";
          const kindLabel = ev.kind === "image" ? "PNG 图片" : "纯文本";
          const sizeLabel = formatBytes(ev.byte_len || 0);
          const peer = escapeHtml(ev.source_device_name || "设备");
          const timeStr = formatTimeHms(ev.timestamp_ms);
          return `<div class="event-row">
            <div class="event-main">
              <span class="dir-label">${dirLabel}</span>
              <span>${kindLabel} · ${sizeLabel}</span>
              <span class="muted-note">${isUp ? "本机发出" : `来自 ${peer}`}</span>
            </div>
            <span class="muted-note">${timeStr}</span>
          </div>`;
        })
        .join("");
    }

    // 滚动脱敏日志列表
    $$("[data-log-filter]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.logFilter === state.logFilter);
    });
    const rawLines = diag.log_lines || [];
    const filtered =
      state.logFilter === "warn"
        ? rawLines.filter(
            (l) => l.includes("[WARN]") || l.includes("[ERROR]") || l.includes("[FATAL]")
          )
        : rawLines;

    const logsBox = $("#rolling-logs-box");
    if (filtered.length === 0) {
      logsBox.innerHTML =
        '<div class="empty-hint">暂无匹配日志（平时静默闲置零刷盘，仅记录关键状态变更、警告与错误）。</div>';
    } else {
      logsBox.innerHTML = filtered
        .map((line) => {
          let cls = "log-line";
          if (line.includes("[ERROR]") || line.includes("[FATAL]")) cls += " error";
          else if (line.includes("[WARN]")) cls += " warn";
          return `<div class="${cls}">${escapeHtml(line)}</div>`;
        })
        .join("");
    }
  }

  function renderGeneralView() {
    if (state.config) {
      $("#device-id-readonly").textContent = state.config.device_id || "";
    }
    $$(".swatch").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.accent === state.selectedAccent);
    });
    renderFeedbackBanner("#general-feedback", state.generalFeedback);
    $("#btn-save-general").disabled = state.busyAction !== null;

    // 侧栏新版本角标（仅纯视觉状态）
    const hasNewVer = Boolean(state.updateResult && state.updateResult.update_available);
    $("#nav-update-pill").classList.toggle("hidden", !hasNewVer);

    // 软件更新状态展示（绝不覆写用户输入框值）
    $("#update-current-ver").textContent = `v${state.version}`;
    const lastSec =
      state.config && state.config.updates ? state.config.updates.last_check_unix_secs : 0;
    $("#update-last-checked").textContent = lastSec
      ? `上次检查：${formatUnixDateTime(lastSec)} · 仅在打开设置中心时按需联网`
      : "仅在打开此设置窗口时按需检查，关闭窗口零后台联网。";

    const btnCheck = $("#btn-check-update");
    const btnInstall = $("#btn-install-update");
    btnCheck.disabled = state.busyAction !== null;
    btnCheck.textContent =
      state.busyAction === "check_update" ? "正在检查..." : "检查更新";

    const detailEl = $("#update-detail-panel");
    if (hasNewVer) {
      const r = state.updateResult;
      detailEl.classList.remove("hidden");
      $("#update-new-tag").textContent = `发现新版 ${r.tag || `v${r.latest_version}`}`;
      const sizeText = r.installer_size_bytes ? formatBytes(r.installer_size_bytes) : "未知大小";
      const shaShort = r.installer_sha256 ? r.installer_sha256.slice(0, 12) : "--";
      $("#update-size-sha").textContent = `${sizeText} · SHA-256 ${shaShort}…`;
      $("#update-notes").textContent =
        r.notes && r.notes.trim()
          ? r.notes.trim()
          : "已通过官方清单验证安装包签名指纹，点击右上角即可安全下载并校验安装。";

      btnInstall.classList.remove("hidden");
      btnInstall.disabled = state.busyAction !== null;
      btnInstall.textContent =
        state.busyAction === "install_update"
          ? "正在下载校验..."
          : state.platform === "macos"
            ? `下载并打开 DMG (v${r.latest_version})`
            : `下载并安装 v${r.latest_version}`;
    } else {
      detailEl.classList.add("hidden");
      btnInstall.classList.add("hidden");
    }

    const progWrap = $("#update-progress-wrap");
    if (state.updateProgress) {
      progWrap.classList.remove("hidden");
      const p = state.updateProgress;
      const pct = typeof p.percent === "number" ? p.percent : 0;
      $("#update-progress-msg").textContent = p.message;
      $("#update-progress-pct").textContent =
        typeof p.percent === "number"
          ? `${pct}%`
          : formatBytes(p.downloaded_bytes || 0);
      const clampedPct = Math.max(0, Math.min(100, pct));
      $("#update-progress-fill").style.width = `${Math.max(4, clampedPct)}%`;
      const track = progWrap.querySelector(".progress-track");
      if (track) track.setAttribute("aria-valuenow", String(clampedPct));
    } else {
      progWrap.classList.add("hidden");
    }

    $("#btn-save-update-prefs").disabled = state.busyAction !== null;
    renderFeedbackBanner("#update-feedback", state.updateFeedback);

    // 干净卸载文案与二次确认条
    const modeDescEl = $("#uninstall-mode-desc");
    const dataRowEl = $("#uninstall-data-row");
    if (state.uninstallMode === "macos_app_bundle") {
      modeDescEl.textContent =
        "将优雅停止后台守护、移除 LaunchAgents 开机自启、清除系统钥匙串中全部 3 项凭据，并将 ClipDrift.app 安全移入废纸篓。";
      dataRowEl.classList.remove("hidden");
    } else if (state.uninstallMode === "windows_installer") {
      modeDescEl.textContent =
        "将先停止后台守护进程，再自动启动 Windows 标准卸载向导（可在向导中选择是否保留本地配置与日志）。";
      dataRowEl.classList.add("hidden");
    } else {
      modeDescEl.textContent =
        "当前为绿色便携运行模式：将停止后台守护、移除开机自启并清除系统凭据，随后打开程序所在目录便于直接删除。";
      dataRowEl.classList.remove("hidden");
    }
    $("#uninstall-data-path").textContent = state.appDataDirDisplay
      ? `数据目录：${state.appDataDirDisplay}（包含配置、单实例锁与 logs/ 滚动日志）`
      : "将清理本地配置与 logs/ 滚动日志。";

    $("#btn-uninstall-trigger").disabled = state.busyAction !== null;
    $("#uninstall-confirm-bar").classList.toggle("hidden", !state.confirmingUninstall);
    $("#btn-uninstall-confirm").disabled = state.busyAction !== null;
    $("#btn-uninstall-confirm").textContent =
      state.busyAction === "uninstall" ? "正在卸载..." : "确认卸载";
    renderFeedbackBanner("#uninstall-feedback", state.uninstallFeedback);
  }

  function renderFeedbackBanner(selector, fb) {
    const el = $(selector);
    if (!fb) {
      el.classList.add("hidden");
      el.textContent = "";
      return;
    }
    el.className = `feedback-banner ${fb.ok ? "ok" : "err"}`;
    el.textContent = fb.text;
  }

  // ==================== Actions & Event Handlers ====================
  function applyBootstrapPayload(data, shouldHydrateForms) {
    state.version = data.version || state.version;
    state.platform = data.platform || state.platform;
    state.systemDark = Boolean(data.system_dark);
    state.autostart = Boolean(data.autostart);
    state.needsOnboarding = Boolean(data.needs_onboarding);
    state.defaultManifestUrl = data.default_manifest_url || state.defaultManifestUrl;
    state.isInstalledMode = Boolean(data.is_installed_mode);
    state.uninstallMode = data.uninstall_mode || state.uninstallMode;
    state.appDataDirDisplay = data.app_data_dir_display || state.appDataDirDisplay;
    state.config = data.config;
    state.credentials = data.credentials;
    state.diagnostics = data.diagnostics;
    if (shouldHydrateForms) {
      hydrateAllFormsFromConfig();
    }
    renderApp();
  }

  function collectChannelPayload() {
    return {
      mode: state.selectedMode,
      webdav_url: $("#webdav-url").value,
      webdav_username: $("#webdav-username").value,
      webdav_poll_secs: Number($("#webdav-poll-secs").value || 5),
      webdav_password: $("#webdav-password").value,
      relay_url: $("#relay-url").value,
      relay_room: $("#relay-room").value,
      relay_token: $("#relay-token").value,
      sync_passphrase: $("#onboard-passphrase").value,
    };
  }

  let fpTimer = null;
  function scheduleFingerprintPreview(rawPassphrase) {
    clearTimeout(fpTimer);
    if (!rawPassphrase || !rawPassphrase.trim()) {
      state.previewFingerprint = null;
      renderChannelView();
      renderSecurityView();
      return;
    }
    fpTimer = setTimeout(async () => {
      try {
        const res = await invoke("preview_fingerprint", { passphrase: rawPassphrase });
        state.previewFingerprint = res.fingerprint || null;
        renderChannelView();
        renderSecurityView();
      } catch (_) {
        // 静默忽略预览异常
      }
    }, 220);
  }

  function bindEvents() {
    $$(".nav-item").forEach((btn) => {
      btn.addEventListener("click", async () => {
        state.activeTab = btn.dataset.tab;
        renderTabs();
        if (state.activeTab === "diagnostics") {
          try {
            state.diagnostics = await invoke("get_diagnostics");
            renderTopbar();
            renderDiagnosticsView();
          } catch (_) {}
        }
      });
    });

    $$(".mode-card").forEach((card) => {
      card.addEventListener("click", () => {
        state.selectedMode = card.dataset.mode;
        state.channelFeedback = null;
        renderChannelView();
      });
    });

    $("#btn-edit-webdav-secret").addEventListener("click", () => {
      state.editingWebdavSecret = true;
      renderChannelView();
      $("#webdav-password").focus();
    });

    $("#btn-edit-relay-secret").addEventListener("click", () => {
      state.editingRelaySecret = true;
      renderChannelView();
      $("#relay-token").focus();
    });

    $("#btn-edit-passphrase").addEventListener("click", () => {
      state.editingPassphrase = true;
      renderSecurityView();
      $("#sec-passphrase").focus();
    });

    $("#onboard-passphrase").addEventListener("input", (e) => {
      scheduleFingerprintPreview(e.target.value);
    });
    $("#sec-passphrase").addEventListener("input", (e) => {
      scheduleFingerprintPreview(e.target.value);
    });

    $("#btn-test-channel").addEventListener("click", async () => {
      state.busyAction = "test";
      state.channelFeedback = null;
      renderChannelView();
      try {
        const res = await invoke("test_connection", collectChannelPayload());
        state.channelFeedback = { ok: true, text: `连接测试成功：${res.message}` };
        state.testSuccessFlash = true;
        setTimeout(() => {
          state.testSuccessFlash = false;
          renderChannelView();
        }, 1800);
      } catch (err) {
        // 失败绝不清空用户输入，常驻显示完整可复制中文报错与状态码
        state.channelFeedback = { ok: false, text: `连接测试未通过：${err.message}` };
      } finally {
        state.busyAction = null;
        renderChannelView();
      }
    });

    $("#btn-save-channel").addEventListener("click", async () => {
      state.busyAction = "save_channel";
      state.channelFeedback = null;
      renderChannelView();
      try {
        const data = await invoke("save_channel", collectChannelPayload());
        state.version = data.version || state.version;
        state.needsOnboarding = Boolean(data.needs_onboarding);
        state.config = data.config;
        state.credentials = data.credentials;
        state.diagnostics = data.diagnostics;
        state.previewFingerprint = null;
        // 仅在保存成功后清空敏感密码框并重新回填当前通道表单
        hydrateChannelForm();
        hydrateSecurityForm();
        state.channelFeedback = {
          ok: true,
          text: "同步通道配置与凭据已安全保存，并已通知后台守护进程立即生效。",
        };
      } catch (err) {
        state.channelFeedback = { ok: false, text: `保存失败：${err.message}` };
      } finally {
        state.busyAction = null;
        renderApp();
      }
    });

    $("#btn-save-security").addEventListener("click", async () => {
      state.busyAction = "save_security";
      state.securityFeedback = null;
      renderSecurityView();
      try {
        const lines = $("#excluded-apps")
          .value.split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean);
        const data = await invoke("save_security_privacy", {
          passphrase: $("#sec-passphrase").value,
          max_text_kib: Number($("#max-text-kib").value || 256),
          max_image_mib: Number($("#max-image-mib").value || 10),
          pause_hotkey: $("#pause-hotkey").value,
          excluded_apps: lines,
        });
        state.needsOnboarding = Boolean(data.needs_onboarding);
        state.config = data.config;
        state.credentials = data.credentials;
        state.diagnostics = data.diagnostics;
        hydrateSecurityForm();
        state.securityFeedback = {
          ok: true,
          text: "端到端加密口令与隐私护栏设置已保存生效。",
        };
      } catch (err) {
        state.securityFeedback = { ok: false, text: `保存失败：${err.message}` };
      } finally {
        state.busyAction = null;
        renderApp();
      }
    });

    $("#theme-select").addEventListener("change", (e) => {
      if (state.config) {
        state.config.theme = e.target.value;
        applyThemeAttributes();
      }
      e.target.blur();
    });

    $$(".swatch").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.selectedAccent = btn.dataset.accent;
        applyThemeAttributes();
        renderGeneralView();
      });
    });

    $("#btn-save-general").addEventListener("click", async () => {
      state.busyAction = "save_general";
      state.generalFeedback = null;
      renderGeneralView();
      try {
        const data = await invoke("save_general", {
          device_name: $("#device-name").value,
          theme: $("#theme-select").value,
          accent: state.selectedAccent,
          autostart: $("#autostart-toggle").checked,
        });
        state.autostart = Boolean(data.autostart);
        state.config = data.config;
        state.diagnostics = data.diagnostics;
        hydrateGeneralForm();
        state.generalFeedback = { ok: true, text: "通用与外观设置已保存生效。" };
      } catch (err) {
        state.generalFeedback = { ok: false, text: `保存失败：${err.message}` };
      } finally {
        state.busyAction = null;
        renderApp();
      }
    });

    // 软件更新与镜像偏好
    $("#btn-check-update").addEventListener("click", () => {
      runCheckUpdate(false);
    });

    $("#btn-save-update-prefs").addEventListener("click", async () => {
      state.busyAction = "save_update_prefs";
      state.updateFeedback = null;
      renderGeneralView();
      try {
        const data = await invoke("save_update_prefs", {
          auto_check: $("#update-auto-check").checked,
          custom_manifest_url: $("#update-manifest-url").value,
        });
        state.config = data.config;
        hydrateUpdatePrefsForm();
        state.updateFeedback = { ok: true, text: "远程更新设置已保存生效。" };
      } catch (err) {
        // 校验失败绝不清空用户输入的镜像地址
        state.updateFeedback = { ok: false, text: `保存更新设置失败：${err.message}` };
      } finally {
        state.busyAction = null;
        renderGeneralView();
      }
    });

    $("#btn-install-update").addEventListener("click", async () => {
      const r = state.updateResult;
      if (!r || !r.update_available) return;
      state.busyAction = "install_update";
      state.updateFeedback = null;
      state.updateProgress = {
        stage: "downloading",
        downloaded_bytes: 0,
        total_bytes: r.installer_size_bytes || null,
        percent: 0,
        message: "正在准备下载并流式核验 SHA-256 指纹...",
      };
      renderGeneralView();
      try {
        const res = await invoke("install_update", {
          installer_url: r.installer_url,
          expected_sha256: r.installer_sha256,
          version: r.latest_version,
          silent: Boolean(state.isInstalledMode),
        });
        state.updateFeedback = {
          ok: true,
          text: res.message || "已完成 SHA-256 核验并启动安装程序。",
        };
      } catch (err) {
        state.updateProgress = null;
        state.updateFeedback = { ok: false, text: `下载或校验更新失败：${err.message}` };
      } finally {
        state.busyAction = null;
        renderGeneralView();
      }
    });

    // 干净卸载二次确认
    $("#btn-uninstall-trigger").addEventListener("click", () => {
      state.confirmingUninstall = !state.confirmingUninstall;
      state.uninstallFeedback = null;
      renderGeneralView();
    });

    $("#btn-uninstall-cancel").addEventListener("click", () => {
      state.confirmingUninstall = false;
      renderGeneralView();
    });

    $("#btn-uninstall-confirm").addEventListener("click", async () => {
      state.busyAction = "uninstall";
      state.uninstallFeedback = null;
      renderGeneralView();
      try {
        const res = await invoke("perform_uninstall", {
          remove_user_data: Boolean($("#uninstall-remove-data").checked),
        });
        state.confirmingUninstall = false;
        state.uninstallFeedback = {
          ok: true,
          text: res.message || "已完成卸载清理，窗口即将关闭...",
        };
      } catch (err) {
        state.uninstallFeedback = { ok: false, text: `卸载未完成：${err.message}` };
      } finally {
        state.busyAction = null;
        renderGeneralView();
      }
    });

    // 顶栏守护控制动作
    $("#btn-start-daemon").addEventListener("click", async () => {
      try {
        const data = await invoke("daemon_control", { op: "start" });
        applyBootstrapPayload(data, false);
      } catch (err) {
        state.diagFeedback = { ok: false, text: `启动后台守护失败：${err.message}` };
        renderDiagnosticsView();
      }
    });

    $("#btn-pull-now").addEventListener("click", async () => {
      try {
        const data = await invoke("daemon_control", { op: "pull_now" });
        applyBootstrapPayload(data, false);
      } catch (err) {
        state.channelFeedback = { ok: false, text: `拉取失败：${err.message}` };
        renderChannelView();
      }
    });

    $("#btn-toggle-pause").addEventListener("click", async () => {
      const curPaused =
        state.diagnostics.daemon && state.diagnostics.daemon.paused;
      try {
        const data = await invoke("daemon_control", {
          op: curPaused ? "resume" : "pause",
        });
        applyBootstrapPayload(data, false);
      } catch (err) {
        state.channelFeedback = { ok: false, text: `操作失败：${err.message}` };
        renderChannelView();
      }
    });

    // 诊断与日志按钮
    $("#btn-copy-diag").addEventListener("click", async () => {
      try {
        const fresh = await invoke("get_diagnostics");
        state.diagnostics = fresh;
        const text = fresh.report_markdown || "";
        await copyTextReliable(text);
        state.copySuccessFlash = true;
        setTimeout(() => {
          state.copySuccessFlash = false;
          renderDiagnosticsView();
        }, 1800);
        state.diagFeedback = {
          ok: true,
          text: "已复制完整脱敏诊断快照（不含密码、个人账号路径与剪贴板正文），可直接粘贴至 Issue。",
        };
      } catch (err) {
        state.diagFeedback = {
          ok: false,
          text: `复制诊断信息失败：${err.message}`,
        };
      }
      renderTopbar();
      renderDiagnosticsView();
    });

    $("#btn-open-logs").addEventListener("click", async () => {
      try {
        await invoke("open_logs_dir");
      } catch (err) {
        state.diagFeedback = {
          ok: false,
          text: `打开日志文件夹失败：${err.message}`,
        };
        renderDiagnosticsView();
      }
    });

    $("#btn-refresh-diag").addEventListener("click", async () => {
      try {
        state.diagnostics = await invoke("get_diagnostics");
        state.diagFeedback = null;
        renderTopbar();
        renderDiagnosticsView();
      } catch (err) {
        state.diagFeedback = { ok: false, text: `刷新失败：${err.message}` };
        renderDiagnosticsView();
      }
    });

    $("#btn-clear-logs").addEventListener("click", async () => {
      try {
        const res = await invoke("clear_logs");
        state.diagnostics = res.diagnostics;
        state.diagFeedback = {
          ok: true,
          text: `已清空本地滚动日志（释放 ${formatBytes(res.freed_bytes || 0)}）。`,
        };
        renderDiagnosticsView();
      } catch (err) {
        state.diagFeedback = { ok: false, text: `清空日志失败：${err.message}` };
        renderDiagnosticsView();
      }
    });

    $$("[data-log-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.logFilter = btn.dataset.logFilter;
        renderDiagnosticsView();
      });
    });
  }

  async function copyTextReliable(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    document.body.removeChild(ta);
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  async function runCheckUpdate(silentAuto) {
    if (!silentAuto) {
      state.busyAction = "check_update";
      state.updateFeedback = null;
      state.updateProgress = null;
      renderGeneralView();
    }
    try {
      const manifestInput = silentAuto ? "" : $("#update-manifest-url").value;
      const res = await invoke("check_update", { manifest_url: manifestInput });
      state.updateResult = res.result || null;
      if (state.config) {
        state.config.updates = state.config.updates || {};
        if (res.last_check_unix_secs) {
          state.config.updates.last_check_unix_secs = res.last_check_unix_secs;
        }
      }
      if (!silentAuto && state.updateResult) {
        if (state.updateResult.update_available) {
          state.updateFeedback = {
            ok: true,
            text: `发现新版本 v${state.updateResult.latest_version}（已读取官方 SHA-256 指纹），点击右上角即可安全下载安装。`,
          };
        } else {
          state.updateFeedback = {
            ok: true,
            text: `当前已是最新版本（v${state.updateResult.current_version}）。`,
          };
        }
      }
    } catch (err) {
      if (!silentAuto) {
        state.updateFeedback = { ok: false, text: `检查更新失败：${err.message}` };
      }
    } finally {
      if (!silentAuto) {
        state.busyAction = null;
      }
      renderGeneralView();
    }
  }

  function formatTimeHms(tsMs) {
    if (!tsMs) return "--:--:--";
    const d = new Date(tsMs);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function formatUnixDateTime(unixSecs) {
    if (!unixSecs) return "尚未检查";
    const d = new Date(unixSecs * 1000);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // ==================== Standalone Browser Preview Fallback (Only When Not In Wry) ====================
  function invokeBrowserPreviewMock(action, payload) {
    const mockReport = [
      "### ClipDrift 脱敏诊断快照",
      "",
      "- **版本 / 平台**：`v0.3.0` (`macos/aarch64`)",
      "- **后台守护状态**：在线 (`PID 4821` · `Relay 实时在线` · 常驻内存 `3.12 MiB`)",
      "- **同步模式**：`Relay`（端点：`https://relay.lan.internal:8443`，轮询/心跳：`30s`）",
      "- **端到端加密口令**：已就绪（核对短指纹：`A7F3-9C12`）",
      "- **滚动日志目录**：`~/Library/Application Support/ClipDrift/logs`（`1.4 KiB` / `4.0 MiB` 封顶）",
    ].join("\n");

    if (action === "bootstrap") {
      return Promise.resolve({
        version: "0.3.0",
        platform: "macos",
        arch: "aarch64",
        initial_tab: "channel",
        system_dark: false,
        autostart: true,
        needs_onboarding: false,
        default_manifest_url:
          "https://github.com/lufe12138/clipdrift/releases/latest/download/latest.json",
        is_installed_mode: true,
        uninstall_mode: "macos_app_bundle",
        app_data_dir_display: "~/Library/Application Support/ClipDrift",
        auto_check_due: false,
        config: {
          version: 3,
          device_id: "dev-8f3c1a2e4b907d112233445566778899",
          device_name: "Lufe-MacBook",
          mode: "relay",
          paused: false,
          theme: "light",
          accent: "teal",
          pause_hotkey: "CmdOrCtrl+Shift+P",
          webdav: {
            endpoint_url: "https://dav.jianguoyun.com/dav/ClipDrift/",
            username: "user@example.com",
            poll_interval_secs: 10,
          },
          relay: {
            endpoint_url: "https://relay.lan.internal:8443",
            room_id: "main",
            heartbeat_secs: 30,
          },
          privacy: {
            max_text_bytes: 262144,
            max_image_bytes: 10485760,
            excluded_apps: ["com.1password.1password", "KeePassXC.exe"],
          },
          kdf_salt_b64: "q83vAAAAAAAAAAAAAAAAAA==",
          updates: {
            auto_check: true,
            custom_manifest_url: "",
            last_check_unix_secs: Math.floor(Date.now() / 1000) - 3600,
          },
        },
        credentials: {
          has_passphrase: true,
          has_webdav_password: true,
          has_relay_token: true,
          key_fingerprint: "A7F3-9C12",
        },
        diagnostics: {
          daemon_online: true,
          daemon: {
            version: "0.3.0",
            pid: 4821,
            mode: "relay",
            health: "connected",
            status_text: "Relay 实时在线",
            paused: false,
            key_fingerprint: "A7F3-9C12",
            memory_bytes: 3271552,
            rss_bytes: 4194304,
            latest_summary_label: "最近：↓ 来自 Office-PC · PNG 图片 418.2 KB",
            recent_events: [
              {
                event_id: "01JGQX9K2M",
                direction: "download",
                kind: "image",
                byte_len: 428236,
                source_device_name: "Office-PC",
                timestamp_ms: Date.now() - 45000,
              },
              {
                event_id: "01JGQX8A1B",
                direction: "upload",
                kind: "text",
                byte_len: 184,
                source_device_name: "Lufe-MacBook",
                timestamp_ms: Date.now() - 180000,
              },
            ],
          },
          logs_dir_display: "~/Library/Application Support/ClipDrift/logs",
          logs_bytes: 1420,
          logs_cap_bytes: 4 * 1024 * 1024,
          log_lines: [
            "[2026-12-29 08:52:10] [INFO] [clipdriftd] Relay 长连接已建立",
            "[2026-12-29 08:51:04] [INFO] [clipdriftd] 检测到系统敏感标记（org.nspasteboard.ConcealedType），已跳过上传",
            "[2026-12-29 08:50:00] [INFO] [clipdriftd] 后台守护启动 v0.3.0 (macos/aarch64, mode=Relay)",
          ],
          report_markdown: mockReport,
        },
      });
    }
    if (action === "get_diagnostics") {
      return Promise.resolve(state.diagnostics);
    }
    if (action === "preview_fingerprint") {
      return Promise.resolve({ fingerprint: "B8E4-1D09" });
    }
    if (action === "test_connection") {
      return Promise.resolve({ message: "浏览器预览模拟：通道鉴权正常（HTTP 200）" });
    }
    if (action === "check_update") {
      return Promise.resolve({
        last_check_unix_secs: Math.floor(Date.now() / 1000),
        result: {
          current_version: state.version,
          latest_version: "0.3.1",
          tag: "v0.3.1",
          update_available: true,
          published_at: "2026-12-29T10:00:00Z",
          notes: "示例发布说明：优化 WebDAV 限流退避提示，并支持 SHA-256 强校验升级。",
          release_url: "https://github.com/lufe12138/clipdrift/releases/tag/v0.3.1",
          installer_url: "https://github.com/lufe12138/clipdrift/releases/download/v0.3.1/ClipDrift-macos-arm64.dmg",
          installer_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          installer_size_bytes: 2450000,
          is_installed_mode: true,
          manifest_url: state.defaultManifestUrl,
        },
      });
    }
    if (action === "save_update_prefs") {
      return Promise.resolve({
        ...state,
        config: {
          ...state.config,
          updates: {
            ...(state.config.updates || {}),
            auto_check: Boolean(payload.auto_check),
            custom_manifest_url: payload.custom_manifest_url || "",
          },
        },
      });
    }
    return Promise.resolve({
      version: state.version,
      platform: state.platform,
      system_dark: state.systemDark,
      autostart: payload.autostart ?? state.autostart,
      needs_onboarding: false,
      default_manifest_url: state.defaultManifestUrl,
      is_installed_mode: state.isInstalledMode,
      uninstall_mode: state.uninstallMode,
      app_data_dir_display: state.appDataDirDisplay,
      config: {
        ...state.config,
        mode: payload.mode || state.config.mode,
        theme: payload.theme || state.config.theme,
        accent: payload.accent || state.config.accent,
      },
      credentials: state.credentials,
      diagnostics: state.diagnostics,
    });
  }

  // ==================== Bootstrap ====================
  async function bootstrap() {
    bindEvents();
    try {
      const data = await invoke("bootstrap");
      if (data.initial_tab && ["channel", "security", "diagnostics", "general"].includes(data.initial_tab)) {
        state.activeTab = data.initial_tab;
      }
      applyBootstrapPayload(data, true);
      // 仅当距上次检查满 24 小时且开启自动检查时，异步按需静默检查一次更新（不阻塞首屏）
      if (data.auto_check_due) {
        setTimeout(() => {
          runCheckUpdate(true);
        }, 600);
      }
    } catch (err) {
      state.channelFeedback = {
        ok: false,
        text: `初始化读取配置失败：${err.message}`,
      };
      renderApp();
    }
  }

  bootstrap();
})();
