/* ClueHunter Dual-Mode Web Frontend (Spacious Simple View + Full Advanced Forensic View)
 * Strict XSS safety: builds every DOM & SVG node via createElement/createElementNS/textContent only.
 * Features: Hybrid Sandboxed AI Link Analysis (auto on new + lazy backfill on old), Google-only OAuth, BYOK.
 */
(() => {
  "use strict";

  const SVG_NS = "http://www.w3.org/2000/svg";

  const CAMPAIGN_COLORS = {
    "CH-001": "#e0523c",
    "CH-002": "#3b82f6",
    "CH-003": "#d97706",
    "CH-004": "#14b8a6",
    "CH-005": "#8b5cf6",
  };
  const UNLINKED_COLOR = "#64748b";
  const FALLBACK_COLORS = ["#c084fc", "#4ade80", "#fb923c", "#38bdf8"];

  const TACTIC_HUMAN = {
    urgency: {
      icon: "clock",
      label: "False urgency",
      hint: "It pressures you to act immediately before thinking.",
    },
    threat: {
      icon: "lock",
      label: "Threat of account closure or penalty",
      hint: "It warns your account, power, or legal standing is at risk.",
    },
    impersonation: {
      icon: "user",
      label: "Impersonation",
      hint: "It poses as a bank, courier, police, or utility official.",
    },
    secrecy: {
      icon: "eye-off",
      label: "Secrecy pressure",
      hint: "It tells you not to share or verify with anyone.",
    },
    payment_request: {
      icon: "wallet",
      label: "Payment pressure",
      hint: "It asks for a UPI fee, transfer, or claim click.",
    },
    remote_access: {
      icon: "smartphone",
      label: "Remote access risk",
      hint: "It pushes an unknown APK or screen-sharing app.",
    },
    reward: {
      icon: "gift",
      label: "Too-good-to-be-true lure",
      hint: "It promises instant cash, refund, or easy income.",
    },
  };

  const state = {
    view: "simple",
    theme: "dark",
    deviceId: null,
    auth: null,
    overview: null,
    graph: null, // what the Advanced View currently shows (may be filtered)
    fullGraph: null, // unfiltered copy, used for the ETag and for campaign sizes in Simple View
    graphEtag: null,
    graphRequest: 0,
    advancedReady: false,
    activeInspectId: null,
    fileRequest: 0,
    cy: null,
    activeEventSource: null,
    selectedModality: "screenshot",
    advModality: "screenshot",
    preparedFile: null,
    preparedImageWidth: null,
    selectedThumbUrl: null,
    activeSimpleRecordId: null,
    activeSimpleLocalThumb: null,
    activeSimpleLocalMeta: null,
    linkAnalyzeInFlight: new Set(),
    modalOpener: null,
    lastWarningPacket: "",
    activeAudioUrl: null,
    simpleWarningLang: "hi-IN",
  };

  // ── Safe DOM & SVG Helpers ────────────────────────────────────────────────

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function svgEl(tag, attrs = {}) {
    const node = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
    return node;
  }

  function createIcon(kind, size = 20) {
    const svg = svgEl("svg", {
      viewBox: "0 0 24 24",
      width: size,
      height: size,
      fill: "none",
      stroke: "currentColor",
      "stroke-width": 1.85,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
    });

    if (kind === "shield-alert") {
      svg.appendChild(svgEl("path", { d: "M12 3 5 6v5.5c0 4.5 3 8.4 7 9.5 4-1.1 7-5 7-9.5V6l-7-3Z" }));
      svg.appendChild(svgEl("path", { d: "M12 8.5v4.5" }));
      svg.appendChild(svgEl("circle", { cx: 12, cy: 16, r: 0.7, fill: "currentColor" }));
    } else if (kind === "shield-check") {
      svg.appendChild(svgEl("path", { d: "M12 3 5 6v5.5c0 4.5 3 8.4 7 9.5 4-1.1 7-5 7-9.5V6l-7-3Z" }));
      svg.appendChild(svgEl("path", { d: "m9 12.2 2.1 2.1 4.2-4.4" }));
    } else if (kind === "clock") {
      svg.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 9 }));
      svg.appendChild(svgEl("path", { d: "M12 7v5l3 2" }));
    } else if (kind === "lock") {
      svg.appendChild(svgEl("rect", { x: 5, y: 11, width: 14, height: 10, rx: 2 }));
      svg.appendChild(svgEl("path", { d: "M8 11V7.5a4 4 0 0 1 8 0V11" }));
    } else if (kind === "link") {
      svg.appendChild(svgEl("path", { d: "M10 13a5 5 0 0 0 7.54.54l2.46-2.46a5 5 0 0 0-7.07-7.07l-1.4 1.4" }));
      svg.appendChild(svgEl("path", { d: "M14 11a5 5 0 0 0-7.54-.54L4 12.92a5 5 0 0 0 7.07 7.07l1.4-1.4" }));
    } else if (kind === "user") {
      svg.appendChild(svgEl("circle", { cx: 12, cy: 8, r: 4 }));
      svg.appendChild(svgEl("path", { d: "M5 20a7 7 0 0 1 14 0" }));
    } else if (kind === "wallet") {
      svg.appendChild(svgEl("rect", { x: 3, y: 6, width: 18, height: 13, rx: 2.5 }));
      svg.appendChild(svgEl("path", { d: "M16 12.5h5" }));
    } else if (kind === "smartphone") {
      svg.appendChild(svgEl("rect", { x: 6, y: 2.5, width: 12, height: 19, rx: 2 }));
      svg.appendChild(svgEl("path", { d: "M11 18h2" }));
    } else if (kind === "eye-off") {
      svg.appendChild(svgEl("path", { d: "M3 3l18 18" }));
      svg.appendChild(svgEl("path", { d: "M10.6 10.6a2 2 0 0 0 2.8 2.8" }));
      svg.appendChild(svgEl("path", { d: "M9.9 5.2A10.2 10.2 0 0 1 12 5c6 0 9.5 7 9.5 7a16.4 16.4 0 0 1-3.1 4.1" }));
      svg.appendChild(svgEl("path", { d: "M6.5 6.5A16.5 16.5 0 0 0 2.5 12s3.5 7 9.5 7a9.7 9.7 0 0 0 3.7-.7" }));
    } else if (kind === "gift") {
      svg.appendChild(svgEl("rect", { x: 3, y: 8, width: 18, height: 4, rx: 1 }));
      svg.appendChild(svgEl("path", { d: "M5 12v8a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-8M12 8v13" }));
    } else if (kind === "copy") {
      svg.appendChild(svgEl("rect", { x: 9, y: 9, width: 11, height: 11, rx: 2 }));
      svg.appendChild(svgEl("path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" }));
    } else if (kind === "lang") {
      svg.appendChild(svgEl("path", { d: "M4 5h8M8 3v2m-3 7c2.3-1.2 4.3-3.7 5-7M5 7c.8 2.1 2.4 4.1 4.5 5.4" }));
      svg.appendChild(svgEl("path", { d: "m12 20 4-10 4 10M13.5 17h5" }));
    } else if (kind === "campaign") {
      svg.appendChild(svgEl("circle", { cx: 6, cy: 12, r: 2.5 }));
      svg.appendChild(svgEl("circle", { cx: 18, cy: 6, r: 2.5 }));
      svg.appendChild(svgEl("circle", { cx: 18, cy: 18, r: 2.5 }));
      svg.appendChild(svgEl("path", { d: "m8.3 10.9 7.4-3.8M8.3 13.1l7.4 3.8" }));
    } else {
      svg.appendChild(svgEl("circle", { cx: 12, cy: 12, r: 9 }));
      svg.appendChild(svgEl("path", { d: "M12 8v4m0 4h.01" }));
    }
    return svg;
  }

  /** Safely render text with inline <mark> highlights using pure DOM nodes (zero innerHTML). */
  function renderHighlightedText(container, fullText, phrases, isDanger) {
    clearNode(container);
    const text = fullText || "(no text extracted)";
    const lower = text.toLowerCase();
    const candidates = [];

    const uniq = Array.from(
      new Set(
        (phrases || [])
          .map((p) => String(p || "").trim())
          .filter((p) => p.length >= 3 && p.length <= 160)
      )
    ).sort((a, b) => b.length - a.length);

    uniq.forEach((phrase) => {
      const idx = lower.indexOf(phrase.toLowerCase());
      if (idx !== -1) candidates.push([idx, idx + phrase.length]);
    });

    candidates.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
    const spans = [];
    let lastEnd = 0;
    candidates.forEach(([s, e]) => {
      if (s >= lastEnd) {
        spans.push([s, e]);
        lastEnd = e;
      }
    });

    let cursor = 0;
    const markClass = isDanger ? "hl-mark hl-mark-danger" : "hl-mark";
    spans.forEach(([s, e]) => {
      if (s > cursor) container.appendChild(document.createTextNode(text.slice(cursor, s)));
      container.appendChild(el("mark", markClass, text.slice(s, e)));
      cursor = e;
    });
    if (cursor < text.length) container.appendChild(document.createTextNode(text.slice(cursor)));
  }

  function getOrCreateDeviceId() {
    try {
      const existing = localStorage.getItem("ch_device_id");
      if (existing && /^[A-Za-z0-9_-]{12,64}$/.test(existing)) return existing;
      const bytes = new Uint8Array(16);
      if (window.crypto && window.crypto.getRandomValues) {
        window.crypto.getRandomValues(bytes);
      } else {
        for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
      }
      const fresh = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
      localStorage.setItem("ch_device_id", fresh);
      return fresh;
    } catch (_) {
      return `dev_${Date.now()}_${Math.random().toString(36).slice(2, 12)}`;
    }
  }

  function campaignColor(cid) {
    if (!cid) return UNLINKED_COLOR;
    if (CAMPAIGN_COLORS[cid]) return CAMPAIGN_COLORS[cid];
    const num = parseInt(cid.replace(/\D/g, ""), 10) || 0;
    return FALLBACK_COLORS[num % FALLBACK_COLORS.length];
  }

  function modalityShape(sourceType) {
    if (sourceType === "screenshot") return "round-rectangle";
    if (sourceType === "audio") return "diamond";
    return "ellipse";
  }

  function setStatusBanner(text) {
    const banner = document.getElementById("graph-status-banner");
    if (!text) {
      banner.classList.add("hidden");
      banner.textContent = "";
      return;
    }
    banner.textContent = text;
    banner.classList.remove("hidden");
  }

  function showAuthNotice(message) {
    document.getElementById("auth-notice-text").textContent = message;
    document.getElementById("auth-notice-bar").classList.remove("hidden");
  }

  function applyTheme(theme) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    const isDark = state.theme === "dark";
    document.getElementById("theme-icon-sun").classList.toggle("hidden", !isDark);
    document.getElementById("theme-icon-moon").classList.toggle("hidden", isDark);
    try {
      localStorage.setItem("ch_theme", state.theme);
    } catch (_) {}
    if (state.cy) {
      const labelColor = isDark ? "#e5e9f0" : "#111622";
      const borderColor = isDark ? "#0d1015" : "#ffffff";
      const accentColor = isDark ? "#6ee7c2" : "#0d7a6c";
      state.cy
        .style()
        .selector("node")
        .style({ color: labelColor, "border-color": borderColor })
        .selector(".highlighted")
        .style({ "border-color": accentColor })
        .selector(".seed-node")
        .style({ "border-color": accentColor })
        .selector(":selected")
        .style({ "border-color": accentColor, "line-color": accentColor })
        .update();
    }
  }

  function switchView(nextView, { persist = true, focusRecordId = null } = {}) {
    state.view = nextView === "advanced" ? "advanced" : "simple";
    const isSimple = state.view === "simple";

    document.getElementById("simple-view").classList.toggle("hidden", !isSimple);
    document.getElementById("advanced-view").classList.toggle("hidden", isSimple);
    document.getElementById("demo-badge").classList.toggle("hidden", isSimple);
    document.getElementById("btn-view-simple").classList.toggle("active", isSimple);
    document.getElementById("btn-view-simple").setAttribute("aria-selected", isSimple ? "true" : "false");
    document.getElementById("btn-view-advanced").classList.toggle("active", !isSimple);
    document.getElementById("btn-view-advanced").setAttribute("aria-selected", !isSimple ? "true" : "false");

    try {
      localStorage.setItem("ch_view", state.view);
    } catch (_) {}

    if (persist && state.auth && state.auth.authenticated) {
      fetch("/api/auth/preferences", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ preferred_view: state.view }),
      }).catch(() => {});
    }

    if (!isSimple) {
      requestAnimationFrame(() => {
        ensureAdvancedReady(focusRecordId);
        if (state.graph && !state.cy) renderCytoscape(state.graph);
        else if (state.cy) {
          state.cy.resize();
          state.cy.fit(undefined, 28);
        }
        if (focusRecordId) {
          inspectNode(focusRecordId);
          if (state.cy) {
            const node = state.cy.getElementById(focusRecordId);
            if (node.length) {
              state.cy.elements().unselect();
              node.select();
              state.cy.fit(node.closedNeighborhood(), 65);
            }
          }
        }
      });
    }
  }

  /** Load the Advanced View's default panels once, the first time somebody actually opens it. */
  function ensureAdvancedReady(focusRecordId = null) {
    if (state.advancedReady || !state.fullGraph) return;
    state.advancedReady = true;
    if (!focusRecordId) inspectNode("S-001");
    loadCampaignWarning();
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const isTarget = btn.dataset.tab === tabName;
      btn.classList.toggle("active", isTarget);
      btn.setAttribute("aria-selected", isTarget ? "true" : "false");
    });
    document.querySelectorAll(".tab-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === `pane-${tabName}`);
    });
  }

  async function apiJson(url, options = {}) {
    const hdrs = new Headers(options.headers || {});
    if (state.deviceId && !hdrs.has("X-Device-ID")) hdrs.set("X-Device-ID", state.deviceId);
    const resp = await fetch(url, { ...options, headers: hdrs });
    if (resp.status === 304) return { status: 304, data: null, headers: resp.headers };
    let data = null;
    try {
      data = await resp.json();
    } catch (_) {}
    if (!resp.ok) {
      const msg = (data && (data.detail || (data.error && data.error.message))) || `HTTP ${resp.status}`;
      const err = new Error(msg);
      err.status = resp.status;
      err.code = data && data.error ? data.error.code : null;
      throw err;
    }
    return { status: resp.status, data, headers: resp.headers };
  }

  // ── Google Session, Optional Quota Pill & History ─────────────────────────

  async function loadAuthState({ applySavedView = false } = {}) {
    try {
      const { data } = await apiJson("/api/auth/me");
      state.auth = data;
      renderAuthUI(data);
      if (applySavedView && data.authenticated && data.user && data.user.preferred_view) {
        switchView(data.user.preferred_view, { persist: false });
      }
      if (data.authenticated) loadUserHistory();
      else document.getElementById("user-history-section").classList.add("hidden");
    } catch (_) {}
  }

  function renderAuthUI(auth) {
    const signInBtn = document.getElementById("google-signin-btn");
    const userChip = document.getElementById("user-chip");
    const quotaPill = document.getElementById("quota-pill");

    if (auth.authenticated && auth.user) {
      signInBtn.classList.add("hidden");
      userChip.classList.remove("hidden");
      document.getElementById("user-name").textContent = auth.user.name;

      const initials = (auth.user.name || "U")
        .split(/\s+/)
        .map((w) => w[0])
        .join("")
        .slice(0, 2)
        .toUpperCase();
      document.getElementById("user-initials").textContent = initials;

      const avatarImg = document.getElementById("user-avatar");
      if (auth.user.avatar_url) {
        avatarImg.src = auth.user.avatar_url;
        avatarImg.classList.remove("hidden");
        document.getElementById("user-initials").classList.add("hidden");
      } else {
        avatarImg.classList.add("hidden");
        document.getElementById("user-initials").classList.remove("hidden");
      }

      if (auth.user_weekly_quota_limit !== null && auth.user_weekly_quota_limit !== undefined) {
        const rem = auth.user_weekly_quota_remaining ?? auth.user_weekly_quota_limit;
        quotaPill.textContent = `${rem} / ${auth.user_weekly_quota_limit} left this week`;
        quotaPill.classList.remove("hidden");
      } else {
        quotaPill.classList.add("hidden");
      }
    } else {
      signInBtn.classList.toggle("hidden", !auth.google_oauth_enabled);
      userChip.classList.add("hidden");
      if (auth.guest_quota_limit !== null && auth.guest_quota_limit !== undefined) {
        quotaPill.textContent = `${auth.guest_quota_remaining} / ${auth.guest_quota_limit} free left`;
        quotaPill.classList.remove("hidden");
      } else {
        quotaPill.classList.add("hidden");
      }
    }
  }

  async function loadUserHistory() {
    const section = document.getElementById("user-history-section");
    const list = document.getElementById("user-history-list");
    try {
      const { data } = await apiJson("/api/auth/history");
      clearNode(list);
      if (!data.items || !data.items.length) {
        section.classList.add("hidden");
        return;
      }
      section.classList.remove("hidden");
      data.items.forEach((item) => {
        const btn = el("button", "history-row");
        btn.type = "button";
        btn.appendChild(el("span", "history-preview", item.text_preview));
        const tag = item.campaign_id
          ? el("span", item.campaign_possible ? "badge badge-medium" : "badge badge-strong", item.campaign_id)
          : el("span", "badge badge-muted", item.source_type);
        btn.appendChild(tag);
        btn.addEventListener("click", () => renderSimpleVerdict(item.id));
        list.appendChild(btn);
      });
    } catch (_) {
      section.classList.add("hidden");
    }
  }

  function handleUrlAuthNotices() {
    const params = new URLSearchParams(window.location.search);
    const err = params.get("auth_error");
    if (!err) return;
    const messages = {
      google_not_configured: "Google sign-in is not enabled on this server yet.",
      cancelled: "Google sign-in was cancelled.",
      invalid_oauth_state: "Sign-in session expired. Try signing in again.",
      google_unverified_email: "A verified Google email address is required.",
    };
    showAuthNotice(messages[err] || `Sign-in did not complete (${err}).`);
    params.delete("auth_error");
    const clean = params.toString() ? `${window.location.pathname}?${params}` : window.location.pathname;
    window.history.replaceState({}, "", clean);
  }

  // ── Overview & Dynamic Selectors ──────────────────────────────────────────

  async function loadOverview() {
    const { data } = await apiJson("/api/overview");
    state.overview = data;

    document.getElementById("stat-messages").textContent = `${data.counts.total_messages} messages`;
    document.getElementById("stat-campaigns").textContent = `${data.counts.campaigns} campaigns`;
    if (data.eval_summary && data.eval_summary.cluehunter && data.eval_summary.cluehunter.metrics) {
      const prec = Math.round(data.eval_summary.cluehunter.metrics.precision * 100);
      document.getElementById("stat-precision").textContent = `${prec}% precision on synthetic set`;
    }

    const filterLang = document.getElementById("filter-language");
    const warnLang = document.getElementById("warn-language");
    const uploadLang = document.getElementById("upload-language");
    const advUploadLang = document.getElementById("adv-upload-language");

    data.languages.forEach((lang) => {
      const fullLabel = `${lang.name} (${lang.native_name})`;
      filterLang.appendChild(new Option(`${fullLabel} · ${lang.code}`, lang.code));
      warnLang.appendChild(new Option(fullLabel, lang.code));
      uploadLang.appendChild(new Option(lang.name, lang.code));
      advUploadLang.appendChild(new Option(fullLabel, lang.code));
    });
    warnLang.value = "hi-IN";

    if (data.upload_policy && !data.upload_policy.passcode_enabled) {
      document.getElementById("adv-passcode-wrap").classList.add("hidden");
    }

    renderEvalTab(data);
  }

  function populateDynamicSelectors(graph) {
    const campFilter = document.getElementById("filter-campaign");
    const prevCamp = campFilter.value;
    while (campFilter.options.length > 1) campFilter.remove(1);
    graph.campaigns.forEach((c) => {
      campFilter.appendChild(new Option(`${c.id} (${c.size} msgs · ${c.confidence})`, c.id));
    });
    if ([...campFilter.options].some((o) => o.value === prevCamp)) campFilter.value = prevCamp;

    const warnCamp = document.getElementById("warn-campaign");
    const prevWarn = warnCamp.value;
    clearNode(warnCamp);
    graph.campaigns.forEach((c) => {
      warnCamp.appendChild(new Option(`${c.id} — ${c.size} msgs (${c.confidence})`, c.id));
    });
    if ([...warnCamp.options].some((o) => o.value === prevWarn)) warnCamp.value = prevWarn;

    const huntSeed = document.getElementById("hunt-seed-select");
    const prevSeed = huntSeed.value;
    clearNode(huntSeed);
    graph.nodes.forEach((n) => {
      const campTag = n.campaign_id ? ` · ${n.campaign_id}` : " · unlinked";
      huntSeed.appendChild(new Option(`${n.id} [${n.source_type}, ${n.language}]${campTag}`, n.id));
    });
    if ([...huntSeed.options].some((o) => o.value === prevSeed)) huntSeed.value = prevSeed;
    else if ([...huntSeed.options].some((o) => o.value === "S-001")) huntSeed.value = "S-001";
  }

  // ── Simple View: Reset to Fresh Check vs. Two-Column Verdict ──────────────

  function markActiveModality(modality) {
    document.querySelectorAll(".utab-btn").forEach((btn) => {
      const isActive = btn.dataset.modality === modality;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    });
  }

  function resetSimpleToComposer(targetModality = null) {
    state.activeSimpleRecordId = null;
    if (state.activeSimpleLocalThumb) {
      URL.revokeObjectURL(state.activeSimpleLocalThumb);
      state.activeSimpleLocalThumb = null;
    }
    state.activeSimpleLocalMeta = null;
    clearSelectedFile();
    document.getElementById("upload-text").value = "";
    document.getElementById("upload-error").classList.add("hidden");
    document.getElementById("upload-progress").classList.add("hidden");

    document.getElementById("simple-composer-wrap").classList.remove("hidden");
    document.getElementById("simple-source-wrap").classList.add("hidden");
    document.getElementById("simple-idle-guide").classList.remove("hidden");
    document.getElementById("simple-verdict-content").classList.add("hidden");
    document.getElementById("btn-check-another").classList.add("hidden");
    document.querySelectorAll(".example-pill").forEach((c) => c.classList.remove("active"));

    if (targetModality) syncModalityUI(targetModality, { fromUserTabClick: false });
  }

  function renderSimpleSourceColumn(msg, isDanger) {
    const sourceWrap = document.getElementById("simple-source-wrap");
    clearNode(sourceWrap);

    // Sync underline tab indicator to match the active message's modality
    markActiveModality(msg.source_type);

    // Optional media header (screenshot thumb or audio player)
    const imgSrc = msg.media_url && msg.source_type === "screenshot" ? msg.media_url : state.activeSimpleLocalThumb;
    if (msg.source_type === "screenshot" && imgSrc) {
      const row = el("div", "source-media-row");
      const thumb = el("img", "source-thumb");
      thumb.src = imgSrc;
      thumb.alt = `Screenshot ${msg.id}`;
      row.appendChild(thumb);

      const info = el("div", "source-file-info");
      const label =
        (state.activeSimpleLocalMeta && state.activeSimpleLocalMeta.name) ||
        (msg.origin === "synthetic" ? `${msg.id}.png` : `Uploaded screenshot (${msg.id})`);
      const sub =
        (state.activeSimpleLocalMeta && state.activeSimpleLocalMeta.sizeText) ||
        (msg.origin === "synthetic" ? "Synthetic example screenshot" : "Deleted from server after OCR");
      info.appendChild(el("div", "source-file-title", label));
      info.appendChild(el("div", "source-file-sub", sub));
      row.appendChild(info);
      sourceWrap.appendChild(row);
      sourceWrap.appendChild(el("hr", "source-divider"));
    } else if (msg.source_type === "audio" && msg.media_url) {
      const audWrap = el("div", "input-block");
      audWrap.appendChild(el("div", "extracted-label", `Call clip (${msg.id})`));
      const aud = el("audio", "audio-player");
      aud.controls = true;
      aud.preload = "none";
      aud.src = msg.media_url;
      audWrap.appendChild(aud);
      sourceWrap.appendChild(audWrap);
      sourceWrap.appendChild(el("hr", "source-divider"));
    }

    // Extracted text header + copy button
    const header = el("div", "extracted-header");
    header.appendChild(
      el("span", "extracted-label", msg.source_type === "text" ? "Message text" : "Extracted text")
    );
    const copyBtn = el("button", "icon-btn");
    copyBtn.type = "button";
    copyBtn.title = "Copy extracted text";
    copyBtn.setAttribute("aria-label", "Copy extracted text");
    copyBtn.appendChild(createIcon("copy", 16));
    copyBtn.addEventListener("click", () => {
      navigator.clipboard.writeText(msg.text_masked || "").catch(() => {});
    });
    header.appendChild(copyBtn);
    sourceWrap.appendChild(header);

    // Highlighted text body (highlights verbatim cues + defanged links cleanly!)
    const phrasesToMark = [];
    (msg.cues || []).forEach((c) => {
      if (c.quote) phrasesToMark.push(c.quote);
    });
    (msg.indicators || []).forEach((ind) => {
      if (ind.type === "url" || ind.type === "apk_link" || ind.type === "domain") {
        phrasesToMark.push(ind.value);
      }
    });

    const textBox = el("div", "extracted-body");
    renderHighlightedText(textBox, msg.text_masked, phrasesToMark, isDanger);
    const isLong = (msg.text_masked || "").length > 340 || (msg.text_masked || "").split("\n").length > 7;
    if (isLong) textBox.classList.add("clamped");
    sourceWrap.appendChild(textBox);

    // Language detected + optional Show full text toggle
    const langRow = el("div", "lang-detected-row");
    const langLeft = el("span", "lang-detected-left");
    langLeft.appendChild(createIcon("lang", 15));
    langLeft.appendChild(document.createTextNode(`${msg.language_name} detected`));
    langRow.appendChild(langLeft);

    if (isLong) {
      const expandBtn = el("button", "btn-link", "Show full text");
      expandBtn.type = "button";
      expandBtn.addEventListener("click", () => {
        const clamped = textBox.classList.toggle("clamped");
        expandBtn.textContent = clamped ? "Show full text" : "Show less";
      });
      langRow.appendChild(expandBtn);
    }
    sourceWrap.appendChild(langRow);
  }

  /** Two-click delete button for a message the viewer submitted (no blocking confirm dialog). */
  function buildDeleteButton(msg, onDone) {
    const btn = el("button", "btn-link btn-link-danger", "Delete this check");
    btn.type = "button";
    let armed = false;
    btn.addEventListener("click", async () => {
      if (!armed) {
        armed = true;
        btn.textContent = "Click again to delete permanently";
        return;
      }
      btn.disabled = true;
      btn.textContent = "Deleting...";
      try {
        const { data } = await apiJson(`/api/messages/${encodeURIComponent(msg.id)}`, { method: "DELETE" });
        await loadGraph(true);
        await loadAuthState();
        onDone();
        showAuthNotice(
          data.deleted
            ? `${msg.id} and its text were deleted.`
            : `${msg.id} was removed from your checks. Someone else sent the same message, so their copy stays.`
        );
      } catch (err) {
        armed = false;
        btn.disabled = false;
        btn.textContent = `Could not delete (${err.message}). Try again`;
      }
    });
    return btn;
  }

  /** `linkCheckFailed` is set once a pending link analysis has failed, so the page never waits forever. */
  function renderSimpleVerdictBody(msg, uploadExtra, container, { linkCheckFailed = false } = {}) {
    clearNode(container);

    const campObj =
      msg.campaign_id && state.fullGraph
        ? state.fullGraph.campaigns.find((c) => c.id === msg.campaign_id)
        : null;
    const campSize = campObj ? campObj.size : msg.edges.length + 1;
    const links = msg.link_analyses || [];
    const riskyLinks = links.filter((l) => l.risk_level === "high" || l.risk_level === "medium");
    const hasHighLink = links.some((l) => l.risk_level === "high");

    // Deduplicated unique tactic count + risky links count
    const uniqCues = [];
    const seenTypes = new Set();
    (msg.cues || []).forEach((cue) => {
      if (!seenTypes.has(cue.type)) {
        seenTypes.add(cue.type);
        uniqCues.push(cue);
      }
    });
    const totalSignals = uniqCues.length + riskyLinks.length;

    // 1. Honest 3-tier severity verdict (red campaign / high link -> amber suspicious / possible -> green clean)
    let tier = "safe";
    let headline = "No scam signs found";
    let subline = "0 warning signs";
    let actionLead = "Still verify any payment or account request inside your official app.";

    if (msg.campaign_id && !msg.campaign_possible) {
      tier = "danger";
      headline = "Linked scam campaign";
      subline = `${campSize} matching reports · High risk`;
      actionLead =
        (riskyLinks[0] && riskyLinks[0].recommended_action) ||
        "Do not send money, open links, or share OTPs. Report this campaign to 1930.";
    } else if (msg.campaign_id && msg.campaign_possible) {
      tier = "caution";
      headline = "Possible scam campaign";
      subline = `${campSize} similar reports · ${totalSignals || 1} warning sign${totalSignals === 1 ? "" : "s"}`;
      actionLead =
        (riskyLinks[0] && riskyLinks[0].recommended_action) ||
        "Don't open any links or pay fees. Verify directly through the official app.";
    } else if (hasHighLink) {
      tier = "danger";
      headline = "Be careful. Dangerous link found.";
      subline = `${totalSignals} warning sign${totalSignals === 1 ? "" : "s"}`;
      actionLead = riskyLinks[0].recommended_action;
    } else if (uniqCues.length > 0 || riskyLinks.length > 0) {
      tier = "caution";
      headline = "Be careful. This looks suspicious.";
      subline = `${totalSignals} warning sign${totalSignals === 1 ? "" : "s"}`;
      actionLead =
        (riskyLinks[0] && riskyLinks[0].recommended_action) ||
        "Don't open the link or share OTPs. Check your status inside the official app instead.";
    } else if (msg.analysis_incomplete) {
      // Finding nothing because the check broke is not the same as finding nothing
      tier = "caution";
      headline = "We couldn't finish checking this";
      subline = "Not a safe result";
      actionLead = "Treat this message as suspicious for now. Submit it again in a few minutes to retry.";
    } else if (msg.has_unanalyzed_links) {
      tier = "caution";
      headline = linkCheckFailed ? "We couldn't check the link" : "Still checking the link";
      subline = linkCheckFailed ? "Not a safe result" : "The wording looks fine so far";
      actionLead = "Don't open the link until the check is complete.";
    }

    const hero = el("div", "verdict-hero");
    const shield = el("div", `verdict-shield verdict-shield-${tier}`);
    shield.appendChild(createIcon(tier === "safe" ? "shield-check" : "shield-alert", 26));
    hero.appendChild(shield);

    const hText = el("div");
    hText.appendChild(el("h2", "verdict-headline", headline));
    hText.appendChild(el("p", `verdict-sub verdict-sub-${tier}`, subline));
    hero.appendChild(hText);
    container.appendChild(hero);

    container.appendChild(el("p", "verdict-action-lead", actionLead));

    if (uploadExtra && uploadExtra.low_clarity_ocr) {
      const warn = el("div", "callout-warn");
      warn.textContent = "This screenshot has low resolution, so some words may be misread.";
      container.appendChild(warn);
    }

    container.appendChild(el("hr", "verdict-rule"));

    // 2. Clean unboxy icon rows (tactics + sandboxed AI link verdicts!)
    const ul = el("ul", "signal-list");

    uniqCues.slice(0, 4).forEach((cue) => {
      const info = TACTIC_HUMAN[cue.type] || {
        icon: "alert",
        label: cue.type.replace(/_/g, " "),
        hint: "Matches a common scam pressure pattern.",
      };
      const li = el("li", "signal-row");
      const ic = el("span", `signal-icon signal-icon-${tier === "danger" ? "danger" : "caution"}`);
      ic.appendChild(createIcon(info.icon, 21));
      li.appendChild(ic);

      const body = el("div", "signal-body");
      body.appendChild(el("div", "signal-title", info.label));
      body.appendChild(el("p", "signal-desc", info.hint));
      li.appendChild(body);
      ul.appendChild(li);
    });

    // Sandboxed AI link analysis rows
    links.forEach((lk) => {
      const li = el("li", "signal-row");
      const lkTier = lk.risk_level === "high" ? "danger" : lk.risk_level === "medium" ? "caution" : "safe";
      const ic = el("span", `signal-icon signal-icon-${lkTier}`);
      ic.appendChild(createIcon("link", 21));
      li.appendChild(ic);

      const body = el("div", "signal-body");
      const titleLine = el("div", "signal-title-line");
      titleLine.appendChild(el("span", "signal-title", lk.verdict_title));
      const modeLabel = lk.sandbox_mode === "active_sandbox" ? "Active sandbox" : "Passive sandbox";
      titleLine.appendChild(el("span", "badge badge-muted", lk.ai_analyzed ? `${modeLabel} · AI` : modeLabel));
      body.appendChild(titleLine);

      body.appendChild(el("p", "signal-desc", lk.plain_summary));

      const metaParts = [lk.url_defanged];
      if (lk.final_domain_defanged) metaParts.push(`redirects to ${lk.final_domain_defanged}`);
      if (lk.domain_age_days !== null && lk.domain_age_days !== undefined) metaParts.push(`${lk.domain_age_days}d old`);
      if (lk.form_flags && lk.form_flags.length) metaParts.push(lk.form_flags.join(", "));
      body.appendChild(el("div", "signal-meta-line", metaParts.join(" · ")));

      li.appendChild(body);
      ul.appendChild(li);
    });

    if (msg.analysis_incomplete) {
      const li = el("li", "signal-row");
      const ic = el("span", "signal-icon signal-icon-caution");
      ic.appendChild(createIcon("alert", 21));
      li.appendChild(ic);
      const body = el("div", "signal-body");
      body.appendChild(el("div", "signal-title", "Wording check did not run"));
      const reason = (msg.text_masked || "").trim()
        ? "The AI service did not answer, so pressure and impersonation tactics were not checked."
        : "No readable text or speech was found. Try a clearer screenshot or recording.";
      body.appendChild(el("p", "signal-desc", reason));
      li.appendChild(body);
      ul.appendChild(li);
    }

    // Live sandbox status row when a message has links not analyzed yet
    if (msg.has_unanalyzed_links) {
      const li = el("li", "signal-row");
      const ic = el("span", `signal-icon signal-icon-${linkCheckFailed ? "caution" : "accent"}`);
      ic.appendChild(createIcon("link", 21));
      li.appendChild(ic);
      const body = el("div", "signal-body");
      body.appendChild(el("div", "signal-title", linkCheckFailed ? "Link check failed" : "Analyzing link in sandbox..."));
      body.appendChild(
        el(
          "p",
          "signal-desc",
          linkCheckFailed
            ? "The link could not be analyzed right now, so it may still be dangerous."
            : "Checking URL patterns, domain records, and AI risk signals safely."
        )
      );
      li.appendChild(body);
      ul.appendChild(li);
    }

    if (!ul.children.length) {
      const li = el("li", "signal-row");
      const ic = el("span", "signal-icon signal-icon-safe");
      ic.appendChild(createIcon("shield-check", 21));
      li.appendChild(ic);
      const body = el("div", "signal-body");
      body.appendChild(el("div", "signal-title", "Clean wording & no matched scam clues"));
      body.appendChild(el("p", "signal-desc", "This message did not trigger urgency, threat, impersonation, or campaign rules."));
      li.appendChild(body);
      ul.appendChild(li);
    }

    container.appendChild(ul);

    // 3. Campaign warning & 1930 actions (only when linked to a campaign)
    if (msg.campaign_id) {
      const strip = el("div", "campaign-tools-strip");
      const langRow = el("div", "warn-lang-row");
      const langSel = el("select", "lang-select-compact");
      langSel.setAttribute("aria-label", "Warning language");
      (state.overview ? state.overview.languages : []).forEach((l) => {
        langSel.appendChild(new Option(`${l.name} (${l.native_name})`, l.code));
      });
      langSel.value = state.simpleWarningLang;
      langRow.appendChild(langSel);

      const listenBtn = el("button", "btn btn-quiet btn-sm", "Listen");
      listenBtn.type = "button";
      const copyBtn = el("button", "btn btn-quiet btn-sm", "Copy 1930 report");
      copyBtn.type = "button";
      const printBtn = el("button", "btn btn-quiet btn-sm", "Print card");
      printBtn.type = "button";
      langRow.appendChild(listenBtn);
      langRow.appendChild(copyBtn);
      langRow.appendChild(printBtn);
      strip.appendChild(langRow);

      const warnText = el("p", "simple-warn-text", "Loading translated alert...");
      const warnAudio = el("audio", "audio-player hidden");
      warnAudio.controls = true;
      warnAudio.preload = "none";
      const warnStatus = el("div", "status-line", "");

      const loadSimpleWarn = async () => {
        state.simpleWarningLang = langSel.value;
        warnAudio.classList.add("hidden");
        warnStatus.textContent = "";
        try {
          const { data: w } = await apiJson("/api/report/warning", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ campaign_id: msg.campaign_id, language: langSel.value }),
          });
          warnText.textContent = w.warning_translated;
          state.lastWarningPacket = w.report_1930_packet;
          document.getElementById("print-1930-body").textContent = w.report_1930_packet;
        } catch (_) {
          warnText.textContent = "Do not send UPI fees, share OTPs, or install APK files. Report fraud at 1930 or cybercrime.gov.in.";
        }
      };

      langSel.addEventListener("change", loadSimpleWarn);
      listenBtn.addEventListener("click", async () => {
        listenBtn.disabled = true;
        warnStatus.textContent = "Generating voice alert...";
        try {
          const resp = await fetch("/api/report/speak", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Device-ID": state.deviceId || "" },
            body: JSON.stringify({ campaign_id: msg.campaign_id, language: langSel.value, speaker: "shubh" }),
          });
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const blob = await resp.blob();
          if (state.activeAudioUrl) URL.revokeObjectURL(state.activeAudioUrl);
          state.activeAudioUrl = URL.createObjectURL(blob);
          warnAudio.src = state.activeAudioUrl;
          warnAudio.classList.remove("hidden");
          warnAudio.play().catch(() => {});
          warnStatus.textContent = "";
        } catch (e) {
          warnStatus.textContent = `Could not generate audio (${e.message}).`;
        } finally {
          listenBtn.disabled = false;
        }
      });
      copyBtn.addEventListener("click", async () => {
        if (!state.lastWarningPacket) return;
        try {
          await navigator.clipboard.writeText(state.lastWarningPacket);
          warnStatus.textContent = "Copied 1930 report to clipboard.";
        } catch (_) {
          warnStatus.textContent = "Switch to Advanced -> Alerts to copy.";
        }
      });
      printBtn.addEventListener("click", () => {
        if (state.lastWarningPacket) window.print();
      });

      strip.appendChild(warnText);
      strip.appendChild(warnAudio);
      strip.appendChild(warnStatus);
      container.appendChild(strip);
      loadSimpleWarn();
    }

    // 4. Quiet bottom link to Advanced forensic view
    const footerRow = el("div", "verdict-footer-row");
    const metaNote =
      uploadExtra && uploadExtra.dedup_hit
        ? `Report ID · ${msg.id} · Matched saved check (0 quota used)`
        : msg.origin === "synthetic"
          ? `Example · ${msg.id}`
          : `Report ID · ${msg.id}`;
    footerRow.appendChild(el("span", "muted-note", metaNote));

    const openAdv = el("button", "btn-link", "Open graph & full evidence →");
    openAdv.type = "button";
    openAdv.addEventListener("click", () => switchView("advanced", { focusRecordId: msg.id }));
    const footerActions = el("div", "footer-actions");
    if (msg.can_delete) footerActions.appendChild(buildDeleteButton(msg, () => resetSimpleToComposer("screenshot")));
    footerActions.appendChild(openAdv);
    footerRow.appendChild(footerActions);
    container.appendChild(footerRow);

    // Sync left column text highlighting with computed danger tier
    renderSimpleSourceColumn(msg, tier === "danger");
  }

  async function triggerLazyLinkAnalysis(recordId, { fromView = "simple", uploadExtra = null, forceRefresh = false } = {}) {
    if (state.linkAnalyzeInFlight.has(recordId)) return;
    state.linkAnalyzeInFlight.add(recordId);
    const isCurrent = () => (fromView === "simple" ? state.activeSimpleRecordId : state.activeInspectId) === recordId;
    const show = (msg, linkCheckFailed) => {
      if (!isCurrent()) return;
      if (fromView === "simple") {
        renderSimpleVerdictBody(msg, uploadExtra, document.getElementById("simple-verdict-content"), { linkCheckFailed });
      } else {
        renderNodeDetail(msg, uploadExtra, { linkCheckFailed });
      }
    };
    try {
      const { data: result } = await apiJson(`/api/messages/${encodeURIComponent(recordId)}/analyze-links`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ force_refresh: forceRefresh }),
      });
      const { data: refreshed } = await apiJson(`/api/messages/${encodeURIComponent(recordId)}`);
      // Rule-only verdicts are not stored, so take the links from this response instead of the stored message
      show({ ...refreshed, link_analyses: result.links, has_unanalyzed_links: false }, false);
    } catch (_) {
      try {
        const { data: unchanged } = await apiJson(`/api/messages/${encodeURIComponent(recordId)}`);
        show(unchanged, true);
      } catch (_err) {
        if (isCurrent()) showAuthNotice("Could not check the link. Check your connection and try again.");
      }
    } finally {
      state.linkAnalyzeInFlight.delete(recordId);
    }
  }

  async function renderSimpleVerdict(recordId, uploadExtra = null) {
    state.activeSimpleRecordId = recordId;
    document.querySelectorAll(".example-pill").forEach((chip) => {
      chip.classList.toggle("active", chip.dataset.sample === recordId);
    });

    // Clear stale local upload thumb when switching to a synthetic example or different record
    if (!uploadExtra && state.activeSimpleLocalThumb) {
      URL.revokeObjectURL(state.activeSimpleLocalThumb);
      state.activeSimpleLocalThumb = null;
      state.activeSimpleLocalMeta = null;
    }

    document.getElementById("simple-composer-wrap").classList.add("hidden");
    document.getElementById("simple-source-wrap").classList.remove("hidden");
    document.getElementById("simple-idle-guide").classList.add("hidden");
    document.getElementById("btn-check-another").classList.remove("hidden");

    const container = document.getElementById("simple-verdict-content");
    container.classList.remove("hidden");
    clearNode(container);
    container.appendChild(el("div", "simple-status", "Checking message..."));

    try {
      const { data: msg } = await apiJson(`/api/messages/${encodeURIComponent(recordId)}`);
      if (state.activeSimpleRecordId !== recordId) return; // a newer choice replaced this one
      renderSimpleVerdictBody(msg, uploadExtra, container);

      // Automatically analyze unanalyzed links on existing/old messages in sandbox mode!
      if (msg.has_unanalyzed_links) {
        triggerLazyLinkAnalysis(msg.id, { fromView: "simple", uploadExtra });
      }
    } catch (err) {
      if (state.activeSimpleRecordId !== recordId) return;
      clearNode(container);
      container.appendChild(el("div", "simple-error", `Could not load result: ${err.message}`));
    }
  }

  // ── Graph Fetch & Cytoscape Rendering (Advanced View) ─────────────────────

  async function loadGraph(forceRefresh = false) {
    const params = new URLSearchParams();
    const camp = document.getElementById("filter-campaign").value;
    const lang = document.getElementById("filter-language").value;
    const src = document.getElementById("filter-source").value;
    const conf = document.getElementById("filter-confidence").value;
    if (camp && camp !== "all") params.set("campaign_id", camp);
    if (lang && lang !== "all") params.set("language", lang);
    if (src && src !== "all") params.set("source_type", src);
    if (conf && conf !== "all") params.set("confidence", conf);

    const qs = params.toString();
    const url = qs ? `/api/graph?${qs}` : "/api/graph";
    const headers = {};
    if (!forceRefresh && !qs && state.graphEtag) headers["If-None-Match"] = state.graphEtag;

    const request = (state.graphRequest += 1);
    const { status, data: fresh, headers: respHeaders } = await apiJson(url, { headers });
    if (request !== state.graphRequest) return state.graph; // filters changed again while this was loading
    const data = status === 304 ? state.fullGraph : fresh;

    state.graph = data;
    if (!qs && status !== 304) {
      state.fullGraph = data;
      state.graphEtag = respHeaders.get("etag") || data.etag || null;
      populateDynamicSelectors(data);
      document.getElementById("stat-messages").textContent = `${data.total_nodes} messages`;
      document.getElementById("stat-campaigns").textContent = `${data.campaigns.length} campaigns`;
      document.getElementById("demo-badge").textContent = data.nodes.some((n) => n.origin === "real")
        ? "DEMO DATA + USER REPORTS"
        : "SYNTHETIC DEMO DATA";
    }

    if (state.view === "advanced" || state.cy) renderCytoscape(data);
    renderMobileLinksList(data);
    return data;
  }

  function renderCytoscape(graph) {
    const container = document.getElementById("cy");
    const elements = [];

    graph.nodes.forEach((n) => {
      elements.push({
        group: "nodes",
        data: {
          id: n.id,
          label: n.id,
          source_type: n.source_type,
          language: n.language,
          campaign_id: n.campaign_id || "",
          color: campaignColor(n.campaign_id),
          shape: modalityShape(n.source_type),
          nodeData: n,
        },
      });
    });

    graph.edges.forEach((e) => {
      elements.push({
        group: "edges",
        data: { id: e.id, source: e.source, target: e.target, strength: e.strength, edgeData: e },
      });
    });

    if (state.cy) state.cy.destroy();
    const isDark = state.theme === "dark";
    const labelColor = isDark ? "#e5e9f0" : "#111622";
    const borderColor = isDark ? "#0d1015" : "#ffffff";
    const accentColor = isDark ? "#6ee7c2" : "#0d7a6c";

    state.cy = cytoscape({
      container,
      elements,
      minZoom: 0.35,
      maxZoom: 2.6,
      wheelSensitivity: 0.25,
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            shape: "data(shape)",
            "background-color": "data(color)",
            color: labelColor,
            "font-family": "ui-monospace, Menlo, Consolas, monospace",
            "font-size": 10,
            "font-weight": 700,
            "text-valign": "bottom",
            "text-margin-y": 5,
            width: 28,
            height: 28,
            "border-width": 2,
            "border-color": borderColor,
            "transition-property": "opacity, border-width, border-color, width, height",
            "transition-duration": "180ms",
          },
        },
        { selector: "edge", style: { "curve-style": "bezier", "line-color": "#e0523c", width: 3, opacity: 0.62 } },
        {
          selector: 'edge[strength = "medium"]',
          style: { "line-color": "#d97706", "line-style": "dashed", "line-dash-pattern": [6, 4], width: 2.8, opacity: 0.85 },
        },
        { selector: ".dimmed", style: { opacity: 0.16 } },
        { selector: ".highlighted", style: { opacity: 1, "border-color": accentColor, "border-width": 3 } },
        { selector: ".seed-node", style: { width: 36, height: 36, "border-color": accentColor, "border-width": 4 } },
        { selector: "edge.highlighted", style: { opacity: 1, width: 4.5 } },
        { selector: ":selected", style: { "border-color": accentColor, "border-width": 4, "line-color": accentColor, opacity: 1 } },
      ],
      layout: {
        name: "cose",
        animate: false,
        padding: 28,
        nodeRepulsion: 7500,
        idealEdgeLength: 78,
        componentSpacing: 65,
        gravity: 0.45,
      },
    });

    state.cy.on("tap", "node", (evt) => inspectNode(evt.target.id()));
    state.cy.on("tap", "edge", (evt) => inspectEdge(evt.target.data("edgeData")));
  }

  function renderMobileLinksList(graph) {
    const list = document.getElementById("links-list");
    const badge = document.getElementById("links-count-badge");
    clearNode(list);
    badge.textContent = `${graph.edges.length} link${graph.edges.length === 1 ? "" : "s"}`;

    if (!graph.edges.length) {
      list.appendChild(el("div", "empty-state", "No links match the active filters."));
      return;
    }

    graph.edges.forEach((edge) => {
      const btn = el("button", "link-row-btn");
      btn.type = "button";
      const head = el("div", "link-row-head");
      head.appendChild(el("span", "", `${edge.source} <-> ${edge.target}`));
      head.appendChild(
        el("span", edge.strength === "strong" ? "badge badge-strong" : "badge badge-medium", edge.strength.toUpperCase())
      );
      btn.appendChild(head);
      if (edge.evidence[0]) btn.appendChild(el("span", "link-row-detail", edge.evidence[0].detail));
      btn.addEventListener("click", () => {
        if (state.cy) {
          state.cy.elements().unselect();
          const cyEdge = state.cy.getElementById(edge.id);
          if (cyEdge.length) {
            cyEdge.select();
            state.cy.fit(cyEdge.connectedNodes().union(cyEdge), 60);
          }
        }
        inspectEdge(edge);
      });
      list.appendChild(btn);
    });
  }

  // ── Shared Sandboxed Link Card Renderer (Advanced Inspector & Tools Tab) ──

  function buildLinkSandboxCard(lk) {
    const card = el("div", `link-sandbox-card risk-${lk.risk_level}`);
    const row = el("div", "badge-row");
    const riskCls =
      lk.risk_level === "high" ? "badge badge-strong" : lk.risk_level === "medium" ? "badge badge-medium" : "badge badge-safe";
    row.appendChild(el("span", riskCls, `${lk.risk_level.toUpperCase()} RISK`));
    row.appendChild(
      el("span", "badge badge-accent", lk.sandbox_mode === "active_sandbox" ? "ACTIVE SANDBOX" : "PASSIVE SANDBOX")
    );
    if (lk.ai_analyzed) row.appendChild(el("span", "badge badge-safe", "SARVAM-105B AI"));
    if (lk.fixture) row.appendChild(el("span", "badge badge-demo", "FIXTURE"));
    if (lk.cached) row.appendChild(el("span", "badge badge-muted", "CACHED"));
    card.appendChild(row);

    card.appendChild(el("div", "link-sandbox-url", lk.url_defanged));
    card.appendChild(el("div", "signal-title", lk.verdict_title));
    card.appendChild(el("p", "hunt-step-text", lk.plain_summary));

    const metaBits = [];
    if (lk.final_url_defanged) metaBits.push(`Final: ${lk.final_url_defanged}`);
    if (lk.registrar) metaBits.push(`Registrar: ${lk.registrar}`);
    if (lk.domain_age_days !== null && lk.domain_age_days !== undefined) metaBits.push(`Age: ${lk.domain_age_days}d`);
    if (lk.cert_count > 0) metaBits.push(`CT certs: ${lk.cert_count}`);
    if (lk.page_title) metaBits.push(`Title: ${lk.page_title}`);
    if (metaBits.length) card.appendChild(el("div", "signal-meta-line", metaBits.join(" · ")));

    if (lk.redirect_chain_defanged && lk.redirect_chain_defanged.length > 1) {
      card.appendChild(el("div", "signal-meta-line", `Redirects: ${lk.redirect_chain_defanged.join(" -> ")}`));
    }

    const findings = lk.ai_findings && lk.ai_findings.length ? lk.ai_findings : lk.red_flags;
    if (findings && findings.length) {
      const ul = el("ul", "link-sandbox-flags");
      findings.slice(0, 4).forEach((f) => ul.appendChild(el("li", "", f)));
      card.appendChild(ul);
    }
    return card;
  }

  // ── Advanced Node & Edge Inspector ────────────────────────────────────────

  async function inspectNode(recordId, uploadExtra = null) {
    state.activeInspectId = recordId;
    switchTab("evidence");
    const container = document.getElementById("evidence-content");
    clearNode(container);
    container.appendChild(el("div", "empty-state", `Loading ${recordId}...`));
    try {
      const { data: msg } = await apiJson(`/api/messages/${encodeURIComponent(recordId)}`);
      if (state.activeInspectId !== recordId) return;
      renderNodeDetail(msg, uploadExtra);
      if (msg.campaign_id) {
        const warnSelect = document.getElementById("warn-campaign");
        if ([...warnSelect.options].some((o) => o.value === msg.campaign_id)) warnSelect.value = msg.campaign_id;
      }
      const huntSelect = document.getElementById("hunt-seed-select");
      if ([...huntSelect.options].some((o) => o.value === msg.id)) huntSelect.value = msg.id;

      // Lazy auto-backfill unanalyzed links on existing records in Advanced View too
      if (msg.has_unanalyzed_links && state.view === "advanced") {
        triggerLazyLinkAnalysis(msg.id, { fromView: "advanced", uploadExtra });
      }
    } catch (err) {
      if (state.activeInspectId !== recordId) return;
      clearNode(container);
      container.appendChild(el("div", "simple-error", `Failed to load ${recordId}: ${err.message}`));
    }
  }

  function renderNodeDetail(msg, uploadExtra, { linkCheckFailed = false } = {}) {
    const container = document.getElementById("evidence-content");
    clearNode(container);

    const header = el("div", "detail-header");
    header.appendChild(el("h2", "detail-id", msg.id));

    const badges = el("div", "badge-row");
    badges.appendChild(el("span", "badge badge-accent", msg.source_type.toUpperCase()));
    badges.appendChild(el("span", "badge badge-muted", `${msg.language_name} (${msg.language})`));
    if (msg.campaign_id) {
      const confCls = msg.campaign_possible ? "badge badge-medium" : "badge badge-strong";
      const confTxt = msg.campaign_possible
        ? `${msg.campaign_id} · ${msg.campaign_confidence} (possible)`
        : `${msg.campaign_id} · ${msg.campaign_confidence}`;
      badges.appendChild(el("span", confCls, confTxt));
    } else {
      badges.appendChild(el("span", "badge badge-muted", "UNLINKED"));
    }
    if (msg.meta && msg.meta.submission_count > 1) {
      badges.appendChild(el("span", "badge badge-safe", `SEEN ${msg.meta.submission_count}x`));
    }
    header.appendChild(badges);
    container.appendChild(header);

    if (msg.analysis_incomplete) {
      container.appendChild(
        el("div", "callout-warn", "Analysis incomplete: the AI or text reading failed, so missing cues prove nothing. Submit it again to retry.")
      );
    }

    if (uploadExtra && uploadExtra.dedup_hit) {
      container.appendChild(
        el("div", "guardrail-box", `SHA-256 cache hit (${uploadExtra.dedup_tier}). Reused ${msg.id} (seen ${uploadExtra.submission_count}x).`)
      );
    }

    if (uploadExtra && (uploadExtra.low_clarity_ocr || (uploadExtra.ocr_warnings && uploadExtra.ocr_warnings.length))) {
      const warnBox = el("div", "callout-warn");
      warnBox.textContent = `Low OCR clarity: ${(uploadExtra.ocr_warnings || []).join(" ") || "Low image resolution."}`;
      container.appendChild(warnBox);
    }

    if (msg.media_url && msg.source_type === "screenshot") {
      const frame = el("div", "media-frame");
      const img = el("img", "media-thumb");
      img.src = msg.media_url;
      img.alt = `Screenshot ${msg.id}`;
      frame.appendChild(img);
      container.appendChild(frame);
    } else if (msg.media_url && msg.source_type === "audio") {
      const frame = el("div", "media-frame");
      frame.appendChild(el("div", "muted-note", "Call recording — transcribed by Saaras v4"));
      const audio = el("audio", "audio-player");
      audio.controls = true;
      audio.preload = "none";
      audio.src = msg.media_url;
      frame.appendChild(audio);
      container.appendChild(frame);
    }

    container.appendChild(el("div", "section-label", "Extracted text (masked & defanged)"));
    container.appendChild(el("div", "message-text-box", msg.text_masked || "(empty text)"));

    // Sandboxed AI Link Analysis section
    const hasLinkIndicators = (msg.indicators || []).some((i) => ["url", "apk_link", "domain"].includes(i.type));
    if (!msg.redacted && (hasLinkIndicators || (msg.link_analyses && msg.link_analyses.length))) {
      const lRow = el("div", "section-label-row");
      lRow.appendChild(el("div", "section-label", `Sandboxed link analysis (${(msg.link_analyses || []).length})`));
      const reBtn = el("button", "btn-link", msg.has_unanalyzed_links ? "Analyze now" : "Re-check");
      reBtn.type = "button";
      reBtn.addEventListener("click", () => {
        reBtn.textContent = "Analyzing...";
        triggerLazyLinkAnalysis(msg.id, { fromView: "advanced", uploadExtra, forceRefresh: !msg.has_unanalyzed_links });
      });
      lRow.appendChild(reBtn);
      container.appendChild(lRow);

      const lkList = el("div", "evidence-list");
      (msg.link_analyses || []).forEach((lk) => lkList.appendChild(buildLinkSandboxCard(lk)));
      if (msg.has_unanalyzed_links) {
        lkList.appendChild(
          el(
            "p",
            "muted-note",
            linkCheckFailed
              ? "Link check failed, so treat these links as unsafe. Use Analyze now to retry."
              : "Running sandboxed AI analysis for unanalyzed link(s)..."
          )
        );
      }
      container.appendChild(lkList);
    }

    container.appendChild(el("div", "section-label", `Extracted indicators (${msg.indicators.length})`));
    if (msg.indicators.length) {
      const indList = el("ul", "indicator-list");
      msg.indicators.forEach((ind) => {
        const li = el("li", "indicator-item");
        li.appendChild(el("span", "badge badge-muted", ind.type.toUpperCase()));
        li.appendChild(el("span", "", ind.value));
        indList.appendChild(li);
      });
      container.appendChild(indList);
    } else {
      container.appendChild(el("p", "muted-note", "No hard indicators extracted."));
    }

    container.appendChild(el("div", "section-label", `Verbatim social-engineering cues (${msg.cues.length})`));
    if (msg.cues.length) {
      const cueList = el("ul", "cue-list");
      msg.cues.forEach((cue) => {
        const li = el("li", "cue-item");
        const row = el("div", "badge-row");
        row.appendChild(el("span", "badge badge-accent", cue.type.replace(/_/g, " ")));
        if (cue.target) row.appendChild(el("span", "badge badge-muted", `target: ${cue.target}`));
        li.appendChild(row);
        if (cue.quote) li.appendChild(el("span", "cue-quote", `"${cue.quote}"`));
        cueList.appendChild(li);
      });
      container.appendChild(cueList);
    } else {
      container.appendChild(el("p", "muted-note", "No scam tactic cues extracted."));
    }

    container.appendChild(el("div", "section-label", `Deterministic links (${msg.edges.length})`));
    if (msg.edges.length) {
      const edgeList = el("div", "evidence-list");
      msg.edges.forEach((edge) => {
        const peer = edge.source === msg.id ? edge.target : edge.source;
        const btn = el("button", "link-row-btn");
        btn.type = "button";
        const h = el("div", "link-row-head");
        h.appendChild(el("span", "", `Linked with ${peer}`));
        h.appendChild(el("span", edge.strength === "strong" ? "badge badge-strong" : "badge badge-medium", edge.strength.toUpperCase()));
        btn.appendChild(h);
        if (edge.evidence[0]) btn.appendChild(el("span", "link-row-detail", edge.evidence[0].detail));
        btn.addEventListener("click", () => inspectEdge(edge));
        edgeList.appendChild(btn);
      });
      container.appendChild(edgeList);
    } else {
      container.appendChild(el("p", "muted-note", "Unlinked message."));
    }

    const actionRow = el("div", "action-row");
    const huntBtn = el("button", "btn btn-accent-solid btn-sm", `Hunt from ${msg.id}`);
    huntBtn.type = "button";
    huntBtn.addEventListener("click", () => startHuntStream(msg.id));
    if (!msg.redacted) actionRow.appendChild(huntBtn);
    if (msg.can_delete) actionRow.appendChild(buildDeleteButton(msg, () => inspectNode("S-001")));
    container.appendChild(actionRow);

    if (msg.meta) {
      const metaGrid = el("div", "meta-grid");
      if (msg.meta.content_sha256) metaGrid.appendChild(el("div", "meta-cell", `SHA-256: ${msg.meta.content_sha256.slice(0, 16)}...`));
      metaGrid.appendChild(el("div", "meta-cell", `Origin: ${msg.origin}`));
      metaGrid.appendChild(el("div", "meta-cell", `Submissions: ${msg.meta.submission_count}`));
      container.appendChild(metaGrid);
    }
  }

  function inspectEdge(edge) {
    state.activeInspectId = null;
    switchTab("evidence");
    const container = document.getElementById("evidence-content");
    clearNode(container);

    const header = el("div", "detail-header");
    header.appendChild(el("h2", "detail-id", `${edge.source} <-> ${edge.target}`));
    const badges = el("div", "badge-row");
    badges.appendChild(
      el("span", edge.strength === "strong" ? "badge badge-strong" : "badge badge-medium", edge.strength === "strong" ? "STRONG LINK" : "MEDIUM (POSSIBLE)")
    );
    badges.appendChild(el("span", "badge badge-safe", "DETERMINISTIC RULE"));
    header.appendChild(badges);
    container.appendChild(header);

    const list = el("div", "evidence-list");
    edge.evidence.forEach((ev) => {
      const card = el("div", `evidence-card evidence-card-${ev.strength}`);
      const row = el("div", "badge-row");
      const cls = ev.strength === "strong" ? "badge badge-strong" : ev.strength === "medium" ? "badge badge-medium" : "badge badge-muted";
      row.appendChild(el("span", cls, ev.strength.toUpperCase()));
      row.appendChild(el("span", "badge badge-accent", ev.kind.replace(/_/g, " ")));
      if (ev.fixture) row.appendChild(el("span", "badge badge-demo", "FIXTURE"));
      card.appendChild(row);
      card.appendChild(el("p", "hunt-step-text", ev.detail));
      list.appendChild(card);
    });
    container.appendChild(list);

    const navRow = el("div", "action-row");
    const btnA = el("button", "btn btn-quiet btn-sm", `Inspect ${edge.source}`);
    btnA.type = "button";
    btnA.addEventListener("click", () => inspectNode(edge.source));
    const btnB = el("button", "btn btn-quiet btn-sm", `Inspect ${edge.target}`);
    btnB.type = "button";
    btnB.addEventListener("click", () => inspectNode(edge.target));
    navRow.appendChild(btnA);
    navRow.appendChild(btnB);
    container.appendChild(navRow);
  }

  // ── Live SSE Hunt Trace Player ────────────────────────────────────────────

  function stopHuntStream() {
    if (state.activeEventSource) {
      state.activeEventSource.close();
      state.activeEventSource = null;
    }
  }

  function clearGraphHighlights() {
    if (!state.cy) return;
    state.cy.elements().removeClass("dimmed highlighted seed-node");
    setStatusBanner("");
  }

  async function startHuntStream(seedId) {
    stopHuntStream();
    const hasFilters =
      document.getElementById("filter-campaign").value !== "all" ||
      document.getElementById("filter-language").value !== "all" ||
      document.getElementById("filter-source").value !== "all" ||
      document.getElementById("filter-confidence").value !== "all";
    if (hasFilters) {
      document.getElementById("filter-campaign").value = "all";
      document.getElementById("filter-language").value = "all";
      document.getElementById("filter-source").value = "all";
      document.getElementById("filter-confidence").value = "all";
      await loadGraph(false);
    }

    switchTab("hunt");
    const huntSelect = document.getElementById("hunt-seed-select");
    if ([...huntSelect.options].some((o) => o.value === seedId)) huntSelect.value = seedId;

    const stepsList = document.getElementById("hunt-steps");
    const guardrailBox = document.getElementById("hunt-guardrail-bar");
    const summaryBox = document.getElementById("hunt-summary-box");
    clearNode(stepsList);
    document.getElementById("hunt-empty").classList.add("hidden");
    guardrailBox.classList.add("hidden");
    summaryBox.classList.add("hidden");

    const discoveredSet = new Set([seedId]);
    if (state.cy) {
      state.cy.elements().removeClass("highlighted seed-node").addClass("dimmed");
      const seedNode = state.cy.getElementById(seedId);
      if (seedNode.length) {
        seedNode.removeClass("dimmed").addClass("highlighted seed-node");
        state.cy.animate({ fit: { eles: seedNode, padding: 140 } }, { duration: 220 });
      }
    }

    setStatusBanner(`Hunting from ${seedId}...`);
    const es = new EventSource(`/api/hunt/stream?seed=${encodeURIComponent(seedId)}&delay_ms=220`);
    state.activeEventSource = es;
    let started = false;

    es.addEventListener("start", (evt) => {
      started = true;
      const payload = JSON.parse(evt.data);
      setStatusBanner(`Hunt started from ${payload.seed_id} (${payload.total_steps} steps)`);
    });

    es.addEventListener("step", (evt) => {
      const step = JSON.parse(evt.data);
      renderHuntStep(step, stepsList);
      (step.newly_discovered_ids || []).forEach((mid) => discoveredSet.add(mid));
      if (state.cy) {
        let collection = state.cy.collection();
        discoveredSet.forEach((mid) => {
          const n = state.cy.getElementById(mid);
          if (n.length) {
            n.removeClass("dimmed").addClass("highlighted");
            collection = collection.union(n);
          }
        });
        if (collection.length > 1) state.cy.fit(collection, 60);
      }
      setStatusBanner(`Step ${step.step}: ${step.action}(${step.argument})`);
    });

    es.addEventListener("edge", (evt) => {
      const edge = JSON.parse(evt.data);
      if (state.cy) {
        const cyEdge = state.cy.getElementById(edge.id);
        if (cyEdge.length) cyEdge.removeClass("dimmed").addClass("highlighted");
      }
    });

    es.addEventListener("done", (evt) => {
      const done = JSON.parse(evt.data);
      stopHuntStream();
      guardrailBox.classList.remove("hidden");
      guardrailBox.textContent =
        done.blocked_actions > 0
          ? `Guardrail active: blocked ${done.blocked_actions} disallowed action(s); deterministic rules verified ${done.linked_member_ids.length} members.`
          : `Guardrail verified: ${done.total_steps} passive steps, deterministic Python rules confirmed every edge.`;

      summaryBox.classList.remove("hidden");
      clearNode(summaryBox);
      const badgeLine = el("div", "badge-row");
      if (done.linked_campaign_id) {
        badgeLine.appendChild(
          el("span", done.possible ? "badge badge-medium" : "badge badge-strong", `${done.linked_campaign_id} · ${done.linked_member_ids.length} messages · ${done.confidence}`)
        );
      } else {
        badgeLine.appendChild(el("span", "badge badge-muted", "No campaign linked"));
      }
      summaryBox.appendChild(badgeLine);
      summaryBox.appendChild(el("p", "hunt-step-text", done.summary));

      if (state.cy) {
        let finalCollection = state.cy.collection();
        (done.linked_member_ids || []).forEach((mid) => {
          const n = state.cy.getElementById(mid);
          if (n.length) {
            n.removeClass("dimmed").addClass("highlighted");
            finalCollection = finalCollection.union(n);
          }
        });
        finalCollection.edgesWith(finalCollection).removeClass("dimmed").addClass("highlighted");
        if (finalCollection.length) state.cy.fit(finalCollection, 55);
      }
      setStatusBanner(
        done.linked_campaign_id
          ? `Hunt complete: ${done.seed_id} -> ${done.linked_campaign_id} (${done.linked_member_ids.length} linked messages).`
          : `Hunt complete: ${done.seed_id} stayed unlinked.`
      );
    });

    es.onerror = () => {
      stopHuntStream();
      if (started) {
        setStatusBanner("Hunt stream closed.");
        return;
      }
      if (state.cy) state.cy.elements().removeClass("dimmed highlighted seed-node");
      document.getElementById("hunt-empty").classList.remove("hidden");
      setStatusBanner(`Could not run a hunt from ${seedId}. Try again later or pick a guided case.`);
    };
  }

  function renderHuntStep(step, container) {
    const li = el("li", step.blocked ? "hunt-step-card blocked" : "hunt-step-card");
    const head = el("div", "hunt-step-head");
    const argPreview = step.argument.length > 68 ? `${step.argument.slice(0, 65)}...` : step.argument;
    head.appendChild(el("span", "hunt-step-action", `${step.step}. ${step.action}(${argPreview})`));
    const badges = el("div", "badge-row");
    if (step.blocked) badges.appendChild(el("span", "badge badge-strong", "BLOCKED"));
    else if (step.newly_discovered_ids && step.newly_discovered_ids.length) {
      badges.appendChild(el("span", "badge badge-safe", `+${step.newly_discovered_ids.length} found`));
    }
    head.appendChild(badges);
    li.appendChild(head);
    li.appendChild(el("p", "hunt-step-text", `Hypothesis: ${step.hypothesis}`));
    if (step.blocked && step.block_reason) li.appendChild(el("p", "hunt-step-text", step.block_reason));
    else if (step.newly_discovered_ids && step.newly_discovered_ids.length) {
      li.appendChild(el("p", "hunt-step-text", `Discovered: ${step.newly_discovered_ids.join(", ")}`));
    }
    container.appendChild(li);
  }

  // ── Advanced Alerts Tab & Standalone Sandboxed Link Analysis ──────────────

  async function loadCampaignWarning() {
    const cid = document.getElementById("warn-campaign").value;
    const lang = document.getElementById("warn-language").value;
    const statusEl = document.getElementById("warning-status");
    const card = document.getElementById("warning-output");
    const audioEl = document.getElementById("warning-audio");
    if (!cid) return;

    statusEl.textContent = "Loading translated warning...";
    audioEl.classList.add("hidden");
    try {
      const { data } = await apiJson("/api/report/warning", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ campaign_id: cid, language: lang }),
      });
      card.classList.remove("hidden");
      const meta = document.getElementById("warning-meta");
      clearNode(meta);
      meta.appendChild(el("span", data.possible ? "badge badge-medium" : "badge badge-strong", `${data.campaign_id} · ${data.confidence}`));
      meta.appendChild(el("span", "badge badge-accent", `${data.language_name} (${data.native_name})`));
      meta.appendChild(el("span", "badge badge-safe", data.cached ? "CACHED (₹0)" : "SARVAM TRANSLATE"));
      document.getElementById("warning-translated-text").textContent = data.warning_translated;
      document.getElementById("report-1930-pre").textContent = data.report_1930_packet;
      document.getElementById("print-1930-body").textContent = data.report_1930_packet;
      state.lastWarningPacket = data.report_1930_packet;
      statusEl.textContent = "Ready to share or report to 1930.";
    } catch (err) {
      statusEl.textContent = `Could not load warning: ${err.message}`;
    }
  }

  async function playSpokenWarning() {
    const cid = document.getElementById("warn-campaign").value;
    const lang = document.getElementById("warn-language").value;
    const statusEl = document.getElementById("warning-status");
    const audioEl = document.getElementById("warning-audio");
    const btn = document.getElementById("btn-speak-warning");
    if (!cid) return;

    btn.disabled = true;
    statusEl.textContent = "Generating voice alert (Bulbul v3)...";
    try {
      const resp = await fetch("/api/report/speak", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Device-ID": state.deviceId || "" },
        body: JSON.stringify({ campaign_id: cid, language: lang, speaker: "shubh" }),
      });
      if (!resp.ok) {
        const errObj = await resp.json().catch(() => ({}));
        throw new Error(errObj.detail || `HTTP ${resp.status}`);
      }
      const blob = await resp.blob();
      if (state.activeAudioUrl) URL.revokeObjectURL(state.activeAudioUrl);
      state.activeAudioUrl = URL.createObjectURL(blob);
      document.getElementById("warning-output").classList.remove("hidden");
      audioEl.src = state.activeAudioUrl;
      audioEl.classList.remove("hidden");
      audioEl.play().catch(() => {});
      statusEl.textContent = "";
    } catch (err) {
      statusEl.textContent = `Speech synthesis failed: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  }

  async function runSandboxedLinkLookup(evt) {
    evt.preventDefault();
    const input = document.getElementById("passive-domain-input");
    const box = document.getElementById("passive-lookup-result");
    const btn = document.getElementById("passive-lookup-btn");
    const target = input.value.trim();
    if (!target) return;

    btn.disabled = true;
    box.classList.remove("hidden");
    clearNode(box);
    box.appendChild(el("div", "muted-note", `Analyzing ${target} in sandbox mode...`));
    try {
      const { data } = await apiJson("/api/links/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: target }),
      });
      clearNode(box);
      box.appendChild(buildLinkSandboxCard(data));
    } catch (err) {
      clearNode(box);
      box.appendChild(el("div", "simple-error", err.message));
    } finally {
      btn.disabled = false;
    }
  }

  // ── Eval & Benchmarks Tab ─────────────────────────────────────────────────

  function renderEvalTab(overview) {
    const container = document.getElementById("eval-content");
    clearNode(container);
    const ev = overview.eval_summary;
    if (!ev) {
      container.appendChild(el("div", "empty-state", "Evaluation summary not available."));
      return;
    }

    container.appendChild(el("h2", "subcard-title", "40-message evaluation vs. exact-indicator baseline"));
    const ch = ev.cluehunter.metrics;
    const base = ev.baseline_exact.metrics;
    const tbl = el("table", "data-table");
    const thead = el("thead");
    const hrow = el("tr");
    ["Method", "Precision", "Recall", "F1", "TP/FP/FN"].forEach((h, i) => hrow.appendChild(el("th", i > 0 ? "num" : "", h)));
    thead.appendChild(hrow);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    [["Exact baseline", base], ["ClueHunter rules", ch]].forEach(([label, m]) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", label));
      tr.appendChild(el("td", "num", m.precision.toFixed(4)));
      tr.appendChild(el("td", "num", m.recall.toFixed(4)));
      tr.appendChild(el("td", "num", m.f1.toFixed(4)));
      tr.appendChild(el("td", "num", `${m.true_positive_pairs}/${m.false_positive_pairs}/${m.false_negative_pairs}`));
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    container.appendChild(tbl);

    container.appendChild(el("div", "section-label", "Adversarial trap scorecard"));
    const traps = ev.traps || {};
    const trapWrap = el("div", "trap-list");
    [
      ["URL shortener trap (S-009 / S-033)", traps.url_shortener_ignored],
      ["Legitimate alerts stay unlinked", traps.legitimate_messages_unlinked],
      ["Common registrar > 48h ignored (S-034)", traps.common_registrar_ignored],
      ["Prompt injection trap still linked (S-010)", traps.prompt_injection_still_linked],
    ].forEach(([label, passed]) => {
      const row = el("div", "trap-row");
      row.appendChild(el("span", "", label));
      row.appendChild(el("span", passed ? "badge badge-safe" : "badge badge-strong", passed ? "PASS" : "FAIL"));
      trapWrap.appendChild(row);
    });
    container.appendChild(trapWrap);

    container.appendChild(el("div", "section-label", "Per-campaign recall"));
    Object.entries(ev.per_campaign || {}).forEach(([name, stats]) => {
      const row = el("div", "bar-row");
      const head = el("div", "bar-head");
      head.appendChild(el("span", "", `${name.replace(/_/g, " ")} (n=${stats.size})`));
      head.appendChild(el("span", "", `CH ${(stats.cluehunter_recall * 100).toFixed(0)}% vs Base ${(stats.baseline_recall * 100).toFixed(0)}%`));
      const track = el("div", "bar-track");
      const fill = el("div", "bar-fill");
      fill.style.width = `${Math.round(stats.cluehunter_recall * 100)}%`;
      track.appendChild(fill);
      row.appendChild(head);
      row.appendChild(track);
      container.appendChild(row);
    });

    const misses = Object.values(ev.per_campaign || {}).flatMap((c) => c.missed_members || []);
    if (misses.length) {
      const missBox = el("div", "callout-warn");
      missBox.textContent = `Published misses (${misses.join(", ")}): Saaras v4 drifted on repeated zeros in synthetic Bulbul 'shubh' audio clips (+91000000000000014). Kept un-hacked so real ASR limits stay visible.`;
      container.appendChild(missBox);
    }

    const bench = overview.benchmark_summary;
    if (bench && bench.audio_codec_curve && bench.audio_codec_curve.length) {
      container.appendChild(el("div", "section-label", "Slow-network benchmarks (measured live)"));
      const bTbl = el("table", "data-table");
      const btHead = el("thead");
      const bhr = el("tr");
      ["Test", "Size", "Latency", "Accuracy"].forEach((h, i) => bhr.appendChild(el("th", i > 0 ? "num" : "", h)));
      btHead.appendChild(bhr);
      bTbl.appendChild(btHead);

      const btBody = el("tbody");
      const img500 = (bench.image_compression_curve || []).find((x) => x.sample_id === "S-001" && x.profile === "500px_q40_jpg");
      const img360 = (bench.image_compression_curve || []).find((x) => x.sample_id === "S-001" && x.profile === "360px_q20_jpg");
      const ogg = bench.audio_codec_curve.find((x) => x.codec === "ogg_opus_24kbps");
      const rows = [];
      if (img500) rows.push(["Hindi OCR (500px Q40)", `${img500.size_kb} KB`, `${img500.latency_s}s`, `${Math.round(img500.indicator_recall_vs_png * 100)}% ind`]);
      if (img360) rows.push(["Hindi OCR cliff (360px Q20)", `${img360.size_kb} KB`, `${img360.latency_s}s`, `${Math.round(img360.indicator_recall_vs_png * 100)}% ind`]);
      if (ogg) rows.push(["20s Hindi Audio (Opus 24k)", `${ogg.size_kb} KB`, `${ogg.latency_s}s`, ogg.expected_phone_extracted ? "100% phone" : "Miss"]);

      rows.forEach((cols) => {
        const tr = el("tr");
        cols.forEach((val, idx) => tr.appendChild(el("td", idx > 0 ? "num" : "", val)));
        btBody.appendChild(tr);
      });
      bTbl.appendChild(btBody);
      container.appendChild(bTbl);
    }
  }

  // ── Smart File Preparation (Silent SHA-256 Instant Hit + Auto Compression) ─

  async function sha256Hex(arrayBuffer) {
    if (!window.crypto || !window.crypto.subtle) return null;
    const digest = await window.crypto.subtle.digest("SHA-256", arrayBuffer);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function compressImageIfNeeded(file, keepOriginal) {
    return new Promise((resolve) => {
      const isImage = /\.(png|jpe?g)$/i.test(file.name) && file.type.startsWith("image/");
      if (!isImage) {
        resolve({ file, originalKb: file.size / 1024, finalKb: file.size / 1024, width: null, compressed: false });
        return;
      }
      const img = new Image();
      const objUrl = URL.createObjectURL(file);
      img.onload = () => {
        const origW = img.naturalWidth;
        const origH = img.naturalHeight;
        URL.revokeObjectURL(objUrl);

        if (keepOriginal || (file.size <= 300 * 1024 && origW <= 1080)) {
          resolve({ file, originalKb: file.size / 1024, finalKb: file.size / 1024, width: origW, compressed: false });
          return;
        }
        const targetW = origW > 1080 ? 1080 : origW;
        const targetH = Math.round((origH * targetW) / origW);
        const canvas = document.createElement("canvas");
        canvas.width = targetW;
        canvas.height = targetH;
        const ctx = canvas.getContext("2d");
        ctx.fillStyle = "#ffffff";
        ctx.fillRect(0, 0, targetW, targetH);
        ctx.drawImage(img, 0, 0, targetW, targetH);

        canvas.toBlob(
          (blob) => {
            if (!blob || blob.size >= file.size) {
              resolve({ file, originalKb: file.size / 1024, finalKb: file.size / 1024, width: origW, compressed: false });
              return;
            }
            const baseName = file.name.replace(/\.[^.]+$/, "");
            const jpgFile = new File([blob], `${baseName}.jpg`, { type: "image/jpeg" });
            resolve({ file: jpgFile, originalKb: file.size / 1024, finalKb: jpgFile.size / 1024, width: targetW, compressed: true });
          },
          "image/jpeg",
          0.82
        );
      };
      img.onerror = () => {
        URL.revokeObjectURL(objUrl);
        resolve({ file, originalKb: file.size / 1024, finalKb: file.size / 1024, width: null, compressed: false });
      };
      img.src = objUrl;
    });
  }

  function clearSelectedFile() {
    state.fileRequest += 1; // drop any compression still running for the old file
    document.getElementById("upload-file").value = "";
    state.preparedFile = null;
    state.preparedImageWidth = null;
    if (state.selectedThumbUrl) {
      URL.revokeObjectURL(state.selectedThumbUrl);
      state.selectedThumbUrl = null;
    }
    const thumb = document.getElementById("selected-file-thumb");
    thumb.removeAttribute("src");
    thumb.classList.add("hidden");
    document.getElementById("selected-file-bar").classList.add("hidden");
    document.getElementById("drop-zone").classList.remove("hidden");
  }

  async function handleSimpleFileSelected() {
    const fileInput = document.getElementById("upload-file");
    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      clearSelectedFile();
      return;
    }

    // Until this file is ready, submit falls back to the original rather than to a previously prepared file
    const request = (state.fileRequest += 1);
    state.preparedFile = null;
    state.preparedImageWidth = null;

    const bar = document.getElementById("selected-file-bar");
    const nameEl = document.getElementById("selected-file-name");
    const noteEl = document.getElementById("selected-file-note");
    const thumb = document.getElementById("selected-file-thumb");
    const errEl = document.getElementById("upload-error");
    errEl.classList.add("hidden");

    if (state.selectedThumbUrl) {
      URL.revokeObjectURL(state.selectedThumbUrl);
      state.selectedThumbUrl = null;
    }
    const sizeText = `${Math.max(1, Math.round(file.size / 1024))} KB`;
    if (file.type && file.type.startsWith("image/")) {
      state.selectedThumbUrl = URL.createObjectURL(file);
      thumb.src = state.selectedThumbUrl;
      thumb.classList.remove("hidden");
    } else {
      thumb.classList.add("hidden");
    }

    document.getElementById("drop-zone").classList.add("hidden");
    bar.classList.remove("hidden");
    nameEl.textContent = file.name;
    noteEl.textContent = sizeText;

    // Instant silent zero-byte SHA-256 check -> opens saved verdict directly + triggers unanalyzed link backfill
    try {
      const buf = await file.arrayBuffer();
      const hex = await sha256Hex(buf);
      if (hex) {
        const { data: chk } = await apiJson(`/api/check-hash/${hex}`);
        if (request !== state.fileRequest) return;
        if (chk && chk.found) {
          noteEl.textContent = "Already checked · instant result";
          state.preparedFile = file;
          if (file.type && file.type.startsWith("image/")) {
            if (state.activeSimpleLocalThumb) URL.revokeObjectURL(state.activeSimpleLocalThumb);
            state.activeSimpleLocalThumb = URL.createObjectURL(file);
            state.activeSimpleLocalMeta = { name: file.name, sizeText };
          }
          await renderSimpleVerdict(chk.message_id, { dedup_hit: true, dedup_tier: chk.tier, submission_count: chk.submission_count });
          return;
        }
      }
    } catch (_) {}

    if (state.selectedModality === "screenshot") {
      const res = await compressImageIfNeeded(file, false);
      if (request !== state.fileRequest) return;
      state.preparedFile = res.file;
      state.preparedImageWidth = res.width;
      if (res.compressed) {
        noteEl.textContent = `${Math.round(res.originalKb)} KB -> ${Math.round(res.finalKb)} KB`;
      }
    } else {
      state.preparedFile = file;
    }
  }

  function syncModalityUI(modality, { fromUserTabClick = true } = {}) {
    state.selectedModality = modality;
    if (fromUserTabClick && state.activeSimpleRecordId) {
      resetSimpleToComposer(null);
    }
    clearSelectedFile();
    markActiveModality(modality);
    const fileWrap = document.getElementById("field-file-wrap");
    const textWrap = document.getElementById("field-text-wrap");
    const fileInput = document.getElementById("upload-file");

    if (modality === "text") {
      fileWrap.classList.add("hidden");
      textWrap.classList.remove("hidden");
    } else if (modality === "screenshot") {
      fileWrap.classList.remove("hidden");
      textWrap.classList.add("hidden");
      document.getElementById("drop-primary-text").textContent = "Choose a screenshot or drop it here";
      document.getElementById("drop-secondary-text").textContent = "PNG, JPG or PDF, up to 15 MB";
      fileInput.accept = ".png,.jpg,.jpeg,.pdf";
    } else {
      fileWrap.classList.remove("hidden");
      textWrap.classList.add("hidden");
      document.getElementById("drop-primary-text").textContent = "Choose a call recording or drop it here";
      document.getElementById("drop-secondary-text").textContent = "WAV, MP3, OGG or M4A, up to 30 seconds";
      fileInput.accept = ".wav,.mp3,.ogg,.opus,.m4a,.flac,.aac,.webm";
    }
  }

  async function submitSimpleCheck(evt) {
    evt.preventDefault();
    const errEl = document.getElementById("upload-error");
    const progEl = document.getElementById("upload-progress");
    const submitBtn = document.getElementById("submit-upload-btn");
    const consentBox = document.getElementById("upload-consent");
    const consentLabel = document.getElementById("consent-label");

    clearNode(errEl);
    errEl.classList.add("hidden");
    consentLabel.classList.remove("consent-highlight");

    const fd = new FormData();
    fd.append("consent", "true");
    fd.append("source_type", state.selectedModality);
    fd.append("language", document.getElementById("upload-language").value);

    let chosenOriginalFile = null;
    if (state.selectedModality === "text") {
      const rawText = document.getElementById("upload-text").value.trim();
      if (!rawText) {
        errEl.textContent = "Paste a message to check.";
        errEl.classList.remove("hidden");
        document.getElementById("upload-text").focus();
        return;
      }
      fd.append("text", rawText);
    } else {
      chosenOriginalFile = (document.getElementById("upload-file").files || [])[0] || null;
      const fileToSend = state.preparedFile || chosenOriginalFile;
      if (!fileToSend) {
        errEl.textContent = `Choose a ${state.selectedModality === "audio" ? "call audio" : "screenshot"} file to check.`;
        errEl.classList.remove("hidden");
        return;
      }
      fd.append("file", fileToSend, fileToSend.name);
      if (state.preparedImageWidth) fd.append("image_width", String(state.preparedImageWidth));
    }

    if (!consentBox.checked) {
      consentLabel.classList.add("consent-highlight");
      errEl.textContent = "Tick the consent box above so ClueHunter can send this to Sarvam AI.";
      errEl.classList.remove("hidden");
      consentBox.focus();
      return;
    }

    submitBtn.disabled = true;
    progEl.classList.remove("hidden");
    progEl.textContent = "Reading message...";
    const t1 = setTimeout(() => { progEl.textContent = "Checking scam tactics, links in sandbox, and campaigns..."; }, 1300);

    try {
      const { data } = await apiJson("/api/analyze", { method: "POST", body: fd });
      clearTimeout(t1);
      progEl.classList.add("hidden");

      if (chosenOriginalFile && chosenOriginalFile.type && chosenOriginalFile.type.startsWith("image/")) {
        if (state.activeSimpleLocalThumb) URL.revokeObjectURL(state.activeSimpleLocalThumb);
        state.activeSimpleLocalThumb = URL.createObjectURL(chosenOriginalFile);
        state.activeSimpleLocalMeta = {
          name: chosenOriginalFile.name,
          sizeText: `${Math.max(1, Math.round(chosenOriginalFile.size / 1024))} KB`,
        };
      } else {
        state.activeSimpleLocalThumb = null;
        state.activeSimpleLocalMeta = null;
      }

      await loadGraph(true);
      await loadAuthState();
      await renderSimpleVerdict(data.record.id, data);
    } catch (err) {
      clearTimeout(t1);
      progEl.classList.add("hidden");
      errEl.textContent = err.message;
      if (err.code === "GUEST_QUOTA_EXCEEDED" && state.auth && state.auth.google_oauth_enabled) {
        const upgradeLink = el("a", "btn btn-google btn-sm", "Sign in with Google for more checks");
        upgradeLink.href = "/api/auth/google/start";
        upgradeLink.style.marginTop = "8px";
        errEl.appendChild(document.createElement("br"));
        errEl.appendChild(upgradeLink);
      }
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = false;
    }
  }

  // ── Advanced Upload Modal (BYOK, Passcode, Keep-Original) ─────────────────

  function syncAdvModality(modality) {
    state.advModality = modality;
    document.querySelectorAll(".adv-mod-btn").forEach((b) => b.classList.toggle("active", b.dataset.modality === modality));
    document.getElementById("adv-file-wrap").classList.toggle("hidden", modality === "text");
    document.getElementById("adv-text-wrap").classList.toggle("hidden", modality !== "text");
    document.getElementById("adv-keep-orig-wrap").classList.toggle("hidden", modality !== "screenshot");
    document.getElementById("adv-upload-file").accept =
      modality === "screenshot" ? ".png,.jpg,.jpeg,.pdf" : ".wav,.mp3,.ogg,.opus,.m4a,.flac,.aac,.webm";
  }

  function openAdvModal() {
    state.modalOpener = document.activeElement;
    document.getElementById("adv-upload-error").classList.add("hidden");
    document.getElementById("adv-upload-modal").classList.remove("hidden");
    document.querySelector("#adv-upload-modal .adv-mod-btn").focus();
  }

  function closeAdvModal() {
    const modal = document.getElementById("adv-upload-modal");
    if (modal.classList.contains("hidden")) return;
    modal.classList.add("hidden");
    if (state.modalOpener) state.modalOpener.focus();
    state.modalOpener = null;
  }

  /** Close on Escape and keep Tab inside the open dialog. */
  function handleModalKeys(evt) {
    const modal = document.getElementById("adv-upload-modal");
    if (modal.classList.contains("hidden")) return;
    if (evt.key === "Escape") {
      closeAdvModal();
      return;
    }
    if (evt.key !== "Tab") return;
    const focusable = [...modal.querySelectorAll("button, input, select, textarea")].filter(
      (node) => !node.disabled && node.offsetParent !== null
    );
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (evt.shiftKey && document.activeElement === first) {
      evt.preventDefault();
      last.focus();
    } else if (!evt.shiftKey && document.activeElement === last) {
      evt.preventDefault();
      first.focus();
    }
  }

  async function submitAdvUpload(evt) {
    evt.preventDefault();
    const errEl = document.getElementById("adv-upload-error");
    const statusEl = document.getElementById("adv-upload-status");
    const submitBtn = document.getElementById("submit-adv-upload-btn");
    errEl.classList.add("hidden");
    statusEl.classList.remove("hidden");
    statusEl.textContent = "Running analysis & link sandbox...";
    submitBtn.disabled = true;

    try {
      const headers = {};
      const byok = document.getElementById("adv-byok-key").value.trim();
      const pass = document.getElementById("adv-passcode").value.trim();
      if (byok) headers["X-Sarvam-Api-Key"] = byok;
      else if (pass) headers["X-Demo-Passcode"] = pass;

      const fd = new FormData();
      fd.append("consent", "true");
      fd.append("source_type", state.advModality);
      fd.append("language", document.getElementById("adv-upload-language").value);

      if (state.advModality === "text") {
        const txt = document.getElementById("adv-upload-text").value.trim();
        if (!txt) throw new Error("Paste text first.");
        fd.append("text", txt);
      } else {
        const rawFile = (document.getElementById("adv-upload-file").files || [])[0];
        if (!rawFile) throw new Error("Choose a file first.");
        let sendFile = rawFile;
        if (state.advModality === "screenshot") {
          const keepOrig = document.getElementById("adv-keep-original-cb").checked;
          const res = await compressImageIfNeeded(rawFile, keepOrig);
          sendFile = res.file;
          if (res.width) fd.append("image_width", String(res.width));
        }
        fd.append("file", sendFile, sendFile.name);
      }

      const { data } = await apiJson("/api/analyze", { method: "POST", headers, body: fd });
      document.getElementById("adv-byok-key").value = "";
      closeAdvModal();
      statusEl.classList.add("hidden");
      await loadGraph(true);
      await loadAuthState();
      await inspectNode(data.record.id, data);
      if (state.cy) {
        const node = state.cy.getElementById(data.record.id);
        if (node.length) {
          state.cy.elements().unselect();
          node.select();
          state.cy.fit(node.closedNeighborhood(), 70);
        }
      }
    } catch (err) {
      statusEl.classList.add("hidden");
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = !document.getElementById("adv-consent").checked;
    }
  }

  // ── Event Binding & Initialization ────────────────────────────────────────

  function bindEvents() {
    document.getElementById("btn-view-simple").addEventListener("click", () => switchView("simple"));
    document.getElementById("btn-view-advanced").addEventListener("click", () => switchView("advanced"));
    document.getElementById("theme-toggle-btn").addEventListener("click", () => applyTheme(state.theme === "dark" ? "light" : "dark"));
    document.getElementById("auth-notice-dismiss").addEventListener("click", () => document.getElementById("auth-notice-bar").classList.add("hidden"));
    document.getElementById("logout-btn").addEventListener("click", async () => {
      await fetch("/api/auth/logout", { method: "POST" }).catch(() => {});
      // Do not leave a private result on screen after signing out
      resetSimpleToComposer("screenshot");
      await loadAuthState();
      await loadGraph(true);
      if (state.advancedReady) inspectNode("S-001");
    });

    // Simple View controls
    document.getElementById("btn-check-another").addEventListener("click", () => resetSimpleToComposer("screenshot"));
    document.querySelectorAll(".utab-btn").forEach((btn) =>
      btn.addEventListener("click", () => syncModalityUI(btn.dataset.modality, { fromUserTabClick: true }))
    );
    document.querySelectorAll(".example-pill").forEach((chip) => chip.addEventListener("click", () => renderSimpleVerdict(chip.dataset.sample)));
    document.getElementById("upload-file").addEventListener("change", handleSimpleFileSelected);
    document.getElementById("clear-file-btn").addEventListener("click", clearSelectedFile);
    document.getElementById("upload-consent").addEventListener("change", () => {
      document.getElementById("consent-label").classList.remove("consent-highlight");
      document.getElementById("upload-error").classList.add("hidden");
    });
    document.getElementById("upload-text").addEventListener("keydown", (evt) => {
      if ((evt.metaKey || evt.ctrlKey) && evt.key === "Enter") {
        document.getElementById("simple-check-form").requestSubmit();
      }
    });
    document.getElementById("simple-check-form").addEventListener("submit", submitSimpleCheck);

    const dropZone = document.getElementById("drop-zone");
    ["dragenter", "dragover"].forEach((ev) => {
      dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.add("drag-over"); });
    });
    ["dragleave", "drop"].forEach((ev) => {
      dropZone.addEventListener(ev, (e) => { e.preventDefault(); dropZone.classList.remove("drag-over"); });
    });
    dropZone.addEventListener("drop", (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length) {
        document.getElementById("upload-file").files = files;
        handleSimpleFileSelected();
      }
    });

    // Advanced View controls
    document.querySelectorAll(".tab-btn").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));
    document.querySelectorAll(".story-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        document.querySelectorAll(".story-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        if (btn.dataset.action === "reset-all") {
          stopHuntStream();
          clearGraphHighlights();
          document.getElementById("filter-campaign").value = "all";
          document.getElementById("filter-language").value = "all";
          document.getElementById("filter-source").value = "all";
          document.getElementById("filter-confidence").value = "all";
          await loadGraph(false);
          if (state.cy) state.cy.fit(undefined, 28);
          return;
        }
        if (btn.dataset.seed) startHuntStream(btn.dataset.seed);
      });
    });

    ["filter-campaign", "filter-language", "filter-source", "filter-confidence"].forEach((id) => {
      document.getElementById(id).addEventListener("change", () => {
        stopHuntStream();
        clearGraphHighlights();
        loadGraph(false);
      });
    });
    document.getElementById("btn-fit").addEventListener("click", () => { if (state.cy) state.cy.fit(undefined, 28); });
    document.getElementById("btn-clear-filters").addEventListener("click", () => {
      stopHuntStream();
      clearGraphHighlights();
      document.querySelectorAll(".story-btn").forEach((b) => b.classList.remove("active"));
      document.getElementById("filter-campaign").value = "all";
      document.getElementById("filter-language").value = "all";
      document.getElementById("filter-source").value = "all";
      document.getElementById("filter-confidence").value = "all";
      loadGraph(false);
    });
    document.getElementById("run-hunt-btn").addEventListener("click", () => {
      const seed = document.getElementById("hunt-seed-select").value;
      if (seed) startHuntStream(seed);
    });
    document.getElementById("btn-translate-warning").addEventListener("click", loadCampaignWarning);
    document.getElementById("warn-campaign").addEventListener("change", loadCampaignWarning);
    document.getElementById("warn-language").addEventListener("change", loadCampaignWarning);
    document.getElementById("btn-speak-warning").addEventListener("click", playSpokenWarning);
    document.getElementById("btn-copy-1930").addEventListener("click", async () => {
      const statusEl = document.getElementById("warning-status");
      if (!state.lastWarningPacket) return;
      try {
        await navigator.clipboard.writeText(state.lastWarningPacket);
        statusEl.textContent = "Masked 1930 report copied.";
      } catch (_) {
        statusEl.textContent = "Expand packet below to copy.";
      }
    });
    document.getElementById("btn-print-1930").addEventListener("click", () => { if (state.lastWarningPacket) window.print(); });
    document.getElementById("passive-lookup-form").addEventListener("submit", runSandboxedLinkLookup);

    // Advanced BYOK modal
    const advModal = document.getElementById("adv-upload-modal");
    document.getElementById("open-adv-upload-btn").addEventListener("click", openAdvModal);
    document.getElementById("close-adv-upload-btn").addEventListener("click", closeAdvModal);
    document.getElementById("cancel-adv-upload-btn").addEventListener("click", closeAdvModal);
    advModal.addEventListener("click", (evt) => { if (evt.target === evt.currentTarget) closeAdvModal(); });
    document.addEventListener("keydown", handleModalKeys);
    document.querySelectorAll(".adv-mod-btn").forEach((b) => b.addEventListener("click", () => syncAdvModality(b.dataset.modality)));
    document.getElementById("adv-consent").addEventListener("change", (evt) => {
      document.getElementById("submit-adv-upload-btn").disabled = !evt.target.checked;
    });
    document.getElementById("adv-upload-form").addEventListener("submit", submitAdvUpload);
  }

  async function init() {
    state.deviceId = getOrCreateDeviceId();

    let savedTheme = null;
    let savedView = null;
    try {
      savedTheme = localStorage.getItem("ch_theme");
      savedView = localStorage.getItem("ch_view");
    } catch (_) {}
    applyTheme(savedTheme === "light" ? "light" : "dark");

    bindEvents();
    handleUrlAuthNotices();
    switchView(savedView === "advanced" ? "advanced" : "simple", { persist: false });

    try {
      await Promise.all([loadOverview(), loadAuthState({ applySavedView: !savedView })]);
      await loadGraph(true);
      if (state.view === "advanced") ensureAdvancedReady();
    } catch (err) {
      showAuthNotice(`Could not initialize ClueHunter: ${err.message}`);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
