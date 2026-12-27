/* ClueHunter Dual-Mode Web Frontend (Clean Simple Citizen View + Full Advanced Forensic View)
 * Strict XSS safety: builds all DOM nodes via textContent and createTextNode only.
 * Auth: Google-only OAuth 2.0 + PKCE, env-gated guest & weekly quotas, plus Advanced BYOK.
 */
(() => {
  "use strict";

  const CAMPAIGN_COLORS = {
    "CH-001": "#c43b1b",
    "CH-002": "#1d4ed8",
    "CH-003": "#b45309",
    "CH-004": "#0e7c7b",
    "CH-005": "#6d3ec4",
  };
  const UNLINKED_COLOR = "#64748b";
  const FALLBACK_COLORS = ["#9d3d7a", "#3f7d20", "#b84a39", "#2a6f97"];

  const TACTIC_HUMAN = {
    urgency: { label: "False urgency", hint: "Pushes you to act immediately before thinking." },
    threat: { label: "Fear or threat", hint: "Threatens account block, arrest, or service cutoff." },
    impersonation: { label: "Impersonation", hint: "Poses as a bank, courier, police, or utility official." },
    secrecy: { label: "Secrecy pressure", hint: "Tells you not to share or verify with anyone." },
    payment_request: { label: "Payment pressure", hint: "Asks for a small UPI fee, claim click, or transfer." },
    remote_access: { label: "Remote access risk", hint: "Pushes an unknown APK or screen-sharing app." },
    reward: { label: "Too-good-to-be-true lure", hint: "Promises instant cash, refund, or easy income." },
  };

  const state = {
    view: "simple",
    theme: "light",
    deviceId: null,
    auth: null,
    overview: null,
    graph: null,
    graphEtag: null,
    cy: null,
    activeEventSource: null,
    selectedModality: "screenshot",
    advModality: "screenshot",
    preparedFile: null,
    preparedImageWidth: null,
    selectedThumbUrl: null,
    lastWarningPacket: "",
    activeAudioUrl: null,
    simpleWarningLang: "hi-IN",
  };

  // ── Safe DOM Helpers ──────────────────────────────────────────────────────

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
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
    state.theme = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", state.theme);
    document.getElementById("theme-toggle-btn").textContent = state.theme === "dark" ? "Light" : "Dark";
    try {
      localStorage.setItem("ch_theme", state.theme);
    } catch (_) {}
    if (state.cy) {
      const labelColor = state.theme === "dark" ? "#e5e7eb" : "#12161f";
      const borderColor = state.theme === "dark" ? "#111317" : "#ffffff";
      const accentColor = state.theme === "dark" ? "#2ba895" : "#0f6257";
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
      signInBtn.classList.remove("hidden");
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
      document.getElementById("stat-precision").textContent = `${prec}% precision`;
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

  // ── Clean Simple Verdict Card (Human-First, Honest Severity) ──────────────

  async function renderSimpleVerdict(recordId, uploadExtra = null) {
    document.querySelectorAll(".example-pill").forEach((chip) => {
      chip.classList.toggle("active", chip.dataset.sample === recordId);
    });

    const card = document.getElementById("simple-verdict-card");
    const container = document.getElementById("simple-verdict-content");
    card.classList.remove("hidden");
    clearNode(container);
    container.appendChild(el("div", "simple-status", "Checking message..."));

    try {
      const { data: msg } = await apiJson(`/api/messages/${encodeURIComponent(recordId)}`);
      clearNode(container);

      const campObj =
        msg.campaign_id && state.graph
          ? state.graph.campaigns.find((c) => c.id === msg.campaign_id)
          : null;
      const campSize = campObj ? campObj.size : msg.edges.length + 1;

      // 1. Clear, honest 3-tier verdict (never show green when scam warning signs were found)
      const top = el("div", "verdict-top");
      let pillClass = "verdict-pill verdict-pill-safe";
      let pillText = "No scam signs found";
      let headline = "No scam signs found";
      let summary = "We did not spot scam tactics or links to known campaigns in this message.";

      if (msg.campaign_id && !msg.campaign_possible) {
        pillClass = "verdict-pill verdict-pill-danger";
        pillText = `Scam campaign · ${campSize} matching reports`;
        headline = "Linked to a scam campaign";
        summary = `Matches ${campSize} other scam reports using the same phone number, UPI ID, or website.`;
      } else if (msg.campaign_id && msg.campaign_possible) {
        pillClass = "verdict-pill verdict-pill-caution";
        pillText = `Possible campaign · ${campSize} similar reports`;
        headline = "Likely part of a scam campaign";
        summary = `Matches ${campSize} similar messages through shared domain patterns and the same scam script.`;
      } else if (msg.cues.length > 0) {
        pillClass = "verdict-pill verdict-pill-caution";
        pillText = `${msg.cues.length} warning sign${msg.cues.length === 1 ? "" : "s"} found`;
        headline = "Be careful. This looks suspicious.";
        summary =
          "Not linked to other reports yet, but the wording uses common scam pressure tactics.";
      }

      const pillRow = el("div", "badge-row");
      const pill = el("span", pillClass);
      pill.appendChild(el("span", "verdict-dot"));
      pill.appendChild(document.createTextNode(pillText));
      pillRow.appendChild(pill);
      if (msg.origin === "synthetic") {
        pillRow.appendChild(el("span", "badge badge-muted", "Example"));
      }
      top.appendChild(pillRow);
      top.appendChild(el("h2", "verdict-headline", headline));
      top.appendChild(el("p", "verdict-summary", summary));
      container.appendChild(top);

      if (uploadExtra && uploadExtra.low_clarity_ocr) {
        const notice = el("div", "callout-warn");
        notice.textContent = "This screenshot is low resolution, so some characters may be harder to read.";
        container.appendChild(notice);
      }

      // 2. Concise human-readable reasons (deduplicated by tactic, max 4)
      if (msg.cues.length) {
        const reasons = el("div", "reasons-block");
        reasons.appendChild(el("div", "quiet-heading", "Why it was flagged"));
        const ul = el("ul", "reason-list");
        const seenTypes = new Set();
        msg.cues.forEach((cue) => {
          if (seenTypes.has(cue.type) || seenTypes.size >= 4) return;
          seenTypes.add(cue.type);
          const info = TACTIC_HUMAN[cue.type] || { label: cue.type.replace(/_/g, " "), hint: "" };
          const li = el("li", "reason-row");
          li.appendChild(el("span", "reason-title", info.label));
          if (info.hint) li.appendChild(el("span", "reason-hint", info.hint));
          li.appendChild(el("span", "reason-quote", `"${cue.quote}"`));
          ul.appendChild(li);
        });
        reasons.appendChild(ul);
        container.appendChild(reasons);
      }

      // Only surface compact matched clues on linked campaigns (keeps suspicious/safe cards extra clean)
      if (msg.campaign_id && msg.indicators.length) {
        const cluesWrap = el("div", "clues-inline");
        cluesWrap.appendChild(el("span", "clues-prefix", "Matched clues:"));
        msg.indicators.slice(0, 3).forEach((ind) => {
          cluesWrap.appendChild(el("span", "clue-chip", ind.value));
        });
        container.appendChild(cluesWrap);
      }

      // 3. Actionable "What to do next" box (always concise & above the fold)
      const nextBox = el("div", "next-steps-box");
      nextBox.appendChild(el("div", "quiet-heading", "What to do"));

      if (msg.campaign_id) {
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
        nextBox.appendChild(langRow);

        const warnText = el("p", "simple-warn-text", "Loading warning...");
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
          } catch (e) {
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

        nextBox.appendChild(warnText);
        nextBox.appendChild(warnAudio);
        nextBox.appendChild(warnStatus);
        loadSimpleWarn();
      } else if (msg.cues.length > 0) {
        nextBox.appendChild(
          el(
            "p",
            "next-steps-copy",
            "Do not click shortened links, pay small verification fees, or share OTPs. If you lost money or shared details, report immediately to 1930 or cybercrime.gov.in."
          )
        );
      } else {
        nextBox.appendChild(
          el(
            "p",
            "next-steps-copy",
            "Still double-check directly in your official bank or courier app before acting on any money request."
          )
        );
      }
      container.appendChild(nextBox);

      // 4. Collapsible extracted text, preview & masked clues (collapsed by default -> zero screen clutter)
      const details = el("details", "simple-details");
      details.appendChild(el("summary", "", "Show message text and details"));
      const detBody = el("div", "simple-details-body");
      if (msg.media_url && msg.source_type === "screenshot") {
        const img = el("img", "media-thumb");
        img.src = msg.media_url;
        img.alt = `Screenshot ${msg.id}`;
        detBody.appendChild(img);
      } else if (msg.media_url && msg.source_type === "audio") {
        const aud = el("audio", "audio-player");
        aud.controls = true;
        aud.preload = "none";
        aud.src = msg.media_url;
        detBody.appendChild(aud);
      }
      detBody.appendChild(el("div", "message-text-box", msg.text_masked || "(no text extracted)"));
      if (msg.indicators.length) {
        const indRow = el("div", "clues-inline");
        msg.indicators.forEach((ind) => {
          indRow.appendChild(el("span", "clue-chip", `${ind.type}: ${ind.value}`));
        });
        detBody.appendChild(indRow);
      }
      details.appendChild(detBody);
      container.appendChild(details);

      // 5. Subtle footer actions
      const footerRow = el("div", "verdict-footer-row");
      const metaLabel =
        uploadExtra && uploadExtra.dedup_hit
          ? "Matched a saved check (0 quota used)"
          : `${msg.language_name} · ${msg.source_type}`;
      footerRow.appendChild(el("span", "muted-note", metaLabel));
      const footerActions = el("div", "verdict-footer-actions");
      const resetBtn = el("button", "btn-link", "Check another");
      resetBtn.type = "button";
      resetBtn.addEventListener("click", () => {
        clearSelectedFile();
        document.getElementById("upload-text").value = "";
        document.getElementById("simple-verdict-card").classList.add("hidden");
        document.querySelectorAll(".example-pill").forEach((c) => c.classList.remove("active"));
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
      const openAdv = el("button", "btn-link", "Open graph in Advanced →");
      openAdv.type = "button";
      openAdv.addEventListener("click", () => switchView("advanced", { focusRecordId: msg.id }));
      footerActions.appendChild(resetBtn);
      footerActions.appendChild(openAdv);
      footerRow.appendChild(footerActions);
      container.appendChild(footerRow);

      card.scrollIntoView({ behavior: "smooth", block: "nearest" });
    } catch (err) {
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

    const { status, data, headers: respHeaders } = await apiJson(url, { headers });
    if (status === 304 && state.graph) return state.graph;

    state.graph = data;
    if (!qs) {
      state.graphEtag = respHeaders.get("etag") || data.etag || null;
      populateDynamicSelectors(data);
      document.getElementById("stat-messages").textContent = `${data.total_nodes} messages`;
      document.getElementById("stat-campaigns").textContent = `${data.campaigns.length} campaigns`;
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
    const labelColor = state.theme === "dark" ? "#e5e7eb" : "#12161f";
    const borderColor = state.theme === "dark" ? "#111317" : "#ffffff";
    const accentColor = state.theme === "dark" ? "#2ba895" : "#0f6257";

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
        { selector: "edge", style: { "curve-style": "bezier", "line-color": "#be2e26", width: 3, opacity: 0.62 } },
        {
          selector: 'edge[strength = "medium"]',
          style: { "line-color": "#b45309", "line-style": "dashed", "line-dash-pattern": [6, 4], width: 2.8, opacity: 0.85 },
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

  // ── Advanced Node & Edge Inspector ────────────────────────────────────────

  async function inspectNode(recordId, uploadExtra = null) {
    switchTab("evidence");
    const container = document.getElementById("evidence-content");
    clearNode(container);
    container.appendChild(el("div", "empty-state", `Loading ${recordId}...`));
    try {
      const { data: msg } = await apiJson(`/api/messages/${encodeURIComponent(recordId)}`);
      renderNodeDetail(msg, uploadExtra);
      if (msg.campaign_id) {
        const warnSelect = document.getElementById("warn-campaign");
        if ([...warnSelect.options].some((o) => o.value === msg.campaign_id)) warnSelect.value = msg.campaign_id;
      }
      const huntSelect = document.getElementById("hunt-seed-select");
      if ([...huntSelect.options].some((o) => o.value === msg.id)) huntSelect.value = msg.id;
    } catch (err) {
      clearNode(container);
      container.appendChild(el("div", "simple-error", `Failed to load ${recordId}: ${err.message}`));
    }
  }

  function renderNodeDetail(msg, uploadExtra) {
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
        li.appendChild(el("span", "cue-quote", `"${cue.quote}"`));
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
    const huntBtn = el("button", "btn btn-primary btn-sm", `Hunt from ${msg.id}`);
    huntBtn.type = "button";
    huntBtn.addEventListener("click", () => startHuntStream(msg.id));
    actionRow.appendChild(huntBtn);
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

    es.addEventListener("start", (evt) => {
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
      setStatusBanner("Hunt stream closed.");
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

  // ── Advanced Alerts Tab & Passive Domain Lookup ───────────────────────────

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

  async function runPassiveDomainLookup(evt) {
    evt.preventDefault();
    const input = document.getElementById("passive-domain-input");
    const box = document.getElementById("passive-lookup-result");
    const btn = document.getElementById("passive-lookup-btn");
    const domain = input.value.trim();
    if (!domain) return;

    btn.disabled = true;
    box.classList.remove("hidden");
    clearNode(box);
    box.appendChild(el("div", "muted-note", `Checking ${domain} passively...`));
    try {
      const { data } = await apiJson("/api/lookup/passive", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain }),
      });
      clearNode(box);
      const row = el("div", "badge-row");
      row.appendChild(el("span", "badge badge-accent", data.domain_defanged));
      if (data.ignored_shortener) {
        row.appendChild(el("span", "badge badge-medium", "IGNORED SHORTENER"));
        box.appendChild(row);
        box.appendChild(el("p", "hunt-step-text", data.note || "Shorteners are ignored for linking."));
        return;
      }
      const isFixture = Boolean((data.rdap && data.rdap.fixture) || (data.certs && data.certs.fixture));
      row.appendChild(el("span", isFixture ? "badge badge-demo" : "badge badge-safe", isFixture ? "FIXTURE" : "LIVE · fixture: false"));
      box.appendChild(row);
      if (data.rdap) {
        box.appendChild(el("p", "hunt-step-text", `RDAP Registrar: ${data.rdap.registrar || "Unavailable"}`));
        box.appendChild(el("p", "hunt-step-text", `Registered at: ${data.rdap.registered_at || "Unavailable"}`));
      }
      if (data.certs) {
        box.appendChild(el("p", "hunt-step-text", `CT certificates found: ${(data.certs.certificates || []).length}`));
      }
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
    noteEl.textContent = `${Math.max(1, Math.round(file.size / 1024))} KB`;

    // Instant silent zero-byte SHA-256 check -> opens saved verdict directly with zero clutter
    try {
      const buf = await file.arrayBuffer();
      const hex = await sha256Hex(buf);
      if (hex) {
        const { data: chk } = await apiJson(`/api/check-hash/${hex}`);
        if (chk && chk.found) {
          noteEl.textContent = "Already checked · instant result";
          state.preparedFile = file;
          await renderSimpleVerdict(chk.message_id, { dedup_hit: true, dedup_tier: chk.tier, submission_count: chk.submission_count });
          return;
        }
      }
    } catch (_) {}

    if (state.selectedModality === "screenshot") {
      const res = await compressImageIfNeeded(file, false);
      state.preparedFile = res.file;
      state.preparedImageWidth = res.width;
      if (res.compressed) {
        noteEl.textContent = `${Math.round(res.originalKb)} KB -> ${Math.round(res.finalKb)} KB`;
      }
    } else {
      state.preparedFile = file;
    }
  }

  function syncModalityUI(modality) {
    state.selectedModality = modality;
    clearSelectedFile();
    document.querySelectorAll(".seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.modality === modality);
    });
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
      document.getElementById("drop-secondary-text").textContent = "PNG, JPG or PDF · up to 15 MB";
      fileInput.accept = ".png,.jpg,.jpeg,.pdf";
    } else {
      fileWrap.classList.remove("hidden");
      textWrap.classList.add("hidden");
      document.getElementById("drop-primary-text").textContent = "Choose a call clip or drop it here";
      document.getElementById("drop-secondary-text").textContent = "WAV, MP3, OGG or M4A · up to 30 seconds";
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
      const fileToSend = state.preparedFile || (document.getElementById("upload-file").files || [])[0];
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
    const t1 = setTimeout(() => { progEl.textContent = "Checking for scam signs and linked campaigns..."; }, 1300);

    try {
      const { data } = await apiJson("/api/analyze", { method: "POST", body: fd });
      clearTimeout(t1);
      progEl.classList.add("hidden");
      await loadGraph(true);
      await loadAuthState();
      await renderSimpleVerdict(data.record.id, data);
    } catch (err) {
      clearTimeout(t1);
      progEl.classList.add("hidden");
      errEl.textContent = err.message;
      if (err.code === "GUEST_QUOTA_EXCEEDED") {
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

  async function submitAdvUpload(evt) {
    evt.preventDefault();
    const errEl = document.getElementById("adv-upload-error");
    const statusEl = document.getElementById("adv-upload-status");
    const submitBtn = document.getElementById("submit-adv-upload-btn");
    errEl.classList.add("hidden");
    statusEl.classList.remove("hidden");
    statusEl.textContent = "Running analysis...";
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
      document.getElementById("adv-upload-modal").classList.add("hidden");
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
      await loadAuthState();
    });

    // Simple View controls
    document.querySelectorAll(".seg-btn").forEach((btn) => btn.addEventListener("click", () => syncModalityUI(btn.dataset.modality)));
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
    document.getElementById("passive-lookup-form").addEventListener("submit", runPassiveDomainLookup);

    // Advanced BYOK modal
    const advModal = document.getElementById("adv-upload-modal");
    document.getElementById("open-adv-upload-btn").addEventListener("click", () => {
      advModal.classList.remove("hidden");
      document.getElementById("adv-upload-error").classList.add("hidden");
    });
    const closeAdvModal = () => advModal.classList.add("hidden");
    document.getElementById("close-adv-upload-btn").addEventListener("click", closeAdvModal);
    document.getElementById("cancel-adv-upload-btn").addEventListener("click", closeAdvModal);
    advModal.addEventListener("click", (evt) => { if (evt.target === evt.currentTarget) closeAdvModal(); });
    document.addEventListener("keydown", (evt) => { if (evt.key === "Escape") closeAdvModal(); });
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
    if (!savedTheme && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      savedTheme = "dark";
    }
    applyTheme(savedTheme || "light");

    bindEvents();
    handleUrlAuthNotices();
    switchView(savedView === "advanced" ? "advanced" : "simple", { persist: false });

    try {
      await Promise.all([loadOverview(), loadAuthState({ applySavedView: !savedView })]);
      await loadGraph(true);
      await inspectNode("S-001");
      loadCampaignWarning();
    } catch (err) {
      showAuthNotice(`Could not initialize ClueHunter: ${err.message}`);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
