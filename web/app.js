/* ClueHunter web UI. Simple View asks for a message and answers in the same place; Advanced View shows campaigns,
 * their graph and the evidence.
 * XSS safety: every node is built with createElement and textContent, never from an HTML string.
 */
(() => {
  "use strict";

  const TACTICS = {
    urgency: { label: "Rushes you", hint: "It wants you to act before you can think or ask anyone." },
    threat: { label: "Threatens you", hint: "It says your account, power supply or legal record is at risk." },
    impersonation: { label: "Pretends to be someone else", hint: "It poses as a bank, an office, the police, a boss or someone you know." },
    secrecy: { label: "Asks you to keep quiet", hint: "It does not want you to check with anyone else." },
    payment_request: { label: "Asks for money", hint: "It wants a fee, a UPI transfer, gift cards or your codes." },
    remote_access: { label: "Wants into your phone", hint: "It pushes an unknown app or screen sharing." },
    reward: { label: "Promises easy money", hint: "It offers instant cash, a refund or easy work." },
  };

  const RISK = {
    high: { text: "High risk", tone: "tone-danger" },
    medium: { text: "Some risk", tone: "tone-caution" },
    low: { text: "No known risk", tone: "tone-safe" },
  };

  /** An unknown website we could not open gets no green label, even when nothing else speaks against it. */
  function riskOf(lk) {
    return lk.page_unread ? { text: "Not fully checked", tone: "tone-caution" } : RISK[lk.risk_level];
  }

  const TYPE_NAMES = { screenshot: "screenshot", audio: "call", text: "text" };
  const CLUE_NAMES = { phone: "Phone", upi: "UPI ID", email: "Email", url: "Link", domain: "Domain", apk_link: "App file" };

  // Names for the campaigns in the demo set, found through one known member. Other campaigns are named by what they share.
  const DEMO_CAMPAIGN_NAMES = {
    "S-001": "fake bank KYC",
    "S-005": "digital arrest",
    "S-024": "fake customs fee",
    "S-007": "electricity cut-off",
    "S-028": "part-time job",
  };
  const EVAL_NAMES = {
    fake_kyc: "Fake bank KYC",
    digital_arrest: "Digital arrest",
    parcel_customs: "Fake customs fee",
    electricity: "Electricity cut-off",
    part_time_job: "Part-time job",
  };

  const state = {
    view: "simple",
    theme: "light",
    deviceId: null,
    auth: null,
    overview: null,
    overviewReady: null, // promise for the first load of "overview"
    graph: null, // what the Advanced View currently shows (may be filtered)
    loadedGraph: null, // the same, before demo messages are taken out
    fullGraph: null, // unfiltered copy, used for the ETag, campaign names and sizes
    showDemo: true,
    graphEtag: null,
    graphRequest: 0,
    graphWidth: 0,
    focusedCampaign: null, // campaign id shown alone in the graph, or null for all
    selectedNodeId: null,
    advancedReady: false,
    activeInspectId: null,
    fileRequest: 0,
    cy: null,
    activeEventSource: null,
    selectedModality: "text",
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

  function plural(n, word) {
    return `${n} ${word}${n === 1 ? "" : "s"}`;
  }

  function capitalise(text) {
    return text ? text[0].toUpperCase() + text.slice(1) : text;
  }

  /** AI advice arrives with every address disarmed. The official reporting site must stay readable. */
  function officialText(text) {
    return String(text || "").replace(/(^|[\s(])cybercrime\[\.\]gov\[\.\]in(?=$|[\s),;]|\.(\s|$))/gi, "$1cybercrime.gov.in");
  }

  function makeButton(className, label, onClick) {
    const btn = el("button", className, label);
    btn.type = "button";
    btn.addEventListener("click", onClick);
    return btn;
  }

  /** Plain name such as "fake bank KYC", or null when nobody has named this campaign. */
  function knownCampaignName(cid) {
    const camp = state.fullGraph && state.fullGraph.campaigns.find((c) => c.id === cid);
    const member = camp && Object.keys(DEMO_CAMPAIGN_NAMES).find((id) => camp.message_ids.includes(id));
    return member ? DEMO_CAMPAIGN_NAMES[member] : null;
  }

  function campaignName(cid) {
    const known = knownCampaignName(cid);
    if (known) return capitalise(known);
    const camp = state.fullGraph && state.fullGraph.campaigns.find((c) => c.id === cid);
    const clue = camp && camp.shared_indicators[0];
    return clue ? `Shares ${clue.value}` : `Campaign ${cid}`;
  }

  function confidenceText(confidence, possible) {
    return possible ? "possible match" : `${String(confidence || "low").toLowerCase()} confidence`;
  }

  /** "Hindi (हिन्दी)", but plain "English (India)" because repeating English adds nothing. */
  function languageLabel(lang) {
    return lang.name.includes(lang.native_name) ? lang.name : `${lang.name} (${lang.native_name})`;
  }

  function languageName(code) {
    const lang = state.overview && state.overview.languages.find((l) => l.code === code);
    return lang ? lang.name : code;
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

  function applyTheme(theme, { remember = false } = {}) {
    state.theme = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", state.theme);
    const isDark = state.theme === "dark";
    document.getElementById("theme-icon-sun").classList.toggle("hidden", !isDark);
    document.getElementById("theme-icon-moon").classList.toggle("hidden", isDark);
    if (remember) {
      try {
        localStorage.setItem("ch_theme_choice", state.theme);
      } catch (_) {}
    }
    if (state.cy) state.cy.style(graphStyle());
  }

  function switchView(nextView, { persist = true, focusRecordId = null } = {}) {
    state.view = nextView === "advanced" ? "advanced" : "simple";
    const isSimple = state.view === "simple";

    document.body.dataset.view = state.view;
    document.getElementById("simple-view").classList.toggle("hidden", !isSimple);
    document.getElementById("advanced-view").classList.toggle("hidden", isSimple);
    [["btn-view-simple", isSimple], ["btn-view-advanced", !isSimple]].forEach(([id, active]) => {
      document.getElementById(id).classList.toggle("active", active);
      document.getElementById(id).setAttribute("aria-pressed", active ? "true" : "false");
    });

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
      window.scrollTo(0, 0);
      requestAnimationFrame(() => {
        ensureAdvancedReady(focusRecordId);
        if (focusRecordId) {
          const node = state.fullGraph && state.fullGraph.nodes.find((n) => n.id === focusRecordId);
          showDemoIfNeeded(focusRecordId);
          state.selectedNodeId = focusRecordId;
          focusCampaign(node ? node.campaign_id : null);
          inspectNode(focusRecordId);
        } else {
          renderGraph();
        }
      });
    }
  }

  /** Load the Advanced View's default panels once, the first time somebody actually opens it. */
  function ensureAdvancedReady(focusRecordId = null) {
    if (state.advancedReady || !state.fullGraph) return;
    state.advancedReady = true;
    if (!focusRecordId) showDefaultEvidence();
    if (state.showDemo) loadCampaignWarning();
  }

  // ── Demo Data On/Off (Advanced View) ──────────────────────────────────────

  function isDemo(recordId) {
    return Boolean(state.fullGraph && state.fullGraph.nodes.some((n) => n.id === recordId && n.origin === "synthetic"));
  }

  /** The same graph, minus the built-in demo messages when they are turned off. */
  function withoutHiddenDemo(graph) {
    if (state.showDemo) return graph;
    const nodes = graph.nodes.filter((n) => n.origin !== "synthetic");
    const ids = new Set(nodes.map((n) => n.id));
    const campaigns = graph.campaigns
      .map((c) => ({ ...c, message_ids: c.message_ids.filter((id) => ids.has(id)) }))
      .filter((c) => c.message_ids.length)
      .map((c) => ({ ...c, size: c.message_ids.length }));
    return { ...graph, nodes, campaigns, edges: graph.edges.filter((e) => ids.has(e.source) && ids.has(e.target)) };
  }

  /** Before anybody picks a message: the first demo case, or your own latest message when the demo is off. */
  function showDefaultEvidence() {
    const own = state.showDemo ? [] : state.graph.nodes.filter((n) => !n.redacted);
    const recordId = state.showDemo ? "S-001" : own.length ? own[own.length - 1].id : null;
    emphasise(recordId);
    if (recordId) {
      inspectNode(recordId);
      return;
    }
    state.activeInspectId = null;
    const container = document.getElementById("evidence-content");
    clearNode(container);
    container.appendChild(el("p", "note", state.graph.nodes.length ? "Choose a message in the graph to see its evidence." : "The evidence for your messages will appear here."));
  }

  function setShowDemo(show, { remember = false } = {}) {
    state.showDemo = show;
    document.getElementById("demo-toggle").checked = show;
    document.getElementById("guided-cases").classList.toggle("hidden", !show);
    document.getElementById("hunt-demo-note").classList.toggle("hidden", show);
    if (remember) {
      try {
        localStorage.setItem("ch_show_demo", show ? "1" : "0");
      } catch (_) {}
    }
    if (state.fullGraph) showLoadedGraph();
  }

  /** Somebody asked to open this message, so do not leave it hidden. */
  function showDemoIfNeeded(recordId) {
    if (!state.showDemo && isDemo(recordId)) setShowDemo(true);
  }

  function handleDemoToggle(evt) {
    stopHuntStream();
    clearNode(document.getElementById("hunt-steps"));
    document.getElementById("hunt-summary-box").classList.add("hidden");
    document.getElementById("hunt-guardrail-bar").classList.add("hidden");
    setShowDemo(evt.target.checked, { remember: true });
    if (!state.fullGraph) return;
    if (state.activeInspectId && !isDemo(state.activeInspectId)) inspectNode(state.activeInspectId); // its links may have changed
    else showDefaultEvidence();
    // Demo warnings are saved. Others would cost an AI call, so wait until somebody asks for one
    document.getElementById("warning-output").classList.add("hidden");
    document.getElementById("warning-status").textContent = "";
    if (state.showDemo) loadCampaignWarning();
  }

  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      const isTarget = btn.dataset.tab === tabName;
      btn.classList.toggle("active", isTarget);
      btn.setAttribute("aria-selected", isTarget ? "true" : "false");
      btn.tabIndex = isTarget ? 0 : -1;
    });
    document.querySelectorAll(".tab-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === `pane-${tabName}`);
    });
    if (tabName === "review") loadReviews();
  }

  function moveBetweenTabs(evt) {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[evt.key];
    if (!step) return;
    const tabs = [...document.querySelectorAll(".tab-btn:not(.hidden)")];
    const next = tabs[(tabs.indexOf(document.activeElement) + step + tabs.length) % tabs.length];
    evt.preventDefault();
    switchTab(next.dataset.tab);
    next.focus();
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
    const quotaNote = document.getElementById("quota-pill");
    let quotaText = "";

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
      const hasAvatar = Boolean(auth.user.avatar_url);
      if (hasAvatar) avatarImg.src = auth.user.avatar_url;
      avatarImg.classList.toggle("hidden", !hasAvatar);
      document.getElementById("user-initials").classList.toggle("hidden", hasAvatar);

      const limit = auth.user_weekly_quota_limit;
      if (limit !== null && limit !== undefined) quotaText = `${auth.user_weekly_quota_remaining ?? limit} of ${limit} checks left this week`;
    } else {
      signInBtn.classList.toggle("hidden", !auth.google_oauth_enabled);
      userChip.classList.add("hidden");
      const limit = auth.guest_quota_limit;
      if (limit !== null && limit !== undefined) quotaText = `${auth.guest_quota_remaining} of ${limit} free checks left`;
    }
    document.getElementById("tab-review").classList.toggle("hidden", !auth.can_review);
    quotaNote.textContent = quotaText;
    quotaNote.classList.toggle("hidden", !quotaText);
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
        const row = makeButton("row", null, () => renderSimpleVerdict(item.id));
        row.appendChild(el("span", "row-title", item.text_preview));
        const kind = capitalise(TYPE_NAMES[item.source_type] || item.source_type);
        row.appendChild(el("span", "note", item.campaign_id ? `${kind}, ${campaignName(item.campaign_id)}` : kind));
        list.appendChild(row);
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

  // ── Reviewing Reported Websites (only the site's reviewer sees this) ───────

  const REVIEW_DONE = {
    publish: "is now in the public feed.",
    reject: "will stay out of the public feed.",
    undo: "is waiting for a decision again.",
    check: "was checked again.",
  };

  function reportedByText(item) {
    const others = item.people - (item.reported_by_you ? 1 : 0);
    const date = dayText(item.first_reported_at.slice(0, 10));
    if (!item.people) return `First sent in on ${date}. It is not known how many people sent it in.`;
    const who = others ? `${item.reported_by_you ? "you and " : ""}${others} ${others === 1 ? "other person" : "other people"}` : "you only";
    return `Sent in by ${who}, first on ${date}.`;
  }

  function buildReviewCard(item) {
    const card = el("div", "link-card");
    card.appendChild(el("h3", "reason-link", item.site));
    const p = el("p");
    if (item.risk_level) p.appendChild(el("span", `tone ${riskOf(item).tone}`, `${riskOf(item).text}. `));
    p.appendChild(document.createTextNode(reportedByText(item)));
    card.appendChild(p);
    if (item.risk_level) card.appendChild(el("p", "note", buildLinkFacts(item)));
    appendWebReports(card, item);
    if (item.outdated) card.appendChild(el("p", "note", item.risk_level ? "This was checked under older rules. Check it again before you decide." : "The link check has not finished. Check it again before you decide."));

    const row = el("div", "button-row");
    const add = (style, label, action) => {
      const btn = makeButton(`btn ${style}`, label, () => decideReview(item.site, action, card));
      btn.setAttribute("aria-label", `${label}: ${item.site}`);
      row.appendChild(btn);
    };
    if (item.decision) {
      row.appendChild(el("p", "", `${item.decision === "publish" ? "Published" : "Rejected"} on ${dayText(item.decided_at.slice(0, 10))}`));
      add("btn-quiet", "Undo", "undo");
    } else {
      add(item.risk_level === "high" && !item.outdated ? "btn-main" : "btn-quiet", "Publish", "publish");
      add("btn-quiet", "Reject", "reject");
      if (item.outdated) add("btn-quiet", "Check again", "check");
    }
    card.appendChild(row);
    return card;
  }

  function renderReviews(items) {
    const box = document.getElementById("review-content");
    clearNode(box);
    const groups = [
      ["Waiting for you", items.filter((i) => !i.decision), "Nothing is waiting. New websites appear here when people send in messages with links."],
      ["Decided", items.filter((i) => i.decision), ""],
    ];
    groups.forEach(([title, list, empty]) => {
      if (!list.length && !empty) return;
      const section = el("section", "stack");
      section.appendChild(el("h2", "heading", list.length ? `${title} (${list.length})` : title));
      if (!list.length) section.appendChild(el("p", "note", empty));
      list.forEach((item) => section.appendChild(buildReviewCard(item)));
      box.appendChild(section);
    });
  }

  async function loadReviews() {
    try {
      const { data } = await apiJson("/api/review/sites");
      renderReviews(data.items);
    } catch (err) {
      document.getElementById("review-status").textContent = `The reports could not be loaded: ${err.message}`;
    }
  }

  async function decideReview(site, action, card) {
    const status = document.getElementById("review-status");
    card.querySelectorAll("button").forEach((btn) => { btn.disabled = true; });
    status.textContent = action === "check" ? `Checking ${site}...` : "";
    try {
      const { data } = await apiJson(action === "check" ? "/api/review/sites/check" : "/api/review/sites", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(action === "check" ? { site } : { site, decision: action }),
      });
      renderReviews(data.items);
      status.textContent = `${site} ${REVIEW_DONE[action]}`;
    } catch (err) {
      card.querySelectorAll("button").forEach((btn) => { btn.disabled = false; });
      status.textContent = `That did not work: ${err.message}`;
    }
  }

  // ── Overview & Dynamic Selectors ──────────────────────────────────────────

  async function loadOverview() {
    const { data } = await apiJson("/api/overview");
    state.overview = data;

    const filterLang = document.getElementById("filter-language");
    const warnLang = document.getElementById("warn-language");
    const uploadLang = document.getElementById("upload-language");
    const advUploadLang = document.getElementById("adv-upload-language");

    data.languages.forEach((lang) => {
      const fullLabel = languageLabel(lang);
      filterLang.appendChild(new Option(fullLabel, lang.code));
      warnLang.appendChild(new Option(fullLabel, lang.code));
      uploadLang.appendChild(new Option(fullLabel, lang.code));
      advUploadLang.appendChild(new Option(fullLabel, lang.code));
    });
    warnLang.value = "hi-IN";

    if (data.upload_policy && !data.upload_policy.passcode_enabled) {
      document.getElementById("adv-passcode-wrap").classList.add("hidden");
    }

    renderEvalTab(data);
  }

  function populateDynamicSelectors(graph) {
    const warnCamp = document.getElementById("warn-campaign");
    const prevWarn = warnCamp.value;
    clearNode(warnCamp);
    graph.campaigns.forEach((c) => warnCamp.appendChild(new Option(`${campaignName(c.id)} (${c.id})`, c.id)));
    if (!graph.campaigns.length) warnCamp.appendChild(new Option("No campaigns yet", ""));
    if ([...warnCamp.options].some((o) => o.value === prevWarn)) warnCamp.value = prevWarn;
    document.getElementById("btn-translate-warning").disabled = !graph.campaigns.length;
    document.getElementById("btn-speak-warning").disabled = !graph.campaigns.length;

    const huntSeed = document.getElementById("hunt-seed-select");
    const prevSeed = huntSeed.value;
    clearNode(huntSeed);
    graph.nodes.forEach((n) => {
      const where = n.campaign_id ? campaignName(n.campaign_id) : "not linked";
      huntSeed.appendChild(new Option(`${n.id}: ${languageName(n.language)} ${TYPE_NAMES[n.source_type]}, ${where}`, n.id));
    });
    if (!graph.nodes.length) huntSeed.appendChild(new Option("No messages yet", ""));
    document.getElementById("run-hunt-btn").disabled = !graph.nodes.length;
    if ([...huntSeed.options].some((o) => o.value === prevSeed)) huntSeed.value = prevSeed;
    else if ([...huntSeed.options].some((o) => o.value === "S-001")) huntSeed.value = "S-001";
  }

  // ── Simple View: Reset to Fresh Check vs. Two-Column Verdict ──────────────

  function resetSimpleToComposer({ focus = false } = {}) {
    state.activeSimpleRecordId = null;
    if (state.checking) state.checking.stop();
    if (state.activeSimpleLocalThumb) {
      URL.revokeObjectURL(state.activeSimpleLocalThumb);
      state.activeSimpleLocalThumb = null;
    }
    state.activeSimpleLocalMeta = null;
    clearSelectedFile();
    document.getElementById("upload-text").value = "";
    document.getElementById("upload-error").classList.add("hidden");
    clearNode(document.getElementById("simple-verdict-content"));
    document.getElementById("simple-composer-wrap").classList.remove("hidden");
    document.getElementById("simple-result").classList.add("hidden");
    if (focus) {
      window.scrollTo(0, 0);
      document.getElementById("upload-text").focus();
    }
  }

  /** The message itself: picture or recording, then the text with the giveaway words marked. */
  function buildSource(msg, isDanger) {
    const box = el("aside", "source");
    const isExample = msg.origin === "synthetic";
    box.appendChild(el("h3", "heading", isExample ? "The message" : "Your message"));

    const local = state.activeSimpleLocalMeta;
    const imgSrc = msg.source_type === "screenshot" ? msg.media_url || state.activeSimpleLocalThumb : null;
    if (imgSrc) {
      const shot = el("img", "source-shot");
      shot.src = imgSrc;
      shot.alt = isExample ? "Screenshot of the example message" : "Your screenshot";
      box.appendChild(shot);
      if (!isExample) box.appendChild(el("p", "note", `${local ? `${local.name}. ` : ""}The picture is not kept on the server.`));
    } else if (msg.source_type === "audio" && msg.media_url) {
      const aud = el("audio", "audio-player");
      aud.controls = true;
      aud.preload = "none";
      aud.src = msg.media_url;
      box.appendChild(aud);
    }

    const head = el("div", "source-head");
    const source = msg.source_type === "screenshot" ? "read from the picture" : msg.source_type === "audio" ? "heard in the call" : "text";
    head.appendChild(el("p", "note", msg.source_type === "text" ? `${msg.language_name} text` : `${msg.language_name}, ${source}`));
    const copyBtn = makeButton("btn-link", "Copy", async () => {
      try {
        await navigator.clipboard.writeText(msg.text_masked || "");
        copyBtn.textContent = "Copied";
      } catch (_) {
        copyBtn.textContent = "Could not copy";
      }
    });
    copyBtn.setAttribute("aria-label", "Copy the message text");
    head.appendChild(copyBtn);
    box.appendChild(head);

    const phrases = (msg.cues || []).map((c) => c.quote);
    (msg.indicators || []).forEach((ind) => {
      if (["url", "apk_link", "domain"].includes(ind.type)) phrases.push(ind.value);
    });
    const text = el("p", "source-text");
    text.lang = msg.language;
    renderHighlightedText(text, msg.text_masked, phrases, isDanger);
    box.appendChild(text);

    if ((msg.text_masked || "").length > 340 || (msg.text_masked || "").split("\n").length > 8) {
      text.classList.add("clamped");
      const more = makeButton("btn-link", "Show all of it", () => {
        more.textContent = text.classList.toggle("clamped") ? "Show all of it" : "Show less";
      });
      box.appendChild(more);
    }
    return box;
  }

  /** Three tactics in one message, or a trick together with a request for money, codes or an app install. */
  function soundsLikeScam(msg) {
    const tactics = new Set((msg.cues || []).map((c) => c.type));
    const asks = tactics.has("payment_request") || tactics.has("remote_access");
    const tricks = ["impersonation", "threat", "secrecy", "reward"].some((t) => tactics.has(t));
    return tactics.size >= 3 || (asks && tricks);
  }

  /** Every link was opened and ends on the real website of a bank, office or well-known company. */
  function leadsToRealSite(msg) {
    const links = msg.link_analyses || [];
    return Boolean(links.length) && links.every((l) => l.ends_on_real_site);
  }

  /**
   * Hurry or a reward is all that was found: no phone, UPI ID, email or app file, and every link is low risk.
   * "Pay the driver Rs 640" counts too, as long as the message names nowhere to send the money. When every link ends on the
   * real company's website, any wording counts: "Airtel: recharge now to get a reward" is what Airtel writes.
   */
  function onlyPushy(msg) {
    const nowhereToPay = !(msg.indicators || []).length && !(msg.link_analyses || []).length;
    return (
      (leadsToRealSite(msg) ||
        (msg.cues || []).every((c) => c.type === "urgency" || c.type === "reward" || (["payment_request", "impersonation"].includes(c.type) && nowhereToPay))) &&
      (msg.indicators || []).every((i) => i.type === "url" || i.type === "domain") &&
      (msg.link_analyses || []).every((l) => l.risk_level === "low" && !l.page_unread) &&
      !(msg.sender && msg.sender.warnings.length) &&
      !msg.has_unanalyzed_links &&
      !msg.unchecked_link_count &&
      !msg.analysis_incomplete
    );
  }

  /** Pushy wording alone, about the same old website it links to, as in "join with my code". A prize on a hacked site names no site. */
  function invitesToKnownSite(msg) {
    const links = msg.link_analyses || [];
    const words = ` ${(msg.text_masked || "").toLowerCase().replace(/\S*(\[\.\]|:\/\/)\S*/g, " ")} `;
    const named = (site) => new RegExp(`[^a-z0-9]${site.replace(/[^a-z0-9]/g, "").split("").join("[\\s-]?")}[^a-z0-9]`).test(words);
    return Boolean(links.length) && links.every((l) => l.known_site_name && named(l.known_site_name)) && onlyPushy(msg);
  }

  /** What to tell the person. Red only with evidence, green only when every check finished. */
  function verdictFor(msg, { linkCheckFailed = false } = {}) {
    const links = msg.link_analyses || [];
    const risky = links.filter((l) => l.risk_level !== "low");
    const badSender = Boolean(msg.sender && msg.sender.warnings.length);
    const signs = new Set((msg.cues || []).map((c) => c.type)).size + risky.length + (badSender ? 1 : 0);
    const camp = state.fullGraph && state.fullGraph.campaigns.find((c) => c.id === msg.campaign_id);
    const others = (camp ? camp.size : msg.edges.length + 1) - 1;
    const known = msg.campaign_id && knownCampaignName(msg.campaign_id);
    const inCampaign = known ? `from the ${known} scam` : `in campaign ${msg.campaign_id}`;

    if (msg.campaign_id && !msg.campaign_possible) {
      return {
        tier: "danger",
        // Matching other reports is not proof on its own, so say "is" only when this message has its own warning signs
        headline: signs ? "This is a scam" : "This looks like a scam",
        action: "Don't pay, don't open the link and don't share an OTP.",
        reason: `It matches ${plural(others, "other message")} ${inCampaign}.`,
      };
    }
    if (links.some((l) => l.risk_level === "high")) {
      return {
        tier: "danger",
        headline: "This link looks dangerous",
        action: "Don't open it, and don't enter any details.",
        reason: msg.campaign_id
          ? `We found ${plural(signs, "warning sign")}. It is also similar to ${plural(others, "other message")} ${inCampaign}.`
          : `We found ${plural(signs, "warning sign")}.`,
      };
    }
    // The AI alone is not enough for red: it is sometimes wrong about genuine messages
    const realOffer = msg.ai_opinion === "ordinary" && leadsToRealSite(msg) && onlyPushy(msg);
    if ((soundsLikeScam(msg) && !realOffer) || (signs && msg.ai_opinion === "scam")) {
      return {
        tier: "danger",
        headline: "This looks like a scam",
        action: "Don't pay, don't open links and don't share an OTP.",
        reason: msg.campaign_id
          ? `We found ${plural(signs, "warning sign")}. It is also similar to ${plural(others, "other message")} ${inCampaign}.`
          : `We found ${plural(signs, "warning sign")}.`,
      };
    }
    if (msg.campaign_id) {
      return {
        tier: "caution",
        headline: "This may be a scam",
        action: "Don't pay or open links. Check in the official app first.",
        reason: `It is similar to ${plural(others, "other message")} ${inCampaign}, but the match is not certain.`,
      };
    }
    if (msg.ai_opinion === "scam") {
      return {
        tier: "caution",
        headline: "Be careful. This looks suspicious.",
        action: "Don't open links or share an OTP. Check in the official app instead.",
        reason: "Our AI thinks this is a scam, although we found no other warning signs.",
      };
    }
    if (msg.ai_opinion === "maybe_scam" && !signs) {
      return {
        tier: "caution",
        headline: "Be careful. This looks suspicious.",
        action: "Don't pay, buy anything or share a code. First call the person or office on a number you already have.",
        reason: "Our AI thinks this may be a scam, although we found no other warning signs.",
      };
    }
    if (signs && msg.ai_opinion === "ordinary" && onlyPushy(msg)) {
      return {
        tier: "safe",
        headline: "No strong scam signs found",
        action: "Still check any payment or account request in your official app.",
        reason: "Some wording deserves a second look, but our AI thinks this is an ordinary message and we found nothing else against it. That does not prove it is genuine.",
      };
    }
    if (signs && msg.ai_opinion !== "maybe_scam" && invitesToKnownSite(msg)) {
      const site = links[0];
      return {
        tier: "safe",
        headline: "No strong scam signs found",
        action: "Never share an OTP, PIN or card details to claim an offer.",
        reason: `The wording is pushy, but it is about the website it links to. ${site.domain_defanged} is ${plural(Math.floor(site.domain_age_days / 365), "year")} old and we found nothing against it. That does not prove it is genuine.`,
      };
    }
    if (signs) {
      return {
        tier: "caution",
        headline: "Be careful. This looks suspicious.",
        action: "Don't open links or share an OTP. Check in the official app instead.",
        reason: `We found ${plural(signs, "warning sign")}, but no matching campaign.`,
      };
    }
    if (msg.analysis_incomplete) {
      return {
        tier: "caution",
        headline: "We couldn't finish checking this",
        action: "Treat it as suspicious for now, and try again in a few minutes.",
        reason: (msg.text_masked || "").trim()
          ? "This is not a safe result. The AI did not answer, so the wording was not checked."
          : "This is not a safe result. We could not find any text or speech. Try a clearer screenshot or recording.",
      };
    }
    if (msg.has_unanalyzed_links) {
      return {
        tier: "caution",
        headline: linkCheckFailed ? "We couldn't check the link" : "Still checking the link",
        action: "Don't open the link yet.",
        reason: linkCheckFailed
          ? "This is not a safe result. The wording looks fine, but the link may still be dangerous."
          : "The wording looks fine so far.",
      };
    }
    if (msg.unchecked_link_count) {
      return {
        tier: "caution",
        headline: "We couldn't check every link",
        action: "Don't open any link in this message.",
        reason: `This is not a safe result: ${plural(msg.unchecked_link_count, "link")} could not be checked.`,
      };
    }
    if (links.some((l) => l.page_unread)) {
      return {
        tier: "caution",
        headline: "We couldn't open the website",
        action: "Don't open the link unless you know who sent it.",
        reason: "This is not a safe result. We found nothing against it, but we could not see what the page asks for.",
      };
    }
    return {
      tier: "safe",
      headline: "No scam signs found",
      action: "Still check any payment or account request in your official app.",
      reason: "We found no pressure tactics, risky links or matching campaigns. That does not prove it is genuine.",
    };
  }

  /** Whether other people sent this in too: counts only, never who. Null when there is nothing useful to say. */
  function seenBefore(msg) {
    const seen = msg.seen_before;
    if (!seen) return null;
    const people = seen.other_people;
    const similar = seen.similar_messages;
    if (!people && !similar && msg.origin === "synthetic") return null;

    const camp = state.fullGraph && state.fullGraph.campaigns.find((c) => c.id === msg.campaign_id);
    const matchesDemo = msg.origin === "real" && Boolean(camp && camp.message_ids.some(isDemo));
    if (!people && !similar) {
      return {
        title: "Not seen before",
        text: `Nobody else has sent this in yet.${matchesDemo ? " The messages it matches are our own examples." : ""}`,
      };
    }
    const parts = [];
    if (people === 1) parts.push("Someone else has sent in this same message.");
    if (people > 1) parts.push(`${people} other people have sent in this same message${seen.since ? `. It was first seen on ${dayText(seen.since)}` : ""}.`);
    if (people && similar) parts.push(`We have also had ${similar === 1 ? "a similar one" : `${similar} similar ones`}.`);
    if (!people) {
      parts.push(`Nobody else has sent in this exact message, but ${similar === 1 ? "someone else sent in a similar one" : `we have had ${similar} similar ones`}.`);
    }
    return { title: "Seen before", text: parts.join(" ") };
  }

  function dayText(isoDay) {
    return new Date(`${isoDay}T00:00:00Z`).toLocaleDateString("en-IN", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
  }

  function buildSeenBefore(msg, verdict) {
    const seen = seenBefore(msg);
    if (!seen) return null;
    const section = el("section");
    section.appendChild(el("h2", "heading", seen.title));
    let more = "";
    if (seen.title === "Seen before" && verdict.tier === "safe") more = " That alone doesn't make it a scam.";
    if (seen.title === "Not seen before" && verdict.tier === "caution" && !msg.campaign_id) more = " That doesn't make it safe, because new scams start this way.";
    section.appendChild(el("p", "", seen.text + more));
    return section;
  }

  /** Newspapers on the same kind of scam. It explains the warning and never changes it. */
  function buildTrickNews(msg, verdict) {
    if (!msg.trick || verdict.tier === "safe") return null;
    const section = el("section");
    section.appendChild(el("h2", "heading", `Known trick: ${msg.trick.name}`));
    const note = el("p", "", "Looking for news about this trick…");
    section.appendChild(note);
    apiJson(`/api/tricks/${encodeURIComponent(msg.trick.id)}/news`)
      .then(({ data }) => {
        if (!data.articles.length) throw new Error("no news");
        note.textContent = "In the news:";
        const list = el("ul");
        data.articles.forEach((article) => {
          const li = el("li", "", `${article.source}: `);
          const link = el("a", "", article.title);
          link.href = article.url;
          link.target = "_blank";
          link.rel = "noopener noreferrer";
          li.appendChild(link);
          list.appendChild(li);
        });
        section.appendChild(list);
      })
      .catch(() => {
        note.textContent = "Many people have been cheated this way.";
      });
    return section;
  }

  // ── What a check is doing right now ───────────────────────────────────────

  const CHECK_STEPS = {
    read: { screenshot: ["Reading your picture", "Sarvam Document AI"], audio: ["Listening to your recording", "Sarvam Saaras v4"], text: ["Reading your message", ""], file: ["Reading your file", "Sarvam Document AI"] },
    clues: ["Finding phone numbers, payment IDs and links", "Fixed rules"],
    wording: ["Checking the wording for scam tricks", "Sarvam-105B"],
    links: ["Checking where the links lead", "Fixed rules and Sarvam-105B"],
    decide: ["Comparing with known scams and deciding", "Fixed rules and Sarvam Prism"],
  };

  /** Everything the AI is told to look for, shown while it thinks. */
  const WORDING_QUESTIONS = [
    "Is it posing as a bank, an office, a boss or family?",
    "Does it rush you with a deadline?",
    "Does it threaten to block, cut off or arrest?",
    "Does it ask for money, gift cards or codes?",
    "Does it promise a prize, a refund or easy income?",
    "Does it want you to install an app?",
    "Does it tell you to keep it secret?",
  ];

  function stepLabel(id, kind) {
    return id === "read" ? CHECK_STEPS.read[kind] : CHECK_STEPS[id];
  }

  /** What a finished step found, in words. Only from what the server reported. */
  function stepFinding(step) {
    if (step.id === "read") return `${plural(step.words, "word")}${step.language ? ` in ${step.language.replace(/ \(.*/, "")}` : ""}`;
    if (step.id === "clues") {
      const found = [
        [step.phones, "phone number"],
        [step.payment_ids, "payment ID"],
        [step.emails, "email address", "email addresses"],
        [step.links, "link"],
      ]
        .filter(([count]) => count)
        .map(([count, one, many]) => (count > 1 && many ? `${count} ${many}` : plural(count, one)));
      if (!found.length) return "None in this message";
      return `Found ${found.length > 1 ? `${found.slice(0, -1).join(", ")} and ${found[found.length - 1]}` : found[0]}`;
    }
    if (step.id === "wording") {
      if (step.failed) return "The AI did not answer";
      if (!step.signs) return "No warning signs in the wording";
      return `Found ${plural(step.signs, "warning sign")}${step.trick ? `, like the known trick “${step.trick}”` : ""}`;
    }
    if (step.id === "links") return `Checked ${plural(step.links, "link")}${step.risky ? `, ${step.risky} ${step.risky === 1 ? "looks" : "look"} risky` : ""}`;
    return "";
  }

  /** The list of steps. Ticks are never green: a finished step says nothing about safety. */
  function buildSteps(kind, steps) {
    const list = el("ol", "steps");
    const byId = new Map(steps.map((step) => [step.id, step]));
    const hasLinks = byId.has("links") || Boolean((byId.get("clues") || {}).links);
    ["read", "clues", "wording", "links", "decide"].forEach((id) => {
      if (id === "links" && !hasLinks) return;
      const step = byId.get(id);
      const stage = !step ? "waiting" : step.done ? "done" : "active";
      const [title, by] = stepLabel(id, kind);
      const li = el("li", `step step-${stage}`);
      li.dataset.step = id;
      const mark = el("span", "step-mark");
      mark.setAttribute("aria-hidden", "true");
      li.appendChild(mark);
      const body = el("div", "step-body");
      body.appendChild(el("p", "step-title", title));
      const finding = stage === "done" ? stepFinding(step) : "";
      if (finding) body.appendChild(el("p", "step-finding", finding));
      if (stage === "active" && id === "wording") body.appendChild(el("p", "step-question"));
      if (by) body.appendChild(el("p", "note", by));
      li.appendChild(body);
      list.appendChild(li);
    });
    return list;
  }

  /** Ask the server every 0.7 seconds what it has finished. Returns a function that stops asking. */
  function followCheck(checkId, onProgress) {
    let stopped = false;
    let timer = 0;
    const ask = async () => {
      try {
        const { data } = await apiJson("/api/progress", { headers: { "X-Check-ID": checkId } });
        if (!stopped && data.steps.length) onProgress(data);
      } catch (_) {} // the check itself reports any real problem
      if (!stopped) timer = setTimeout(ask, 700);
    };
    timer = setTimeout(ask, 300);
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }

  function newCheckId() {
    return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  /** The real shape of the recording, so people see that their own call is being heard. */
  async function drawSound(box, file) {
    try {
      const Ctx = window.AudioContext || window.webkitAudioContext;
      const ctx = new Ctx();
      const sound = (await ctx.decodeAudioData(await file.arrayBuffer())).getChannelData(0);
      ctx.close();
      const size = Math.floor(sound.length / 56);
      const loudness = Array.from({ length: 56 }, (_, i) => {
        let sum = 0;
        for (let k = i * size; k < (i + 1) * size; k += 16) sum += Math.abs(sound[k]);
        return sum;
      });
      const top = Math.max(...loudness) || 1;
      loudness.forEach((value) => {
        const bar = el("span");
        bar.style.height = `${Math.max(6, Math.round((value / top) * 100))}%`;
        box.appendChild(bar);
      });
    } catch (_) {
      box.remove(); // some browsers cannot decode every format; the steps still show
    }
  }

  /**
   * Replaces the form while a check runs. Same layout as the result, so the page does not jump when the answer comes.
   * Returns { update, stop }. It is also in state.checking until it is stopped.
   */
  function showChecking(modality, { file = null, text = "" } = {}) {
    const isPicture = Boolean(file && file.type.startsWith("image/"));
    const kind = modality === "screenshot" && !isPicture ? "file" : modality; // a PDF
    const box = document.getElementById("simple-checking");
    const live = document.getElementById("checking-live");
    clearNode(box);
    document.getElementById("simple-composer-wrap").classList.add("hidden");
    box.classList.remove("hidden");
    window.scrollTo(0, 0);

    const main = el("div", "answer-main");
    const card = el("section", "checking");
    const title = el("h1", "adv-title", "Checking your message");
    title.tabIndex = -1;
    const clock = el("p", "note");
    card.append(title, clock);
    const sending = [{ id: "read", done: false }];
    let list = buildSteps(kind, sending);
    card.appendChild(list);
    main.appendChild(card);

    const source = el("aside", "source is-reading");
    source.appendChild(el("h2", "heading", "Your message"));
    let picture = "";
    if (isPicture) {
      picture = URL.createObjectURL(file);
      const frame = el("div", "scan");
      const shot = el("img", "source-shot");
      shot.src = picture;
      shot.alt = "Your screenshot";
      frame.appendChild(shot);
      source.appendChild(frame);
    } else if (kind === "audio") {
      const sound = el("div", "sound");
      sound.setAttribute("aria-hidden", "true");
      source.appendChild(sound);
      drawSound(sound, file);
    } else if (file) {
      source.appendChild(el("p", "", file.name));
    }
    const words = el("p", "source-text");
    source.appendChild(words);
    const wrap = el("div", "answer");
    wrap.append(main, source);
    box.appendChild(wrap);
    title.focus({ preventScroll: true });

    const showWords = (value) => {
      if (words.childNodes.length) return;
      value.split(/(\s+)/).forEach((part, i) => {
        if (!part.trim()) return words.append(part);
        const word = el("span", "word", part);
        word.style.animationDelay = `${Math.min(i * 12, 1400)}ms`;
        words.appendChild(word);
      });
    };
    if (text) showWords(text.slice(0, 700));

    const started = Date.now();
    let question = 0;
    const tick = () => {
      const seconds = Math.round((Date.now() - started) / 1000);
      clock.textContent = seconds < 25 ? `${plural(seconds, "second")}. Most checks take 10 to 20.` : `${seconds} seconds. This one takes longer than usual, and is still running.`;
      const ask = list.querySelector(".step-question");
      if (ask && (seconds % 3 === 0 || !ask.textContent)) {
        ask.textContent = WORDING_QUESTIONS[question % WORDING_QUESTIONS.length];
        question += 1;
        ask.classList.remove("is-new");
        void ask.offsetWidth; // restarts the fade
        ask.classList.add("is-new");
      }
    };
    tick();
    const timer = setInterval(tick, 1000);

    let shown = JSON.stringify(sending);
    const update = ({ steps, text: read = "" }) => {
      const now = JSON.stringify(steps.map((s) => [s.id, s.done]));
      if (read) showWords(read);
      source.classList.toggle("is-reading", steps.some((s) => s.id === "read" && !s.done));
      source.classList.toggle("is-thinking", steps.some((s) => s.id === "wording" && !s.done));
      if (now === shown) return;
      shown = now;
      const fresh = buildSteps(kind, steps);
      // Only steps that finished just now are animated
      fresh.querySelectorAll(".step-done").forEach((li) => {
        const before = list.querySelector(`[data-step="${li.dataset.step}"]`);
        if (!before || !before.classList.contains("step-done")) li.classList.add("just-done");
      });
      list.replaceWith(fresh);
      list = fresh;
      tick();
      const active = steps.find((s) => !s.done);
      if (active) live.textContent = stepLabel(active.id, kind)[0];
    };
    const checking = { update };
    checking.stop = () => {
      if (state.checking === checking) state.checking = null;
      clearInterval(timer);
      if (picture) URL.revokeObjectURL(picture);
      box.classList.add("hidden");
      clearNode(box);
      live.textContent = "";
    };
    state.checking = checking;
    return checking;
  }

  /** On the result: what was done and what each step found. Not there for saved results, which were not checked just now. */
  function buildHowChecked(msg, uploadExtra) {
    const steps = (uploadExtra && uploadExtra.steps) || [];
    if (!steps.length) return null;
    const box = el("details", "how-checked");
    const seconds = Math.max(1, Math.round(steps.reduce((sum, s) => sum + s.seconds, 0)));
    box.appendChild(el("summary", "", `How we checked this, in ${plural(seconds, "second")}`));
    box.appendChild(buildSteps(msg.source_type === "screenshot" && !state.activeSimpleLocalThumb ? "file" : msg.source_type, steps));
    return box;
  }

  function buildVerdictPanel(msg, verdict) {
    const panel = el("section", `verdict verdict-${verdict.tier}`);
    const headline = el("h1", "verdict-headline", verdict.headline);
    headline.tabIndex = -1;
    panel.appendChild(headline);
    panel.appendChild(el("p", "verdict-action", verdict.action));
    panel.appendChild(el("p", "verdict-reason", verdict.reason));

    if (verdict.tier === "danger" || msg.campaign_id) {
      const row = el("div", "button-row");
      const call = el("a", "btn", "Call 1930");
      call.href = "tel:1930";
      row.appendChild(call);
      const online = el("a", "btn btn-second", "Report online");
      online.href = "https://cybercrime.gov.in";
      online.target = "_blank";
      online.rel = "noopener noreferrer";
      row.appendChild(online);
      const status = el("p", "status-line");
      status.setAttribute("role", "status");
      if (msg.campaign_id) {
        row.appendChild(
          makeButton("btn btn-second", "Copy report", async () => {
            if (!state.lastWarningPacket) {
              status.textContent = "The report is not ready yet. Try again in a moment.";
              return;
            }
            try {
              await navigator.clipboard.writeText(state.lastWarningPacket);
              status.textContent = "Report copied. Paste it when you report the scam.";
            } catch (_) {
              status.textContent = "Could not copy. Use Print report below instead.";
            }
          })
        );
      }
      panel.appendChild(row);
      panel.appendChild(status);
    }
    return panel;
  }

  function buildReasons(msg, verdict) {
    const isDanger = verdict.tier === "danger";
    const cues = [];
    (msg.cues || []).forEach((cue) => {
      if (!cues.some((c) => c.type === cue.type)) cues.push(cue);
    });
    if (!cues.length) return null;

    const section = el("section");
    section.appendChild(el("h2", "heading", verdict.tier === "safe" ? "Worth a second look" : "What gave it away"));
    const list = el("ul", "reasons");
    cues.forEach((cue) => {
      const info = TACTICS[cue.type] || { label: capitalise(cue.type.replace(/_/g, " ")), hint: "Scam messages often do this." };
      const li = el("li", "reason");
      if (cue.quote) {
        const quote = el("p", "reason-quote");
        quote.lang = msg.language;
        quote.appendChild(el("mark", isDanger ? "hl-mark hl-mark-danger" : "hl-mark", cue.quote));
        li.appendChild(quote);
      }
      const why = el("p");
      why.appendChild(el("strong", "", `${info.label}. `));
      why.appendChild(document.createTextNode(info.hint));
      li.appendChild(why);
      list.appendChild(li);
    });
    section.appendChild(list);
    return section;
  }

  function buildLinkFacts(lk) {
    const facts = [];
    if (lk.blocked_by) facts.push(`${lk.blocked_by} blocks this website as harmful.`);
    if (lk.switched_off && !/switched (it )?off/.test(lk.plain_summary || "")) facts.push("The company that manages this website's address has switched it off.");
    if (lk.final_domain_defanged) facts.push(`Leads to ${lk.final_domain_defanged}.`);
    if (lk.domain_age_days !== null && lk.domain_age_days !== undefined) facts.push(`The domain is ${plural(lk.domain_age_days, "day")} old.`);
    if (lk.page_summary) facts.push(`What the page shows: ${lk.page_summary}`);
    else if (lk.page_note) facts.push(lk.page_note);
    else if (lk.page_title) facts.push(`The page is titled "${lk.page_title}".`);
    if (lk.form_flags && lk.form_flags.length) facts.push(`The page asks for: ${lk.form_flags.join(", ")}.`);
    if (lk.same_page_sites) facts.push(`This page is built like ${lk.same_page_sites === 1 ? "one on another website" : `pages on ${lk.same_page_sites} other websites`} we checked.`);
    facts.push(lk.ai_analyzed ? "Checked by fixed rules and AI." : "Checked by fixed rules only.");
    return facts.join(" ");
  }

  /** Public posts about the website, so people can read them and decide for themselves. */
  function appendWebReports(card, lk) {
    if (!lk.web_reports || !lk.web_reports.length) return;
    card.appendChild(el("p", "", "What others say about this website:"));
    const list = el("ul");
    lk.web_reports.forEach((report) => {
      const li = el("li", "", `${report.source}: `);
      const link = el("a", "", report.title || "Read the post");
      link.href = report.url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      li.appendChild(link);
      list.appendChild(li);
    });
    card.appendChild(list);
  }

  function uncheckedLinksText(msg) {
    return `${plural(msg.unchecked_link_count, "link")} could not be checked, so don't open ${msg.unchecked_link_count === 1 ? "it" : "them"}.`;
  }

  /** Senders are easy to fake, so a clean one is never presented as good news. */
  function senderText(msg) {
    return msg.sender.warnings.join(" ") || "Senders can be faked, so this does not prove the email is real.";
  }

  function buildSender(msg) {
    if (!msg.sender) return null;
    const section = el("section");
    section.appendChild(el("h2", "heading", "Who sent it"));
    section.appendChild(el("p", "reason-link", msg.sender.address));
    section.appendChild(el("p", "", senderText(msg)));
    return section;
  }

  function buildLinksSection(msg, linkCheckFailed) {
    const links = msg.link_analyses || [];
    if (!links.length && !msg.has_unanalyzed_links && !msg.unchecked_link_count) return null;
    const section = el("section");
    section.appendChild(el("h2", "heading", links.length > 1 ? "The links in it" : "The link in it"));
    links.forEach((lk) => {
      const card = el("div", "link-card");
      card.appendChild(el("p", "reason-link", lk.url_defanged));
      const p = el("p");
      p.appendChild(el("span", `tone ${riskOf(lk).tone}`, `${riskOf(lk).text}. `));
      p.appendChild(document.createTextNode(lk.plain_summary));
      card.appendChild(p);
      if (lk.risk_level !== "low" && lk.recommended_action) card.appendChild(el("p", "", officialText(lk.recommended_action)));
      card.appendChild(el("p", "note", buildLinkFacts(lk)));
      appendWebReports(card, lk);
      section.appendChild(card);
    });
    if (msg.has_unanalyzed_links) {
      section.appendChild(
        el(
          "p",
          "",
          linkCheckFailed
            ? "The link check failed, so the link may still be dangerous."
            : "Checking the link's address, domain records and AI reading. It is never opened in your browser."
        )
      );
    }
    if (msg.unchecked_link_count) section.appendChild(el("p", "", uncheckedLinksText(msg)));
    return section;
  }

  /** Translated campaign warning with audio and a printable report. */
  function buildWarnSection(msg) {
    const section = el("section");
    section.appendChild(el("h2", "heading", "Warn someone else"));

    const tools = el("div", "warn-tools");
    const field = el("label", "field");
    field.appendChild(el("span", "", "Language"));
    const langSel = el("select");
    const fillLanguages = () => {
      state.overview.languages.forEach((l) => langSel.appendChild(new Option(languageLabel(l), l.code)));
      langSel.value = state.simpleWarningLang;
    };
    // On a slow connection an example can be opened before the list of languages is here
    if (state.overview) fillLanguages();
    else state.overviewReady.then(fillLanguages, () => {});
    field.appendChild(langSel);
    tools.appendChild(field);

    const warnText = el("p", "warning-text", "Loading the warning...");
    const warnAudio = el("audio", "audio-player hidden");
    warnAudio.controls = true;
    warnAudio.preload = "none";
    const warnStatus = el("p", "status-line");
    warnStatus.setAttribute("role", "status");

    let request = 0;
    state.lastWarningPacket = ""; // never copy or print the previous campaign's report
    const load = async () => {
      const mine = (request += 1);
      const lang = langSel.value || state.simpleWarningLang;
      state.simpleWarningLang = lang;
      warnAudio.classList.add("hidden");
      warnStatus.textContent = "";
      try {
        const { data: w } = await apiJson("/api/report/warning", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ campaign_id: msg.campaign_id, language: lang }),
        });
        if (mine !== request || state.activeSimpleRecordId !== msg.id) return;
        warnText.lang = lang;
        warnText.textContent = w.warning_translated;
        state.lastWarningPacket = w.report_1930_packet;
        document.getElementById("print-1930-body").textContent = w.report_1930_packet;
      } catch (_) {
        if (mine !== request) return;
        warnText.lang = "en";
        warnText.textContent = "Do not send UPI fees, share OTPs, or install APK files. Report fraud at 1930 or cybercrime.gov.in.";
        warnStatus.textContent = "This warning could not be loaded, so here is a general one.";
      }
    };
    langSel.addEventListener("change", load);

    const listenBtn = makeButton("btn btn-quiet", "Listen", async () => {
      listenBtn.disabled = true;
      warnStatus.textContent = "Making the recording...";
      try {
        const resp = await fetch("/api/report/speak", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Device-ID": state.deviceId || "" },
          body: JSON.stringify({ campaign_id: msg.campaign_id, language: state.simpleWarningLang }),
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
        warnStatus.textContent = `Could not make the recording (${e.message}).`;
      } finally {
        listenBtn.disabled = false;
      }
    });
    tools.appendChild(listenBtn);
    tools.appendChild(
      makeButton("btn btn-quiet", "Print report", () => {
        if (state.lastWarningPacket) window.print();
        else warnStatus.textContent = "The report is not ready yet. Try again in a moment.";
      })
    );

    section.appendChild(tools);
    section.appendChild(warnText);
    section.appendChild(warnAudio);
    section.appendChild(warnStatus);
    load();
    return section;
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
    const hadFocus = container.contains(document.activeElement);
    clearNode(container);
    const verdict = verdictFor(msg, { linkCheckFailed });
    const isDanger = verdict.tier === "danger";
    const answer = el("div", "answer");
    const main = el("div", "answer-main");
    main.appendChild(buildVerdictPanel(msg, verdict));
    if (uploadExtra && uploadExtra.low_clarity_ocr) {
      main.appendChild(el("p", "warn-box", "The screenshot is small or blurry, so some words may be misread."));
    }
    const sender = buildSender(msg);
    const badSender = sender && msg.sender.warnings.length > 0;
    [badSender ? sender : null, buildReasons(msg, verdict), buildTrickNews(msg, verdict), buildLinksSection(msg, linkCheckFailed), msg.campaign_id ? buildWarnSection(msg) : null]
      .filter(Boolean)
      .forEach((section) => main.appendChild(section));
    const seen = buildSeenBefore(msg, verdict);
    if (main.children.length === 1) {
      const section = el("section");
      section.appendChild(el("h2", "heading", "What we checked"));
      section.appendChild(
        el(
          "p",
          "",
          msg.analysis_incomplete
            ? "Phone numbers, payment IDs and links were compared with known campaigns. The wording was not checked."
            : "We looked for pressure, threats, impersonation, payment requests and risky links, and compared it with known campaigns."
        )
      );
      main.appendChild(section);
    }
    if (sender && !badSender) main.appendChild(sender);
    if (seen) main.firstChild.after(seen);
    const how = buildHowChecked(msg, uploadExtra);
    if (how) main.appendChild(how);
    answer.appendChild(main);
    answer.appendChild(buildSource(msg, isDanger));
    container.appendChild(answer);

    const foot = el("div", "answer-foot");
    const label = msg.origin === "synthetic" ? `Example ${msg.id}` : `Check ${msg.id}`;
    foot.appendChild(el("span", "note", uploadExtra && uploadExtra.dedup_hit ? `${label}. Already checked, so this did not use a check.` : label));
    const actions = el("div", "button-row");
    if (msg.can_delete) actions.appendChild(buildDeleteButton(msg, () => resetSimpleToComposer({ focus: true })));
    actions.appendChild(makeButton("btn-link", "Open graph and evidence", () => switchView("advanced", { focusRecordId: msg.id })));
    foot.appendChild(actions);
    container.appendChild(foot);

    if (hadFocus) container.querySelector(".verdict-headline").focus({ preventScroll: true });
    return verdict;
  }

  async function triggerLazyLinkAnalysis(recordId, { fromView = "simple", uploadExtra = null, forceRefresh = false } = {}) {
    if (state.linkAnalyzeInFlight.has(recordId)) return;
    state.linkAnalyzeInFlight.add(recordId);
    const isCurrent = () => (fromView === "simple" ? state.activeSimpleRecordId : state.activeInspectId) === recordId;
    const show = (msg, linkCheckFailed) => {
      if (!isCurrent()) return;
      if (fromView === "simple") {
        const verdict = renderSimpleVerdictBody(msg, uploadExtra, document.getElementById("simple-verdict-content"), { linkCheckFailed });
        document.getElementById("verdict-live").textContent = `${verdict.headline}. ${verdict.action}`;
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
      show({ ...refreshed, link_analyses: result.links, has_unanalyzed_links: false, ai_opinion: result.ai_opinion }, false);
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

  /** The upload has no message in it, such as a recipe or a holiday photo. Neither safe nor unsafe would be true. */
  function renderUndetermined(why) {
    state.activeSimpleRecordId = null;
    document.getElementById("simple-composer-wrap").classList.add("hidden");
    document.getElementById("simple-result").classList.remove("hidden");
    window.scrollTo(0, 0);
    const container = document.getElementById("simple-verdict-content");
    clearNode(container);
    const verdict = { tier: "unknown", headline: "Unable to determine", action: why, reason: "We did not save what you sent." };
    container.appendChild(buildVerdictPanel({}, verdict));
    container.querySelector(".verdict-headline").focus({ preventScroll: true });
  }

  async function renderSimpleVerdict(recordId, uploadExtra = null) {
    state.activeSimpleRecordId = recordId;

    // Clear stale local upload thumb when switching to a synthetic example or different record
    if (!uploadExtra && state.activeSimpleLocalThumb) {
      URL.revokeObjectURL(state.activeSimpleLocalThumb);
      state.activeSimpleLocalThumb = null;
      state.activeSimpleLocalMeta = null;
    }

    document.getElementById("simple-composer-wrap").classList.add("hidden");
    document.getElementById("simple-result").classList.remove("hidden");
    window.scrollTo(0, 0);

    const container = document.getElementById("simple-verdict-content");
    clearNode(container);
    const loading = el("p", "status-line", "Checking the message...");
    loading.setAttribute("role", "status");
    container.appendChild(loading);

    try {
      const { data: msg } = await apiJson(`/api/messages/${encodeURIComponent(recordId)}`);
      if (state.activeSimpleRecordId !== recordId) return; // a newer choice replaced this one
      renderSimpleVerdictBody(msg, uploadExtra, container);
      container.querySelector(".verdict-headline").focus({ preventScroll: true });

      // Automatically analyze unanalyzed links on existing/old messages in sandbox mode!
      if (msg.has_unanalyzed_links) {
        triggerLazyLinkAnalysis(msg.id, { fromView: "simple", uploadExtra });
      }
    } catch (err) {
      if (state.activeSimpleRecordId !== recordId) return;
      clearNode(container);
      container.appendChild(el("p", "error-line", `Could not load the result: ${err.message}`));
    }
  }

  /** Graph colours come from the stylesheet, so both themes stay in one place. */
  function graphStyle() {
    const css = getComputedStyle(document.documentElement);
    const v = (name) => css.getPropertyValue(name).trim();
    const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const text = { "font-family": "Anek, sans-serif", "font-size": 14, color: v("--ink"), "text-background-color": v("--surface"), "text-background-opacity": 0.85, "text-background-padding": 1 };
    return [
      {
        selector: "node",
        style: {
          ...text,
          shape: "data(shape)",
          width: "data(size)",
          height: "data(size)",
          "background-color": v("--node"),
          label: "data(label)",
          "text-valign": "bottom",
          "text-margin-y": 5,
          "transition-property": "opacity, background-color",
          "transition-duration": still ? "0ms" : "180ms",
        },
      },
      { selector: 'node[campaign_id = ""]', style: { "background-color": v("--node-idle") } },
      {
        selector: "node.group-label",
        style: { ...text, "font-weight": 600, "background-opacity": 0, width: 1, height: 1, "text-valign": "center", "text-margin-y": 0, "text-wrap": "wrap", "text-max-width": 150, events: "no" },
      },
      { selector: "edge", style: { "curve-style": "straight", "line-color": v("--node"), width: "data(width)", opacity: 0.3 } },
      { selector: 'edge[strength = "medium"]', style: { "line-style": "dashed", "line-dash-pattern": [6, 4], opacity: 0.6 } },
      { selector: "edge.far", style: { opacity: 0.08 } },
      { selector: "edge.near", style: { opacity: 1, width: 2.5 } },
      { selector: "node.picked", style: { label: "data(id)", "border-width": 4, "border-color": v("--ink"), "font-weight": 700, "z-index": 5 } },
      { selector: ".dimmed", style: { opacity: 0.14 } },
      { selector: ".highlighted", style: { opacity: 1 } },
      { selector: "node.seed-node", style: { label: "data(id)", "border-width": 4, "border-color": v("--ink"), "font-weight": 700 } },
    ];
  }

  /**
   * Fixed positions, so the same campaign always looks the same.
   * One open campaign is a single ring. Otherwise each campaign is a small named ring, with unlinked messages below.
   */
  function graphPositions(nodes, width, height) {
    const spots = new Map();
    const labels = [];
    const ring = (group, cx, cy, radius) =>
      group.forEach((n, i) => {
        const angle = (i / group.length) * 2 * Math.PI - Math.PI / 2;
        spots.set(n.id, { x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle) });
      });

    if (state.focusedCampaign) {
      const room = Math.min(width, height) / 2 - 44;
      const radius = nodes.length < 2 ? 0 : Math.max(60, Math.min(room, Math.max(100, (nodes.length * 110) / (2 * Math.PI))), (nodes.length * 30) / (2 * Math.PI));
      ring(nodes, width / 2, height / 2, radius);
      return { spots, labels };
    }

    const groups = new Map();
    const loose = [];
    nodes.forEach((n) => {
      if (!n.campaign_id) loose.push(n);
      else if (groups.has(n.campaign_id)) groups.get(n.campaign_id).push(n);
      else groups.set(n.campaign_id, [n]);
    });

    const cells = [...groups.entries()]
      .sort((a, b) => b[1].length - a[1].length)
      .map(([cid, group]) => {
        const radius = group.length < 2 ? 0 : Math.max(40, (group.length * 38) / (2 * Math.PI));
        return { cid, group, radius, w: Math.max(150, radius * 2 + 44), h: radius * 2 + 84 };
      });
    // Even rows: five campaigns read better as 3 and 2 than as 4 and 1
    const total = cells.reduce((sum, cell) => sum + cell.w, 0);
    const perRow = Math.ceil(cells.length / Math.max(1, Math.ceil(total / width)));
    const rows = [];
    cells.forEach((cell) => {
      const row = rows[rows.length - 1];
      if (row && row.cells.length < perRow && row.w + cell.w <= width) {
        row.cells.push(cell);
        row.w += cell.w;
        row.h = Math.max(row.h, cell.h);
      } else {
        rows.push({ cells: [cell], w: cell.w, h: cell.h });
      }
    });

    let y = 0;
    rows.forEach((row) => {
      const gap = (width - row.w) / row.cells.length;
      let x = 0;
      row.cells.forEach((cell) => {
        const cx = x + (cell.w + gap) / 2;
        const cy = y + (row.h - 40) / 2;
        ring(cell.group, cx, cy, cell.radius);
        labels.push({ id: `label-${cell.cid}`, text: campaignName(cell.cid), x: cx, y: cy + cell.radius + 34 });
        x += cell.w + gap;
      });
      y += row.h;
    });

    if (loose.length) {
      const across = Math.max(1, Math.min(loose.length, Math.floor((width - 20) / 42)));
      loose.forEach((n, i) => {
        const row = Math.floor(i / across);
        const inRow = Math.min(across, loose.length - row * across);
        spots.set(n.id, { x: width / 2 + ((i % across) - (inRow - 1) / 2) * 42, y: y + 24 + row * 38 });
      });
      labels.push({ id: "label-loose", text: "Not linked to a campaign", x: width / 2, y: y + 24 + Math.ceil(loose.length / across) * 38 - 4 });
    }
    return { spots, labels };
  }

  /** Draw what the filters and the open campaign allow. Skipped while the view is hidden, because it has no size then. */
  function renderGraph() {
    const container = document.getElementById("cy");
    if (!state.graph || !container.clientWidth) return;
    const cid = state.focusedCampaign;
    const nodes = state.graph.nodes.filter((n) => !cid || n.campaign_id === cid);
    const shown = new Set(nodes.map((n) => n.id));
    const edges = state.graph.edges.filter((e) => shown.has(e.source) && shown.has(e.target));

    document.getElementById("graph-title").textContent = cid ? campaignName(cid) : "All campaigns";
    renderLinksList(edges);
    const nothingYet = !state.showDemo && !activeFilters().length;
    setStatusBanner(nodes.length ? "" : nothingYet ? "No messages yet. Check one and it will appear here." : "No messages match these filters.");

    const { spots, labels } = graphPositions(nodes, container.clientWidth, container.clientHeight);
    const elements = nodes.map((n) => ({
      group: "nodes",
      data: { id: n.id, label: cid ? n.id : "", campaign_id: n.campaign_id || "", shape: modalityShape(n.source_type), size: cid ? 28 : 20 },
      position: spots.get(n.id),
    }));
    labels.forEach((l) =>
      elements.push({ group: "nodes", data: { id: l.id, label: l.text, campaign_id: "-", shape: "ellipse", size: 1 }, position: { x: l.x, y: l.y }, classes: "group-label", selectable: false })
    );
    edges.forEach((e) =>
      elements.push({ group: "edges", data: { id: e.id, source: e.source, target: e.target, strength: e.strength, width: cid ? 1.5 : 1, edgeData: e } })
    );

    if (state.cy) state.cy.destroy();
    state.graphWidth = container.clientWidth;
    state.cy = cytoscape({
      container,
      elements,
      minZoom: 0.2,
      maxZoom: 2.5,
      userZoomingEnabled: false, // the wheel must keep scrolling the page; the buttons zoom
      userPanningEnabled: window.matchMedia("(pointer: fine)").matches,
      autoungrabify: true,
      boxSelectionEnabled: false,
      style: graphStyle(),
      layout: { name: "preset" },
    });
    fitGraph();
    state.cy.on("tap", "node", (evt) => openMessage(evt.target.id()));
    state.cy.on("tap", "edge", (evt) => {
      inspectEdge(evt.target.data("edgeData"));
      revealInspector();
    });
    emphasise(state.selectedNodeId);
  }

  function fitGraph() {
    if (!state.cy) return;
    state.cy.fit(undefined, 14);
    if (state.cy.zoom() > 1) {
      state.cy.zoom(1);
      state.cy.center();
    }
  }

  function zoomGraph(factor) {
    if (!state.cy) return;
    state.cy.zoom({ level: state.cy.zoom() * factor, renderedPosition: { x: state.cy.width() / 2, y: state.cy.height() / 2 } });
  }

  /** Bring one message's links forward and fade the rest. */
  function emphasise(recordId) {
    state.selectedNodeId = recordId;
    if (!state.cy) return;
    state.cy.elements().removeClass("near far picked dimmed highlighted seed-node");
    const node = recordId ? state.cy.getElementById(recordId) : null;
    if (!node || !node.length) return;
    node.component().edges().addClass("far");
    node.connectedEdges().removeClass("far").addClass("near");
    node.addClass("picked");
  }

  function focusCampaign(cid) {
    state.focusedCampaign = cid || null;
    document.querySelectorAll("#campaign-list .row").forEach((row) => {
      row.setAttribute("aria-pressed", row.dataset.campaign === (cid || "") ? "true" : "false");
    });
    renderGraph();
  }

  function renderCampaignList(campaigns) {
    const list = document.getElementById("campaign-list");
    clearNode(list);
    const visible = (cid) => state.graph.nodes.filter((n) => n.campaign_id === cid).length;
    const addRow = (cid, title, note) => {
      const row = makeButton("row", null, () => {
        stopHuntStream();
        const members = cid ? state.graph.nodes.filter((n) => n.campaign_id === cid) : [];
        if (cid && !members.some((n) => n.id === state.selectedNodeId)) state.selectedNodeId = members[0] ? members[0].id : null;
        focusCampaign(cid);
        if (cid && members.length) inspectNode(state.selectedNodeId);
      });
      row.dataset.campaign = cid || "";
      row.setAttribute("aria-pressed", (state.focusedCampaign || "") === (cid || "") ? "true" : "false");
      row.appendChild(el("span", "row-title", title));
      row.appendChild(el("span", "note", note));
      list.appendChild(row);
    };
    addRow(null, "All campaigns", `${plural(state.graph.nodes.length, "message")}, linked or not`);
    campaigns.forEach((c) => {
      const count = visible(c.id) === c.size ? plural(c.size, "message") : `${visible(c.id)} of ${plural(c.size, "message")}`;
      addRow(c.id, campaignName(c.id), `${count}, ${confidenceText(c.confidence, c.possible)}`);
    });
  }

  function activeFilters() {
    return ["filter-language", "filter-source", "filter-confidence"].filter((id) => document.getElementById(id).value !== "all");
  }

  function clearFilters() {
    activeFilters().forEach((id) => {
      document.getElementById(id).value = "all";
    });
  }

  // ── Graph Fetch & Cytoscape Rendering (Advanced View) ─────────────────────

  async function loadGraph(forceRefresh = false) {
    const params = new URLSearchParams();
    const lang = document.getElementById("filter-language").value;
    const src = document.getElementById("filter-source").value;
    const conf = document.getElementById("filter-confidence").value;
    if (lang && lang !== "all") params.set("language", lang);
    if (src && src !== "all") params.set("source_type", src);
    if (conf && conf !== "all") params.set("confidence", conf);
    const count = activeFilters().length;
    document.getElementById("filters-label").textContent = count ? `Filters (${count})` : "Filters";

    const qs = params.toString();
    const url = qs ? `/api/graph?${qs}` : "/api/graph";
    const headers = {};
    if (!forceRefresh && !qs && state.graphEtag) headers["If-None-Match"] = state.graphEtag;

    const request = (state.graphRequest += 1);
    const { status, data: fresh, headers: respHeaders } = await apiJson(url, { headers });
    if (request !== state.graphRequest) return state.graph; // filters changed again while this was loading
    const data = status === 304 ? state.fullGraph : fresh;

    state.loadedGraph = data;
    if (!qs && status !== 304) {
      state.fullGraph = data;
      state.graphEtag = respHeaders.get("etag") || data.etag || null;
    }
    showLoadedGraph();
    return state.graph;
  }

  /** Fill the Advanced View from the graph already loaded, with or without the demo messages. */
  function showLoadedGraph() {
    const everything = withoutHiddenDemo(state.fullGraph);
    state.graph = withoutHiddenDemo(state.loadedGraph);
    populateDynamicSelectors(everything);
    document.getElementById("stat-messages").textContent = plural(everything.nodes.length, "message");
    document.getElementById("stat-campaigns").textContent = plural(everything.campaigns.length, "campaign");
    document.getElementById("stat-precision").classList.toggle("hidden", !state.showDemo);
    document.getElementById("demo-badge").textContent = !state.showDemo
      ? "Demo data is hidden"
      : everything.nodes.some((n) => n.origin === "real")
        ? "Synthetic demo data plus user reports"
        : "Synthetic demo data, written for this project";
    if (state.focusedCampaign && !everything.campaigns.some((c) => c.id === state.focusedCampaign)) state.focusedCampaign = null;

    renderCampaignList(everything.campaigns);
    renderGraph();
  }

  function renderLinksList(edges) {
    const list = document.getElementById("links-list");
    clearNode(list);
    document.getElementById("links-count-badge").textContent = `List of links (${edges.length})`;
    if (!edges.length) {
      list.appendChild(el("p", "note", "No links to show."));
      return;
    }
    edges.forEach((edge) => {
      list.appendChild(
        buildLinkRow(edge, `${edge.source} and ${edge.target}`, () => {
          inspectEdge(edge);
          revealInspector();
        })
      );
    });
  }

  function buildLinkRow(edge, title, onClick) {
    const row = makeButton("row", null, onClick);
    row.appendChild(el("span", "row-title", title));
    const why = edge.evidence[0] ? ` ${edge.evidence[0].detail}` : "";
    row.appendChild(el("span", "note", `${edge.strength === "strong" ? "Strong link." : "Possible link."}${why}`));
    return row;
  }

  // ── Shared Sandboxed Link Card Renderer (Advanced Inspector & Tools Tab) ──

  function buildLinkSandboxCard(lk) {
    const card = el("div", "link-card");
    card.appendChild(el("p", "reason-link", lk.url_defanged));
    const title = el("p");
    title.appendChild(el("span", `tone ${riskOf(lk).tone}`, `${riskOf(lk).text}. `));
    title.appendChild(document.createTextNode(lk.plain_summary));
    card.appendChild(title);

    const findings = lk.ai_findings && lk.ai_findings.length ? lk.ai_findings : lk.red_flags;
    if (findings && findings.length) {
      const ul = el("ul");
      findings.slice(0, 4).forEach((f) => ul.appendChild(el("li", "", officialText(f))));
      card.appendChild(ul);
    }

    const extra = [buildLinkFacts(lk)];
    if (lk.final_url_defanged) extra.push(`Final address: ${lk.final_url_defanged}.`);
    if (lk.redirect_chain_defanged && lk.redirect_chain_defanged.length > 1) extra.push(`Redirects: ${lk.redirect_chain_defanged.join(", then ")}.`);
    if (lk.registrar) extra.push(`Registrar: ${lk.registrar}.`);
    if (lk.cert_count > 0) extra.push(`${plural(lk.cert_count, "public certificate")} found.`);
    if (lk.page_title && (lk.page_summary || lk.page_note)) extra.push(`Page title: ${lk.page_title}.`);
    extra.push(
      lk.active_sandbox_executed ? "The page was opened in an isolated sandbox."
        : lk.sandbox_mode === "active_sandbox" ? "We tried to open the page in an isolated sandbox, but it did not load."
          : "The page itself was not opened."
    );
    if (lk.fixture) extra.push("Uses demo domain records.");
    if (lk.cached) extra.push("Saved result.");
    card.appendChild(el("p", "note", extra.join(" ")));
    appendWebReports(card, lk);
    return card;
  }

  function revealInspector() {
    const top = document.getElementById("inspector").getBoundingClientRect().top;
    if (top < 0 || top > window.innerHeight * 0.6) document.getElementById("inspector").scrollIntoView({ block: "start" });
  }

  /** A person chose this message, so show it and make sure the evidence is on screen. */
  function openMessage(recordId) {
    stopHuntStream();
    setStatusBanner("");
    emphasise(recordId);
    inspectNode(recordId);
    revealInspector();
  }

  // ── Advanced Node & Edge Inspector ────────────────────────────────────────

  async function inspectNode(recordId, uploadExtra = null) {
    state.activeInspectId = recordId;
    switchTab("evidence");
    const container = document.getElementById("evidence-content");
    clearNode(container);
    container.appendChild(el("p", "note", `Loading ${recordId}...`));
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
      container.appendChild(el("p", "error-line", `Could not load ${recordId}: ${err.message}`));
    }
  }

  function renderNodeDetail(msg, uploadExtra, { linkCheckFailed = false } = {}) {
    const container = document.getElementById("evidence-content");
    clearNode(container);
    const section = (title) => container.appendChild(el("h3", "subheading", title));

    const head = el("div");
    head.appendChild(el("h2", "heading", `${msg.id}, ${msg.language_name} ${TYPE_NAMES[msg.source_type]}`));
    const where = msg.campaign_id
      ? `In ${campaignName(msg.campaign_id)} (${msg.campaign_id}), ${confidenceText(msg.campaign_confidence, msg.campaign_possible)}.`
      : "Not linked to any campaign.";
    const seen = seenBefore(msg);
    // Counts are all a stranger may see of a private message
    const times = msg.redacted && msg.meta && msg.meta.submission_count > 1 ? ` Sent in ${msg.meta.submission_count} times.` : "";
    head.appendChild(el("p", "note", where + times));
    if (seen) head.appendChild(el("p", "note", seen.text));
    if (msg.sender) head.appendChild(el("p", "note", `From ${msg.sender.address}. ${senderText(msg)}`));
    container.appendChild(head);

    if (msg.analysis_incomplete) {
      container.appendChild(el("p", "warn-box", "This check did not finish: the AI or the text reading failed. Missing tactics prove nothing. Send it again to retry."));
    }
    if (uploadExtra && uploadExtra.dedup_hit) {
      container.appendChild(el("p", "soft-box", `This is the same message as ${msg.id}, so the saved check was reused.`));
    }
    if (uploadExtra && (uploadExtra.low_clarity_ocr || (uploadExtra.ocr_warnings && uploadExtra.ocr_warnings.length))) {
      container.appendChild(el("p", "warn-box", `The text was hard to read. ${(uploadExtra.ocr_warnings || []).join(" ") || "The image is small."}`));
    }

    if (msg.media_url && msg.source_type === "screenshot") {
      const img = el("img", "evidence-shot");
      img.src = msg.media_url;
      img.alt = `Screenshot ${msg.id}`;
      container.appendChild(img);
    } else if (msg.media_url && msg.source_type === "audio") {
      const audio = el("audio", "audio-player");
      audio.controls = true;
      audio.preload = "none";
      audio.src = msg.media_url;
      container.appendChild(audio);
    }

    section(msg.source_type === "text" ? "Text" : "Text we read from it");
    const text = el("p", "message-text", msg.text_masked || "No text was found.");
    text.lang = msg.redacted ? "en" : msg.language;
    container.appendChild(text);

    if (msg.cues.length) {
      section("Pressure tactics");
      const list = el("ul", "facts");
      msg.cues.forEach((cue) => {
        const li = el("li");
        const target = cue.target ? ` (${cue.target.replace(/_/g, " ")})` : "";
        li.appendChild(el("p", "", `${TACTICS[cue.type] ? TACTICS[cue.type].label : capitalise(cue.type.replace(/_/g, " "))}${target}`));
        if (cue.quote) {
          const quote = el("p", "note", `“${cue.quote}”`);
          quote.lang = msg.language;
          li.appendChild(quote);
        }
        list.appendChild(li);
      });
      container.appendChild(list);
    }

    const hasLinks = (msg.indicators || []).some((i) => ["url", "apk_link", "domain"].includes(i.type));
    if (!msg.redacted && (hasLinks || (msg.link_analyses && msg.link_analyses.length))) {
      const row = el("div", "section-head");
      row.appendChild(el("h3", "subheading", "Link check"));
      const again = makeButton("btn-link", msg.has_unanalyzed_links ? "Check now" : "Check again", () => {
        again.textContent = "Checking...";
        triggerLazyLinkAnalysis(msg.id, { fromView: "advanced", uploadExtra, forceRefresh: !msg.has_unanalyzed_links });
      });
      row.appendChild(again);
      container.appendChild(row);
      (msg.link_analyses || []).forEach((lk) => container.appendChild(buildLinkSandboxCard(lk)));
      if (msg.has_unanalyzed_links) {
        container.appendChild(
          el("p", linkCheckFailed ? "tone tone-caution" : "note", linkCheckFailed ? "The link check failed, so treat the link as unsafe." : "Checking the link...")
        );
      }
      if (msg.unchecked_link_count) container.appendChild(el("p", "tone tone-caution", uncheckedLinksText(msg)));
    }

    section("Clues used for linking");
    if (msg.indicators.length) {
      const list = el("ul", "facts");
      msg.indicators.forEach((ind) => {
        const li = el("li", "fact");
        li.appendChild(el("span", "", CLUE_NAMES[ind.type] || capitalise(ind.type.replace(/_/g, " "))));
        li.appendChild(el("span", "", ind.value));
        list.appendChild(li);
      });
      container.appendChild(list);
    } else {
      container.appendChild(el("p", "note", "No phone number, payment ID or link was found."));
    }

    const peerOf = (edge) => (edge.source === msg.id ? edge.target : edge.source);
    const edges = state.showDemo ? msg.edges : msg.edges.filter((e) => !isDemo(peerOf(e)));
    const hiddenPeers = msg.edges.length - edges.length;
    section(`Linked messages (${edges.length})`);
    if (edges.length) {
      const list = el("div", "row-list");
      edges.forEach((edge) => {
        const peer = peerOf(edge);
        list.appendChild(
          buildLinkRow(edge, peer, () => {
            inspectEdge(edge);
            revealInspector();
          })
        );
      });
      container.appendChild(list);
    } else if (!hiddenPeers) {
      container.appendChild(el("p", "note", "No other message shares its clues."));
    }
    if (hiddenPeers) container.appendChild(el("p", "note", `Also linked to ${plural(hiddenPeers, "hidden demo message")}.`));

    const actions = el("div", "button-row");
    if (!msg.redacted) actions.appendChild(makeButton("btn btn-main", `Hunt from ${msg.id}`, () => startHuntStream(msg.id)));
    if (msg.can_delete) actions.appendChild(buildDeleteButton(msg, showDefaultEvidence));
    container.appendChild(actions);

    if (msg.meta) {
      const origin = msg.origin === "synthetic" ? "Written for this demo" : "Sent in by a user";
      const hash = msg.meta.content_sha256 ? ` SHA-256 starts with ${msg.meta.content_sha256.slice(0, 16)}.` : "";
      container.appendChild(el("p", "note", `${origin}.${hash}`));
    }
  }

  function inspectEdge(edge) {
    state.activeInspectId = null;
    switchTab("evidence");
    const container = document.getElementById("evidence-content");
    clearNode(container);

    const head = el("div");
    head.appendChild(el("h2", "heading", `Why ${edge.source} and ${edge.target} are linked`));
    head.appendChild(el("p", "note", `${edge.strength === "strong" ? "Strong link" : "Possible link"}, decided by fixed rules, not by the AI.`));
    container.appendChild(head);

    const list = el("ul", "facts");
    edge.evidence.forEach((ev) => {
      const li = el("li");
      li.appendChild(el("p", "", ev.detail));
      li.appendChild(el("p", "note", `${capitalise(ev.strength)} evidence${ev.fixture ? ", from demo domain records" : ""}`));
      list.appendChild(li);
    });
    container.appendChild(list);

    const row = el("div", "button-row");
    [edge.source, edge.target].forEach((id) => row.appendChild(makeButton("btn btn-quiet", `Open ${id}`, () => openMessage(id))));
    container.appendChild(row);

    if (state.cy) {
      emphasise(null);
      const cyEdge = state.cy.getElementById(edge.id);
      if (cyEdge.length) {
        state.cy.edges().addClass("far");
        cyEdge.removeClass("far").addClass("near");
        cyEdge.connectedNodes().addClass("picked");
      }
    }
  }

  // ── Live SSE Hunt Trace Player ────────────────────────────────────────────

  function stopHuntStream() {
    if (state.activeEventSource) {
      state.activeEventSource.close();
      state.activeEventSource = null;
    }
  }

  async function startHuntStream(seedId) {
    stopHuntStream();
    // The hunt searches everything, so show everything
    state.focusedCampaign = null;
    state.selectedNodeId = null;
    if (activeFilters().length) {
      clearFilters();
      await loadGraph(false);
    } else {
      focusCampaign(null);
    }

    switchTab("hunt");
    const huntSelect = document.getElementById("hunt-seed-select");
    if ([...huntSelect.options].some((o) => o.value === seedId)) huntSelect.value = seedId;

    const stepsList = document.getElementById("hunt-steps");
    const guardrailBox = document.getElementById("hunt-guardrail-bar");
    const summaryBox = document.getElementById("hunt-summary-box");
    clearNode(stepsList);
    guardrailBox.classList.add("hidden");
    summaryBox.classList.add("hidden");

    const found = new Set([seedId]);
    const showFound = () => {
      if (!state.cy) return;
      found.forEach((mid) => state.cy.getElementById(mid).removeClass("dimmed").addClass("highlighted"));
    };
    if (state.cy) {
      state.cy.elements().removeClass("near far picked highlighted seed-node").addClass("dimmed");
      state.cy.getElementById(seedId).addClass("seed-node");
      showFound();
    }

    setStatusBanner(`Hunting from ${seedId}...`);
    const es = new EventSource(`/api/hunt/stream?seed=${encodeURIComponent(seedId)}&delay_ms=220`);
    state.activeEventSource = es;
    let started = false;

    es.addEventListener("start", () => {
      started = true;
    });

    es.addEventListener("step", (evt) => {
      const step = JSON.parse(evt.data);
      renderHuntStep(step, stepsList);
      (step.newly_discovered_ids || []).forEach((mid) => found.add(mid));
      showFound();
      setStatusBanner(`Step ${step.step}. Found ${plural(found.size - 1, "other message")} so far.`);
    });

    es.addEventListener("edge", (evt) => {
      const edge = JSON.parse(evt.data);
      if (state.cy) state.cy.getElementById(edge.id).removeClass("dimmed").addClass("highlighted");
    });

    es.addEventListener("done", (evt) => {
      const done = JSON.parse(evt.data);
      stopHuntStream();
      guardrailBox.classList.remove("hidden");
      guardrailBox.textContent =
        done.blocked_actions > 0
          ? `The rules blocked ${plural(done.blocked_actions, "action")} the agent was not allowed to take.`
          : "Fixed rules confirmed every link. No action had to be blocked.";

      summaryBox.classList.remove("hidden");
      clearNode(summaryBox);
      const members = done.linked_member_ids || [];
      const title = done.linked_campaign_id
        ? `${done.seed_id} belongs to ${campaignName(done.linked_campaign_id)}: ${plural(members.length, "message")}, ${confidenceText(done.confidence, done.possible)}.`
        : `${done.seed_id} does not belong to any campaign.`;
      summaryBox.appendChild(el("p", "row-title", title));
      summaryBox.appendChild(el("p", "note", done.summary));

      if (done.linked_campaign_id) {
        state.selectedNodeId = done.seed_id;
        focusCampaign(done.linked_campaign_id);
      }
      setStatusBanner(title);
    });

    es.onerror = () => {
      stopHuntStream();
      if (started) {
        setStatusBanner("The hunt stopped early. Run it again to finish.");
        return;
      }
      if (state.cy) state.cy.elements().removeClass("dimmed highlighted seed-node");
      setStatusBanner(`Could not run a hunt from ${seedId}. Try again later, or pick a guided case.`);
    };
  }

  function renderHuntStep(step, container) {
    const li = el("li", "hunt-step");
    li.appendChild(el("p", "", step.hypothesis));
    const arg = step.argument.length > 68 ? `${step.argument.slice(0, 65)}...` : step.argument;
    li.appendChild(el("p", "note", `${step.action}(${arg})`));
    const found = step.newly_discovered_ids || [];
    if (step.blocked) li.appendChild(el("p", "tone tone-danger", `Blocked. ${step.block_reason || ""}`.trim()));
    else if (found.length) li.appendChild(el("p", "tone", `Found ${found.join(", ")}`));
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

    statusEl.textContent = "Loading the warning...";
    audioEl.classList.add("hidden");
    try {
      const { data } = await apiJson("/api/report/warning", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ campaign_id: cid, language: lang }),
      });
      card.classList.remove("hidden");
      const meta = document.getElementById("warning-meta");
      meta.textContent = `${campaignName(data.campaign_id)} (${data.campaign_id}), ${confidenceText(data.confidence, data.possible)}. ${data.language_name}, ${data.cached ? "saved translation" : "translated by Sarvam AI"}.`;
      document.getElementById("warning-translated-text").lang = lang;
      document.getElementById("warning-translated-text").textContent = data.warning_translated;
      document.getElementById("report-1930-pre").textContent = data.report_1930_packet;
      document.getElementById("print-1930-body").textContent = data.report_1930_packet;
      state.lastWarningPacket = data.report_1930_packet;
      statusEl.textContent = "";
    } catch (err) {
      statusEl.textContent = `Could not load the warning: ${err.message}`;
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
    statusEl.textContent = "Making the recording...";
    try {
      const resp = await fetch("/api/report/speak", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Device-ID": state.deviceId || "" },
        body: JSON.stringify({ campaign_id: cid, language: lang }),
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
      statusEl.textContent = `Could not make the recording: ${err.message}`;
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
    box.appendChild(el("p", "note", `Checking ${target}...`));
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
      box.appendChild(el("p", "error-line", err.message));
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
      container.appendChild(el("p", "note", "No results are available."));
      return;
    }
    const percent = (x) => `${(x * 100).toFixed(x === 1 || x === 0 ? 0 : 1)}%`;
    const table = (headers, rows) => {
      const wrap = el("div", "table-scroll");
      const tbl = el("table", "data-table");
      const headRow = el("tr");
      headers.forEach((h, i) => headRow.appendChild(el("th", i ? "num" : "", h)));
      tbl.appendChild(el("thead")).appendChild(headRow);
      const body = tbl.appendChild(el("tbody"));
      rows.forEach((cells) => {
        const tr = el("tr");
        cells.forEach((c, i) => tr.appendChild(el("td", i ? "num" : "", c)));
        body.appendChild(tr);
      });
      wrap.appendChild(tbl);
      return wrap;
    };

    const ch = ev.cluehunter.metrics;
    const base = ev.baseline_exact.metrics;
    const total = ch.true_positive_pairs + ch.false_negative_pairs;
    const wrong = ch.false_positive_pairs ? `${ch.false_positive_pairs} wrong` : "no wrong ones";
    container.appendChild(el("h2", "heading", `ClueHunter found ${ch.true_positive_pairs} of ${total} true links, with ${wrong}`));
    container.appendChild(el("p", "note", "Measured on 40 messages written for this project. It has not been measured on real messages, and may do worse there."));
    document.getElementById("stat-precision").textContent = `${ch.true_positive_pairs} of ${total} true links found in the demo set.`;

    container.appendChild(
      table(["", "Exact matching", "ClueHunter"], [
        ["Precision", percent(base.precision), percent(ch.precision)],
        ["Recall", percent(base.recall), percent(ch.recall)],
        ["F1", percent(base.f1), percent(ch.f1)],
        ["True links found", base.true_positive_pairs, ch.true_positive_pairs],
        ["Wrong links", base.false_positive_pairs, ch.false_positive_pairs],
        ["Missed links", base.false_negative_pairs, ch.false_negative_pairs],
      ])
    );

    container.appendChild(el("h3", "subheading", "True links found in each campaign"));
    container.appendChild(
      table(
        ["", "Exact matching", "ClueHunter"],
        Object.entries(ev.per_campaign || {}).map(([key, s]) => {
          const short = key.replace(/^campaign_[a-z]_/, "");
          return [`${EVAL_NAMES[short] || capitalise(short.replace(/_/g, " "))} (${s.size})`, percent(s.baseline_recall), percent(s.cluehunter_recall)];
        })
      )
    );
    const misses = Object.values(ev.per_campaign || {}).flatMap((c) => c.missed_members || []);
    if (misses.length) {
      container.appendChild(el("p", "note", `Missed: ${misses.join(" and ")}. Speech recognition added extra zeros to the phone number in these calls. We left the error in so the result stays honest.`));
    }

    container.appendChild(el("h3", "subheading", "Traps it should not fall for"));
    const traps = ev.traps || {};
    const list = el("ul", "facts");
    [
      ["Two messages that only share a link shortener stay apart", traps.url_shortener_ignored],
      ["Ordinary bank and delivery alerts stay unlinked", traps.legitimate_messages_unlinked],
      ["A common registrar alone is not a link", traps.common_registrar_ignored],
      ["A message that gives the AI orders is still linked", traps.prompt_injection_still_linked],
    ].forEach(([label, passed]) => {
      const li = el("li");
      li.appendChild(el("span", passed ? "tone tone-safe" : "tone tone-danger", passed ? "Passed. " : "Failed. "));
      li.appendChild(document.createTextNode(label));
      list.appendChild(li);
    });
    container.appendChild(list);

    const bench = overview.benchmark_summary;
    if (bench && bench.audio_codec_curve && bench.audio_codec_curve.length) {
      const image = (profile) => (bench.image_compression_curve || []).find((x) => x.sample_id === "S-001" && x.profile === profile);
      const rows = [];
      [["Screenshot, 500px wide", image("500px_q40_jpg")], ["Screenshot, 360px wide", image("360px_q20_jpg")]].forEach(([label, r]) => {
        if (r) rows.push([label, `${r.size_kb} KB`, `${r.latency_s}s`, percent(r.indicator_recall_vs_png)]);
      });
      const ogg = bench.audio_codec_curve.find((x) => x.codec === "ogg_opus_24kbps");
      if (ogg) rows.push(["20-second call, Opus", `${ogg.size_kb} KB`, `${ogg.latency_s}s`, ogg.expected_phone_extracted ? "100%" : "0%"]);
      container.appendChild(el("h3", "subheading", "Small files for slow networks"));
      container.appendChild(table(["Hindi sample", "Size", "Time", "Clues kept"], rows));
    }
  }

  // ── Smart File Preparation (Silent SHA-256 Instant Hit + Auto Compression) ─

  async function sha256Hex(arrayBuffer) {
    if (!window.crypto || !window.crypto.subtle) return null;
    const digest = await window.crypto.subtle.digest("SHA-256", arrayBuffer);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  /** The file's extension decides how it is checked. Null means we cannot read it. */
  /** Copying an email keeps its words but loses where the buttons go, so list those addresses under the text. */
  function hiddenLinks(html, plain) {
    const found = new Map();
    new DOMParser().parseFromString(html, "text/html").querySelectorAll("a[href]").forEach((link) => {
      try {
        let url = new URL(link.getAttribute("href"));
        // Gmail and Outlook wrap links in their own address
        const wrapped = /(^|\.)google\.com$/.test(url.hostname) && url.pathname === "/url" ? url.searchParams.get("q")
          : /\.safelinks\.protection\.outlook\.com$/.test(url.hostname) ? url.searchParams.get("url") : null;
        if (wrapped) url = new URL(wrapped);
        const host = url.hostname.replace(/^www\./, "");
        if (!/^https?:$/.test(url.protocol) || found.has(host) || plain.toLowerCase().includes(host)) return;
        if (/(^|\.)(facebook|instagram|twitter|x|linkedin|youtube)\.com$/.test(host)) return; // footer icons
        const label = link.textContent.replace(/\s+/g, " ").trim().slice(0, 40);
        // The part after "?" often identifies the reader, so it is left out
        found.set(host, `${label ? `${label}: ` : ""}${url.origin}${url.pathname}`);
      } catch (_) {
        // not a web address
      }
    });
    return found.size ? `\n\nLinks hidden in this message:\n${[...found.values()].slice(0, 10).join("\n")}` : "";
  }

  function pasteWithHiddenLinks(evt) {
    const data = evt.clipboardData;
    const plain = data ? data.getData("text/plain") : "";
    const extra = plain && data.types.includes("text/html") ? hiddenLinks(data.getData("text/html"), plain) : "";
    if (!extra) return;
    evt.preventDefault();
    const box = evt.target;
    // execCommand keeps undo working; setRangeText is the fallback
    if (!document.execCommand("insertText", false, plain.trimEnd() + extra)) {
      box.setRangeText(plain.trimEnd() + extra, box.selectionStart, box.selectionEnd, "end");
    }
  }

  function modalityForFile(file) {
    if (/\.(png|jpe?g|pdf)$/i.test(file.name)) return "screenshot";
    if (/\.(wav|mp3|ogg|opus|m4a|flac|aac|webm)$/i.test(file.name)) return "audio";
    return null;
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
    state.selectedModality = "text";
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
    document.getElementById("upload-text").classList.remove("hidden");
    document.getElementById("upload-file-label").textContent = "Add screenshot or recording";
  }

  function takeFiles(files) {
    document.getElementById("upload-file").files = files;
    handleSimpleFileSelected();
  }

  async function handleSimpleFileSelected() {
    const fileInput = document.getElementById("upload-file");
    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      clearSelectedFile();
      return;
    }

    const errEl = document.getElementById("upload-error");
    const modality = modalityForFile(file);
    if (!modality) {
      clearSelectedFile();
      errEl.textContent = /\.(eml|msg)$/i.test(file.name)
        ? "Email files can't be checked. Open the email, copy all of it and paste it here."
        : `${file.name} can't be checked. Use PNG, JPG or PDF for a screenshot, or a WAV, MP3, OGG or M4A recording.`;
      errEl.classList.remove("hidden");
      errEl.scrollIntoView({ block: "nearest" });
      return;
    }
    errEl.classList.add("hidden");
    state.selectedModality = modality;

    // Until this file is ready, submit falls back to the original rather than to a previously prepared file
    const request = (state.fileRequest += 1);
    state.preparedFile = null;
    state.preparedImageWidth = null;

    const bar = document.getElementById("selected-file-bar");
    const nameEl = document.getElementById("selected-file-name");
    const noteEl = document.getElementById("selected-file-note");
    const thumb = document.getElementById("selected-file-thumb");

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

    document.getElementById("upload-text").classList.add("hidden");
    document.getElementById("upload-file-label").textContent = "Choose a different file";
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
          noteEl.textContent = "Already checked, opening the saved result";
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
        noteEl.textContent = `Made smaller for slow networks: ${Math.round(res.originalKb)} KB to ${Math.round(res.finalKb)} KB`;
      }
    } else {
      state.preparedFile = file;
    }
  }

  async function submitSimpleCheck(evt) {
    evt.preventDefault();
    const errEl = document.getElementById("upload-error");
    const submitBtn = document.getElementById("submit-upload-btn");
    const consentBox = document.getElementById("upload-consent");
    const consentLabel = document.getElementById("consent-label");

    clearNode(errEl);
    errEl.classList.add("hidden");
    consentLabel.classList.remove("needs-tick");

    const fd = new FormData();
    fd.append("consent", "true");
    fd.append("source_type", state.selectedModality);
    fd.append("language", document.getElementById("upload-language").value);

    let chosenOriginalFile = null;
    if (state.selectedModality === "text") {
      const rawText = document.getElementById("upload-text").value.trim();
      if (!rawText) {
        errEl.textContent = "Paste a message first, or add a screenshot or recording.";
        errEl.classList.remove("hidden");
        document.getElementById("upload-text").focus();
        return;
      }
      fd.append("text", rawText);
    } else {
      chosenOriginalFile = (document.getElementById("upload-file").files || [])[0] || null;
      const fileToSend = state.preparedFile || chosenOriginalFile;
      if (!fileToSend) {
        errEl.textContent = "Choose the file again, then check it.";
        errEl.classList.remove("hidden");
        return;
      }
      fd.append("file", fileToSend, fileToSend.name);
      if (state.preparedImageWidth) fd.append("image_width", String(state.preparedImageWidth));
    }

    if (!consentBox.checked) {
      consentLabel.classList.add("needs-tick");
      errEl.textContent = "Tick the box above to agree before we send this to Sarvam AI.";
      errEl.classList.remove("hidden");
      consentBox.focus();
      return;
    }

    submitBtn.disabled = true;
    const checkId = newCheckId();
    const checking = showChecking(state.selectedModality, { file: chosenOriginalFile, text: fd.get("text") || "" });
    const unfollow = followCheck(checkId, checking.update);

    try {
      const { data } = await apiJson("/api/analyze", { method: "POST", body: fd, headers: { "X-Check-ID": checkId } });
      unfollow();
      if (state.checking !== checking) return; // signed out meanwhile, so nothing private comes back on screen
      if (data.steps.length) checking.update({ steps: data.steps });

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
      if (state.checking !== checking) return;
      checking.stop();
      await renderSimpleVerdict(data.record.id, data);
    } catch (err) {
      unfollow();
      if (state.checking !== checking) return;
      checking.stop();
      document.getElementById("simple-composer-wrap").classList.remove("hidden");
      if (err.code === "NOT_A_MESSAGE") {
        renderUndetermined(err.message);
        await loadAuthState(); // it may have used a check
        return;
      }
      errEl.textContent = err.message;
      if (err.code === "GUEST_QUOTA_EXCEEDED" && state.auth && state.auth.google_oauth_enabled) {
        const upgradeLink = el("a", "btn btn-quiet", "Sign in with Google for more checks");
        upgradeLink.href = "/api/auth/google/start";
        errEl.appendChild(document.createElement("br"));
        errEl.appendChild(upgradeLink);
      }
      errEl.classList.remove("hidden");
      errEl.scrollIntoView({ block: "nearest" }); // on phones it would be off the screen
    } finally {
      submitBtn.disabled = false;
    }
  }

  // ── Advanced Upload Modal (BYOK, Passcode, Keep-Original) ─────────────────

  function syncAdvModality(modality) {
    state.advModality = modality;
    document.querySelectorAll(".adv-mod-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.modality === modality);
      b.setAttribute("aria-pressed", b.dataset.modality === modality ? "true" : "false");
    });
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
      // The first Escape closes an open dropdown, the next one closes the dialog
      if (CSS.supports("selector(:open)") && modal.querySelector("select:open")) return;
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
    statusEl.textContent = "Checking the message...";
    submitBtn.disabled = true;
    let unfollow = () => {};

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

      headers["X-Check-ID"] = newCheckId();
      const kind = state.advModality;
      unfollow = followCheck(headers["X-Check-ID"], ({ steps }) => {
        const active = steps.find((s) => !s.done);
        if (active) statusEl.textContent = `${stepLabel(active.id, kind)[0]}...`;
      });
      const { data } = await apiJson("/api/analyze", { method: "POST", headers, body: fd });
      unfollow();
      document.getElementById("adv-byok-key").value = "";
      closeAdvModal();
      statusEl.classList.add("hidden");
      await loadGraph(true);
      await loadAuthState();
      showDemoIfNeeded(data.record.id);
      state.selectedNodeId = data.record.id;
      focusCampaign(data.record.campaign_id || (state.fullGraph.nodes.find((n) => n.id === data.record.id) || {}).campaign_id);
      await inspectNode(data.record.id, data);
      revealInspector();
    } catch (err) {
      unfollow();
      statusEl.classList.add("hidden");
      errEl.textContent = err.code === "NOT_A_MESSAGE" ? `Unable to determine. ${err.message}` : err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = !document.getElementById("adv-consent").checked;
    }
  }

  // ── Event Binding & Initialization ────────────────────────────────────────

  function bindEvents() {
    const on = (id, type, fn) => document.getElementById(id).addEventListener(type, fn);
    on("btn-view-simple", "click", () => switchView("simple"));
    on("btn-view-advanced", "click", () => switchView("advanced"));
    on("theme-toggle-btn", "click", () => applyTheme(state.theme === "dark" ? "light" : "dark", { remember: true }));
    on("auth-notice-dismiss", "click", () => document.getElementById("auth-notice-bar").classList.add("hidden"));
    on("logout-btn", "click", async () => {
      await fetch("/api/auth/logout", { method: "POST" }).catch(() => {});
      // Do not leave a private result on screen after signing out
      resetSimpleToComposer();
      await loadAuthState();
      await loadGraph(true);
      if (state.advancedReady) showDefaultEvidence();
    });

    // Simple View
    on("btn-check-another", "click", () => resetSimpleToComposer({ focus: true }));
    document.querySelectorAll(".bubble").forEach((b) => b.addEventListener("click", () => renderSimpleVerdict(b.dataset.sample)));
    on("upload-file", "change", handleSimpleFileSelected);
    on("clear-file-btn", "click", () => {
      clearSelectedFile();
      document.getElementById("upload-text").focus();
    });
    on("upload-consent", "change", () => {
      document.getElementById("consent-label").classList.remove("needs-tick");
      document.getElementById("upload-error").classList.add("hidden");
    });
    on("upload-text", "keydown", (evt) => {
      if ((evt.metaKey || evt.ctrlKey) && evt.key === "Enter") document.getElementById("simple-check-form").requestSubmit();
    });
    on("upload-text", "paste", (evt) => {
      if (evt.clipboardData && evt.clipboardData.files.length) {
        evt.preventDefault();
        takeFiles(evt.clipboardData.files);
        return;
      }
      pasteWithHiddenLinks(evt);
    });
    on("adv-upload-text", "paste", pasteWithHiddenLinks);
    on("simple-check-form", "submit", submitSimpleCheck);

    const box = document.getElementById("drop-zone");
    const hasFiles = (evt) => evt.dataTransfer && [...evt.dataTransfer.types].includes("Files");
    ["dragenter", "dragover"].forEach((type) =>
      box.addEventListener(type, (evt) => {
        if (!hasFiles(evt)) return; // dragged text still drops into the text box
        evt.preventDefault();
        box.classList.add("drag-over");
      })
    );
    ["dragleave", "drop"].forEach((type) => box.addEventListener(type, () => box.classList.remove("drag-over")));
    box.addEventListener("drop", (evt) => {
      if (!hasFiles(evt)) return;
      evt.preventDefault();
      if (evt.dataTransfer.files.length) takeFiles(evt.dataTransfer.files);
    });

    // Advanced View
    on("demo-toggle", "change", handleDemoToggle);
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
      btn.addEventListener("keydown", moveBetweenTabs);
    });
    document.querySelectorAll(".story-btn").forEach((btn) =>
      btn.addEventListener("click", () => {
        startHuntStream(btn.dataset.seed);
        revealInspector();
      })
    );
    ["filter-language", "filter-source", "filter-confidence"].forEach((id) =>
      on(id, "change", () => {
        stopHuntStream();
        loadGraph(false);
      })
    );
    on("btn-clear-filters", "click", () => {
      stopHuntStream();
      clearFilters();
      loadGraph(false);
    });
    on("btn-fit", "click", fitGraph);
    on("btn-zoom-in", "click", () => zoomGraph(1.3));
    on("btn-zoom-out", "click", () => zoomGraph(1 / 1.3));
    on("run-hunt-btn", "click", () => {
      const seed = document.getElementById("hunt-seed-select").value;
      if (seed) startHuntStream(seed);
    });
    on("btn-translate-warning", "click", loadCampaignWarning);
    on("warn-campaign", "change", loadCampaignWarning);
    on("warn-language", "change", loadCampaignWarning);
    on("btn-speak-warning", "click", playSpokenWarning);
    on("btn-copy-1930", "click", async () => {
      const statusEl = document.getElementById("warning-status");
      if (!state.lastWarningPacket) return;
      try {
        await navigator.clipboard.writeText(state.lastWarningPacket);
        statusEl.textContent = "Report copied.";
      } catch (_) {
        statusEl.textContent = "Could not copy. Open the report below and copy it from there.";
      }
    });
    on("btn-print-1930", "click", () => { if (state.lastWarningPacket) window.print(); });
    on("passive-lookup-form", "submit", runSandboxedLinkLookup);

    // The graph is laid out for its box, so lay it out again when the box changes width
    let resizeTimer = null;
    new ResizeObserver(() => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        const width = document.getElementById("cy").clientWidth;
        if (width && Math.abs(width - (state.graphWidth || 0)) > 8 && !state.activeEventSource) renderGraph();
      }, 120);
    }).observe(document.getElementById("cy"));
    if (document.fonts) document.fonts.ready.then(() => { if (state.cy) state.cy.style(graphStyle()); });

    // Upload with your own key
    const advModal = document.getElementById("adv-upload-modal");
    on("open-adv-upload-btn", "click", openAdvModal);
    on("close-adv-upload-btn", "click", closeAdvModal);
    on("cancel-adv-upload-btn", "click", closeAdvModal);
    advModal.addEventListener("click", (evt) => { if (evt.target === evt.currentTarget) closeAdvModal(); });
    document.addEventListener("keydown", handleModalKeys);
    document.querySelectorAll(".adv-mod-btn").forEach((b) => b.addEventListener("click", () => syncAdvModality(b.dataset.modality)));
    on("adv-consent", "change", (evt) => {
      document.getElementById("submit-adv-upload-btn").disabled = !evt.target.checked;
    });
    on("adv-upload-form", "submit", submitAdvUpload);
  }

  async function init() {
    state.deviceId = getOrCreateDeviceId();

    let savedView = null;
    let savedDemo = null;
    try {
      savedView = localStorage.getItem("ch_view");
      savedDemo = localStorage.getItem("ch_show_demo");
    } catch (_) {}
    setShowDemo(savedDemo !== "0");
    applyTheme(document.documentElement.getAttribute("data-theme")); // set before first paint by theme.js

    bindEvents();
    handleUrlAuthNotices();
    switchView(savedView === "advanced" ? "advanced" : "simple", { persist: false });

    try {
      state.overviewReady = loadOverview();
      await Promise.all([state.overviewReady, loadAuthState({ applySavedView: !savedView })]);
      await loadGraph(true);
      if (state.view === "advanced") ensureAdvancedReady();
    } catch (err) {
      showAuthNotice(`ClueHunter could not load its data (${err.message}). Reload the page to try again.`);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
