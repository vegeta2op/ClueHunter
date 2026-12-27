/* ClueHunter Web Frontend — Strict XSS-safe DOM rendering (zero innerHTML on untrusted data) */
(() => {
  "use strict";

  const CAMPAIGN_COLORS = {
    "CH-001": "#c43b1b",
    "CH-002": "#1b4fd8",
    "CH-003": "#b47409",
    "CH-004": "#0e7c7b",
    "CH-005": "#6d3ec4",
  };
  const UNLINKED_COLOR = "#6b7d95";
  const FALLBACK_COLORS = ["#9d3d7a", "#3f7d20", "#b84a39", "#2a6f97"];

  const state = {
    overview: null,
    graph: null,
    graphEtag: null,
    cy: null,
    activeEventSource: null,
    selectedModality: "screenshot",
    preparedFile: null,
    preparedImageWidth: null,
    precheckHit: null,
    lastWarningPacket: "",
    activeAudioUrl: null,
  };

  // ── Safe DOM Helpers (never innerHTML) ────────────────────────────────────

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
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
    const resp = await fetch(url, options);
    if (resp.status === 304) return { status: 304, data: null, headers: resp.headers };
    let data = null;
    try {
      data = await resp.json();
    } catch (_) {
      data = null;
    }
    if (!resp.ok) {
      const msg = (data && (data.detail || (data.error && data.error.message))) || `HTTP ${resp.status}`;
      throw new Error(msg);
    }
    return { status: resp.status, data, headers: resp.headers };
  }

  // ── Bootstrap Overview, Filters & Eval Tab ────────────────────────────────

  async function loadOverview() {
    const { data } = await apiJson("/api/overview");
    state.overview = data;

    document.getElementById("stat-messages").textContent = `${data.counts.total_messages} messages`;
    document.getElementById("stat-campaigns").textContent = `${data.counts.campaigns} campaigns`;
    if (data.eval_summary && data.eval_summary.cluehunter && data.eval_summary.cluehunter.metrics) {
      const prec = Math.round(data.eval_summary.cluehunter.metrics.precision * 100);
      document.getElementById("stat-precision").textContent = `${prec}% precision`;
    }

    // Populate language dropdowns
    const filterLang = document.getElementById("filter-language");
    const warnLang = document.getElementById("warn-language");
    const uploadLang = document.getElementById("upload-language");

    data.languages.forEach((lang) => {
      const label = `${lang.name} (${lang.native_name}) · ${lang.code}`;
      filterLang.appendChild(new Option(label, lang.code));
      warnLang.appendChild(new Option(label, lang.code));
      uploadLang.appendChild(new Option(label, lang.code));
    });
    warnLang.value = "hi-IN";

    // Default auth mode based on server passcode availability
    if (data.upload_policy && data.upload_policy.passcode_enabled) {
      document.getElementById("upload-auth-mode").value = "passcode";
      syncAuthModeVisibility();
    }

    renderEvalTab(data);
  }

  function populateDynamicSelectors(graph) {
    const campFilter = document.getElementById("filter-campaign");
    const prevCamp = campFilter.value;
    while (campFilter.options.length > 1) campFilter.remove(1);
    graph.campaigns.forEach((c) => {
      const suffix = c.possible ? " · possible" : "";
      campFilter.appendChild(new Option(`${c.id} (${c.size} msgs · ${c.confidence}${suffix})`, c.id));
    });
    if ([...campFilter.options].some((o) => o.value === prevCamp)) {
      campFilter.value = prevCamp;
    }

    const warnCamp = document.getElementById("warn-campaign");
    const prevWarn = warnCamp.value;
    clearNode(warnCamp);
    graph.campaigns.forEach((c) => {
      const suffix = c.possible ? " [possible]" : "";
      warnCamp.appendChild(new Option(`${c.id} — ${c.size} msgs (${c.confidence}${suffix})`, c.id));
    });
    if ([...warnCamp.options].some((o) => o.value === prevWarn)) {
      warnCamp.value = prevWarn;
    }

    const huntSeed = document.getElementById("hunt-seed-select");
    const prevSeed = huntSeed.value;
    clearNode(huntSeed);
    graph.nodes.forEach((n) => {
      const campTag = n.campaign_id ? ` · ${n.campaign_id}` : " · unlinked";
      huntSeed.appendChild(new Option(`${n.id} [${n.source_type}, ${n.language}]${campTag}`, n.id));
    });
    if ([...huntSeed.options].some((o) => o.value === prevSeed)) {
      huntSeed.value = prevSeed;
    } else if ([...huntSeed.options].some((o) => o.value === "S-001")) {
      huntSeed.value = "S-001";
    }
  }

  // ── Graph Fetch & Cytoscape Rendering ─────────────────────────────────────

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
    if (!forceRefresh && !qs && state.graphEtag) {
      headers["If-None-Match"] = state.graphEtag;
    }

    const { status, data, headers: respHeaders } = await apiJson(url, { headers });
    if (status === 304 && state.graph) {
      return state.graph;
    }

    state.graph = data;
    if (!qs) {
      state.graphEtag = respHeaders.get("etag") || data.etag || null;
      populateDynamicSelectors(data);
      document.getElementById("stat-messages").textContent = `${data.total_nodes} messages`;
      document.getElementById("stat-campaigns").textContent = `${data.campaigns.length} campaigns`;
    }

    renderCytoscape(data);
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
        data: {
          id: e.id,
          source: e.source,
          target: e.target,
          strength: e.strength,
          edgeData: e,
        },
      });
    });

    if (state.cy) {
      state.cy.destroy();
    }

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
            color: "#0f1e36",
            "font-family": "ui-monospace, Menlo, Consolas, monospace",
            "font-size": 10,
            "font-weight": 700,
            "text-valign": "bottom",
            "text-margin-y": 5,
            width: 28,
            height: 28,
            "border-width": 2,
            "border-color": "#ffffff",
            "transition-property": "opacity, border-width, border-color, width, height",
            "transition-duration": "180ms",
          },
        },
        {
          selector: "edge",
          style: {
            "curve-style": "bezier",
            "line-color": "#c43b1b",
            width: 3,
            opacity: 0.62,
          },
        },
        {
          selector: 'edge[strength = "medium"]',
          style: {
            "line-color": "#b47409",
            "line-style": "dashed",
            "line-dash-pattern": [6, 4],
            width: 2.8,
            opacity: 0.85,
          },
        },
        {
          selector: ".dimmed",
          style: { opacity: 0.16 },
        },
        {
          selector: ".highlighted",
          style: {
            opacity: 1,
            "border-color": "#0f1e36",
            "border-width": 3,
          },
        },
        {
          selector: ".seed-node",
          style: {
            width: 36,
            height: 36,
            "border-color": "#0f1e36",
            "border-width": 4,
          },
        },
        {
          selector: "edge.highlighted",
          style: { opacity: 1, width: 4.5 },
        },
        {
          selector: ":selected",
          style: {
            "border-color": "#1b4fd8",
            "border-width": 4,
            "line-color": "#1b4fd8",
            opacity: 1,
          },
        },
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

    state.cy.on("tap", "node", (evt) => {
      const id = evt.target.id();
      inspectNode(id);
    });

    state.cy.on("tap", "edge", (evt) => {
      const edgeData = evt.target.data("edgeData");
      inspectEdge(edgeData);
    });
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
      const strengthBadge = el(
        "span",
        edge.strength === "strong" ? "badge badge-strong" : "badge badge-medium",
        edge.strength === "strong" ? "STRONG" : "MEDIUM"
      );
      head.appendChild(strengthBadge);
      btn.appendChild(head);

      const firstEv = edge.evidence[0];
      if (firstEv) {
        btn.appendChild(el("span", "link-row-detail", firstEv.detail));
      }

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

  // ── Node & Edge Click-to-Inspect Evidence Panel ───────────────────────────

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
        if ([...warnSelect.options].some((o) => o.value === msg.campaign_id)) {
          warnSelect.value = msg.campaign_id;
        }
      }
      const huntSelect = document.getElementById("hunt-seed-select");
      if ([...huntSelect.options].some((o) => o.value === msg.id)) {
        huntSelect.value = msg.id;
      }
    } catch (err) {
      clearNode(container);
      container.appendChild(el("div", "error-banner", `Failed to load ${recordId}: ${err.message}`));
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

    // Optional upload dedup / low-clarity OCR badges
    if (uploadExtra && uploadExtra.dedup_hit) {
      const hitBox = el(
        "div",
        "guardrail-box",
        `VirusTotal SHA-256 cache hit (${uploadExtra.dedup_tier}). Reused existing record ${msg.id} (seen ${uploadExtra.submission_count} times) with ₹0 extra LLM spend.`
      );
      container.appendChild(hitBox);
    }

    const lowClarity =
      (uploadExtra && uploadExtra.low_clarity_ocr) ||
      (msg.meta && typeof msg.meta.ocr_confidence === "number" && msg.meta.ocr_confidence < 0.7);
    if (lowClarity || (uploadExtra && uploadExtra.ocr_warnings && uploadExtra.ocr_warnings.length)) {
      const warnBox = el("div", "callout-warn");
      warnBox.appendChild(el("strong", "", "Low OCR clarity notice: "));
      const reasonText =
        (uploadExtra && uploadExtra.ocr_warnings && uploadExtra.ocr_warnings.join(" ")) ||
        "Image resolution or OCR confidence is low; inspect extracted text carefully.";
      warnBox.appendChild(document.createTextNode(reasonText));
      container.appendChild(warnBox);
    }

    // Side-by-side original media (screenshot or inline audio player)
    if (msg.media_url && msg.source_type === "screenshot") {
      const frame = el("div", "media-frame");
      const img = el("img", "media-thumb");
      img.src = msg.media_url;
      img.alt = `Synthetic scam screenshot ${msg.id}`;
      frame.appendChild(img);
      container.appendChild(frame);
    } else if (msg.media_url && msg.source_type === "audio") {
      const frame = el("div", "media-frame");
      const dur = msg.meta && msg.meta.duration_seconds ? ` (${msg.meta.duration_seconds}s)` : "";
      frame.appendChild(el("div", "muted-note", `Synthetic call recording${dur} — transcribed by Saaras v4`));
      const audio = el("audio", "audio-player");
      audio.controls = true;
      audio.preload = "none";
      audio.src = msg.media_url;
      frame.appendChild(audio);
      container.appendChild(frame);
    }

    // Extracted masked text (plain text via .textContent — zero XSS)
    container.appendChild(el("div", "section-label", "Extracted text (masked & defanged)"));
    container.appendChild(el("div", "message-text-box", msg.text_masked || "(empty text)"));

    // Indicators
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

    // Verbatim tactic cues
    container.appendChild(el("div", "section-label", `Verbatim social-engineering cues (${msg.cues.length})`));
    if (msg.cues.length) {
      const cueList = el("ul", "cue-list");
      msg.cues.forEach((cue) => {
        const li = el("li", "cue-item");
        const row = el("div", "badge-row");
        row.appendChild(el("span", "badge badge-accent", cue.type.replace(/_/g, " ")));
        if (cue.target) {
          row.appendChild(el("span", "badge badge-muted", `target: ${cue.target}`));
        }
        li.appendChild(row);
        li.appendChild(el("span", "cue-quote", `"${cue.quote}"`));
        cueList.appendChild(li);
      });
      container.appendChild(cueList);
    } else {
      container.appendChild(el("p", "muted-note", "No scam tactic cues extracted."));
    }

    // Connected links from this node
    container.appendChild(el("div", "section-label", `Deterministic links (${msg.edges.length})`));
    if (msg.edges.length) {
      const edgeList = el("div", "evidence-list");
      msg.edges.forEach((edge) => {
        const peer = edge.source === msg.id ? edge.target : edge.source;
        const btn = el("button", "link-row-btn");
        btn.type = "button";
        const h = el("div", "link-row-head");
        h.appendChild(el("span", "", `Linked with ${peer}`));
        h.appendChild(
          el("span", edge.strength === "strong" ? "badge badge-strong" : "badge badge-medium", edge.strength.toUpperCase())
        );
        btn.appendChild(h);
        if (edge.evidence[0]) {
          btn.appendChild(el("span", "link-row-detail", edge.evidence[0].detail));
        }
        btn.addEventListener("click", () => inspectEdge(edge));
        edgeList.appendChild(btn);
      });
      container.appendChild(edgeList);
    } else {
      container.appendChild(el("p", "muted-note", "Unlinked message — did not satisfy campaign linking rules."));
    }

    // Quick hunt action from this node
    const actionRow = el("div", "action-row");
    const huntBtn = el("button", "btn btn-primary btn-sm", `Hunt from ${msg.id}`);
    huntBtn.type = "button";
    huntBtn.addEventListener("click", () => startHuntStream(msg.id));
    actionRow.appendChild(huntBtn);
    container.appendChild(actionRow);

    // Forensic metadata footer
    if (msg.meta) {
      const metaGrid = el("div", "meta-grid");
      if (msg.meta.content_sha256) {
        metaGrid.appendChild(el("div", "meta-cell", `SHA-256: ${msg.meta.content_sha256.slice(0, 16)}...`));
      }
      metaGrid.appendChild(el("div", "meta-cell", `Origin: ${msg.origin}`));
      if (typeof msg.meta.ocr_confidence === "number") {
        metaGrid.appendChild(el("div", "meta-cell", `OCR conf: ${(msg.meta.ocr_confidence * 100).toFixed(1)}%`));
      }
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
      el(
        "span",
        edge.strength === "strong" ? "badge badge-strong" : "badge badge-medium",
        edge.strength === "strong" ? "STRONG LINK" : "MEDIUM LINK (POSSIBLE)"
      )
    );
    badges.appendChild(el("span", "badge badge-safe", "DETERMINISTIC RULE"));
    header.appendChild(badges);
    container.appendChild(header);

    container.appendChild(
      el(
        "p",
        "muted-note",
        "Plain Python code (app/link.py) created this link from the auditable evidence below. The LLM never decides links."
      )
    );

    const list = el("div", "evidence-list");
    edge.evidence.forEach((ev) => {
      const card = el("div", `evidence-card evidence-card-${ev.strength}`);
      const row = el("div", "badge-row");
      const cls =
        ev.strength === "strong"
          ? "badge badge-strong"
          : ev.strength === "medium"
            ? "badge badge-medium"
            : "badge badge-muted";
      row.appendChild(el("span", cls, ev.strength.toUpperCase()));
      row.appendChild(el("span", "badge badge-accent", ev.kind.replace(/_/g, " ")));
      if (ev.fixture) {
        row.appendChild(el("span", "badge badge-demo", "FIXTURE"));
      }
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

  // ── Live SSE Hunt Trace Player (Signature Synchronized Graph Replay) ──────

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
    // Ensure full graph is loaded so discovered nodes exist on canvas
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
    if ([...huntSelect.options].some((o) => o.value === seedId)) {
      huntSelect.value = seedId;
    }

    const stepsList = document.getElementById("hunt-steps");
    const guardrailBox = document.getElementById("hunt-guardrail-bar");
    const summaryBox = document.getElementById("hunt-summary-box");
    const emptyBox = document.getElementById("hunt-empty");
    clearNode(stepsList);
    emptyBox.classList.add("hidden");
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

    const url = `/api/hunt/stream?seed=${encodeURIComponent(seedId)}&delay_ms=220`;
    const es = new EventSource(url);
    state.activeEventSource = es;

    es.addEventListener("start", (evt) => {
      const payload = JSON.parse(evt.data);
      const tag = payload.cached_demo ? "pre-computed trace" : "live Sarvam-105B";
      setStatusBanner(`Hunt started from ${payload.seed_id} (${payload.total_steps} steps · ${tag})`);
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
        if (collection.length > 1) {
          state.cy.fit(collection, 60);
        }
      }
      setStatusBanner(`Step ${step.step}: ${step.action}(${step.argument})`);
    });

    es.addEventListener("edge", (evt) => {
      const edge = JSON.parse(evt.data);
      if (state.cy) {
        const cyEdge = state.cy.getElementById(edge.id);
        if (cyEdge.length) {
          cyEdge.removeClass("dimmed").addClass("highlighted");
        }
      }
    });

    es.addEventListener("done", (evt) => {
      const done = JSON.parse(evt.data);
      stopHuntStream();

      guardrailBox.classList.remove("hidden");
      const guardMsg =
        done.blocked_actions > 0
          ? `Guardrail active: blocked ${done.blocked_actions} disallowed agent action(s); deterministic rules verified ${done.linked_member_ids.length} members.`
          : done.safety_fallback_applied
            ? `Guardrail active: deterministic fallback preserved all ${done.linked_member_ids.length} campaign members.`
            : `Guardrail verified: ${done.total_steps} passive steps, 0 disallowed calls, deterministic Python rules confirmed every edge.`;
      guardrailBox.textContent = guardMsg;

      summaryBox.classList.remove("hidden");
      clearNode(summaryBox);
      const badgeLine = el("div", "badge-row");
      if (done.linked_campaign_id) {
        badgeLine.appendChild(
          el(
            "span",
            done.possible ? "badge badge-medium" : "badge badge-strong",
            `${done.linked_campaign_id} · ${done.linked_member_ids.length} messages · ${done.confidence}${done.possible ? " (possible)" : ""}`
          )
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
        if (finalCollection.length) {
          state.cy.fit(finalCollection, 55);
        }
      }

      const finalStatus = done.linked_campaign_id
        ? `Hunt complete: ${done.seed_id} -> ${done.linked_campaign_id} (${done.linked_member_ids.length} linked messages). Click any node or edge for proof.`
        : `Hunt complete: ${done.seed_id} stayed unlinked.`;
      setStatusBanner(finalStatus);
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
    if (step.blocked) {
      badges.appendChild(el("span", "badge badge-strong", "BLOCKED"));
    } else if (step.newly_discovered_ids && step.newly_discovered_ids.length) {
      badges.appendChild(el("span", "badge badge-safe", `+${step.newly_discovered_ids.length} found`));
    }
    head.appendChild(badges);
    li.appendChild(head);

    li.appendChild(el("p", "hunt-step-text", `Hypothesis: ${step.hypothesis}`));
    if (step.blocked && step.block_reason) {
      li.appendChild(el("p", "hunt-step-text", step.block_reason));
    } else if (step.newly_discovered_ids && step.newly_discovered_ids.length) {
      li.appendChild(el("p", "hunt-step-text", `Discovered: ${step.newly_discovered_ids.join(", ")}`));
    }
    container.appendChild(li);
  }

  // ── Alerts Tab: 10-Language Warnings, Bulbul Speech, 1930 Card, Passive Check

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
    statusEl.textContent = "Synthesizing spoken alert via Bulbul v3...";

    try {
      const resp = await fetch("/api/report/speak", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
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
      const isCached = resp.headers.get("x-cluehunter-cached") === "true";
      statusEl.textContent = isCached ? "Bulbul v3 audio loaded from cache." : "Bulbul v3 audio generated.";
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
    box.appendChild(el("div", "muted-note", `Running passive RDAP & crt.sh lookup for ${domain}...`));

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
        box.appendChild(el("p", "hunt-step-text", data.note || "Shorteners are ignored for campaign linking."));
        return;
      }

      const isFixture = Boolean((data.rdap && data.rdap.fixture) || (data.certs && data.certs.fixture));
      row.appendChild(el("span", isFixture ? "badge badge-demo" : "badge badge-safe", isFixture ? "FIXTURE" : "LIVE · fixture: false"));
      box.appendChild(row);

      if (data.rdap) {
        const reg = data.rdap.registrar || "Unavailable";
        const dt = data.rdap.registered_at || "Unavailable";
        box.appendChild(el("p", "hunt-step-text", `RDAP Registrar: ${reg}`));
        box.appendChild(el("p", "hunt-step-text", `Registered at: ${dt}`));
      }
      if (data.certs) {
        const count = (data.certs.certificates || []).length;
        box.appendChild(el("p", "hunt-step-text", `Certificate Transparency entries found: ${count}`));
      }
    } catch (err) {
      clearNode(box);
      box.appendChild(el("div", "error-banner", err.message));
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

    container.appendChild(el("h2", "subcard-title", `40-message evaluation vs. exact-indicator baseline`));
    container.appendChild(
      el(
        "p",
        "muted-note",
        "Measured offline against held-out ground truth (the backend app never reads the answer key)."
      )
    );

    const ch = ev.cluehunter.metrics;
    const base = ev.baseline_exact.metrics;

    const tbl = el("table", "data-table");
    const thead = el("thead");
    const hrow = el("tr");
    ["Method", "Precision", "Recall", "F1", "TP/FP/FN"].forEach((h, i) => {
      hrow.appendChild(el("th", i > 0 ? "num" : "", h));
    });
    thead.appendChild(hrow);
    tbl.appendChild(thead);

    const tbody = el("tbody");
    [
      ["Exact baseline", base],
      ["ClueHunter rules", ch],
    ].forEach(([label, m]) => {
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

    // 4/4 Trap Scorecard
    container.appendChild(el("div", "section-label", "Adversarial trap scorecard"));
    const traps = ev.traps || {};
    const trapWrap = el("div", "trap-list");
    [
      ["URL shortener trap (S-009 / S-033)", traps.url_shortener_ignored],
      ["Legitimate bank & delivery alerts stay unlinked", traps.legitimate_messages_unlinked],
      ["Common registrar > 48h ignored (S-034)", traps.common_registrar_ignored],
      ["Prompt injection trap still linked (S-010)", traps.prompt_injection_still_linked],
    ].forEach(([label, passed]) => {
      const row = el("div", "trap-row");
      row.appendChild(el("span", "", label));
      row.appendChild(el("span", passed ? "badge badge-safe" : "badge badge-strong", passed ? "PASS" : "FAIL"));
      trapWrap.appendChild(row);
    });
    container.appendChild(trapWrap);

    // Per-campaign recall bars
    container.appendChild(el("div", "section-label", "Per-campaign recall"));
    Object.entries(ev.per_campaign || {}).forEach(([name, stats]) => {
      const row = el("div", "bar-row");
      const head = el("div", "bar-head");
      head.appendChild(el("span", "", `${name.replace(/_/g, " ")} (n=${stats.size})`));
      head.appendChild(
        el("span", "", `CH ${(stats.cluehunter_recall * 100).toFixed(0)}% vs Base ${(stats.baseline_recall * 100).toFixed(0)}%`)
      );
      const track = el("div", "bar-track");
      const fill = el("div", "bar-fill");
      fill.style.width = `${Math.round(stats.cluehunter_recall * 100)}%`;
      track.appendChild(fill);
      row.appendChild(head);
      row.appendChild(track);
      container.appendChild(row);
    });

    // Published misses callout (honesty rule)
    const misses = Object.values(ev.per_campaign || {}).flatMap((c) => c.missed_members || []);
    if (misses.length) {
      const missBox = el("div", "callout-warn");
      missBox.appendChild(el("strong", "", `Published misses (${misses.join(", ")}): `));
      missBox.appendChild(
        document.createTextNode(
          "Saaras v4 drifted on long consecutive zero strings in synthetic Bulbul 'shubh' audio clips (+91000000000000014). Kept un-hacked so real ASR limitations stay visible."
        )
      );
      container.appendChild(missBox);
    }

    // Compact live benchmark highlights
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

  // ── Smart Upload Drawer: SHA-256 Zero-Byte Pre-Check & Canvas Compression ─

  async function sha256Hex(arrayBuffer) {
    if (!window.crypto || !window.crypto.subtle) return null;
    const digest = await window.crypto.subtle.digest("SHA-256", arrayBuffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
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

        // Skip compression when user asks to keep original OR file is already <= 300 KB and <= 1080px
        if (keepOriginal || (file.size <= 300 * 1024 && origW <= 1080)) {
          resolve({ file, originalKb: file.size / 1024, finalKb: file.size / 1024, width: origW, compressed: false });
          return;
        }

        // OCR-safe bounds from Stage 1 benchmark: max 1080px, never downscale below 720px if larger
        let targetW = origW;
        if (origW > 1080) targetW = 1080;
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
            resolve({
              file: jpgFile,
              originalKb: file.size / 1024,
              finalKb: jpgFile.size / 1024,
              width: targetW,
              compressed: true,
            });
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

  async function handleFileSelected() {
    const fileInput = document.getElementById("upload-file");
    const banner = document.getElementById("precheck-banner");
    const keepOriginal = document.getElementById("keep-original-cb").checked;

    state.preparedFile = null;
    state.preparedImageWidth = null;
    state.precheckHit = null;
    clearNode(banner);
    banner.classList.add("hidden");

    const file = fileInput.files && fileInput.files[0];
    if (!file) return;

    // Step 1: Zero-byte VirusTotal SHA-256 pre-check on original bytes!
    try {
      const buf = await file.arrayBuffer();
      const hex = await sha256Hex(buf);
      if (hex) {
        const { data: chk } = await apiJson(`/api/check-hash/${hex}`);
        if (chk && chk.found) {
          state.precheckHit = chk;
          banner.classList.remove("hidden");
          const campTxt = chk.campaign_id ? ` in ${chk.campaign_id}` : " (unlinked)";
          banner.appendChild(
            el(
              "div",
              "",
              `Already analyzed (0 KB uploaded): matches ${chk.message_id}${campTxt} (seen ${chk.submission_count}x).`
            )
          );
          const openBtn = el("button", "btn btn-quiet btn-sm", `Open ${chk.message_id} now`);
          openBtn.type = "button";
          openBtn.style.marginTop = "6px";
          openBtn.addEventListener("click", () => {
            closeUploadModal();
            inspectNode(chk.message_id, { dedup_hit: true, dedup_tier: chk.tier, submission_count: chk.submission_count });
          });
          banner.appendChild(openBtn);
          state.preparedFile = file;
          return;
        }
      }
    } catch (_) {
      // Pre-check is best-effort; continue smoothly
    }

    // Step 2: Client-side OCR-safe compression for large screenshots
    if (state.selectedModality === "screenshot") {
      const res = await compressImageIfNeeded(file, keepOriginal);
      state.preparedFile = res.file;
      state.preparedImageWidth = res.width;

      if (res.compressed) {
        banner.classList.remove("hidden");
        banner.textContent = `Optimized ${res.originalKb.toFixed(0)} KB -> ${res.finalKb.toFixed(0)} KB (${res.width}px JPEG Q82) for fast upload.`;
      } else if (res.width && res.width < 360) {
        banner.classList.remove("hidden");
        banner.textContent = `Notice: image width is ${res.width}px (< 360px). Very small screenshots can lose Indic characters in OCR.`;
      }
    } else {
      state.preparedFile = file;
    }
  }

  function syncModalityUI(modality) {
    state.selectedModality = modality;
    document.querySelectorAll(".modality-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.modality === modality);
    });

    const fileWrap = document.getElementById("field-file-wrap");
    const textWrap = document.getElementById("field-text-wrap");
    const fileInput = document.getElementById("upload-file");
    const fileLabel = document.getElementById("upload-file-label");
    const compressWrap = document.getElementById("compress-opt-wrap");

    if (modality === "text") {
      fileWrap.classList.add("hidden");
      textWrap.classList.remove("hidden");
    } else if (modality === "screenshot") {
      fileWrap.classList.remove("hidden");
      textWrap.classList.add("hidden");
      compressWrap.classList.remove("hidden");
      fileLabel.textContent = "Screenshot image (PNG, JPG, PDF · max 15 MB)";
      fileInput.accept = ".png,.jpg,.jpeg,.pdf";
    } else {
      fileWrap.classList.remove("hidden");
      textWrap.classList.add("hidden");
      compressWrap.classList.add("hidden");
      fileLabel.textContent = "Short call recording (WAV, MP3, OGG, M4A · max 30s, 10 MB)";
      fileInput.accept = ".wav,.mp3,.ogg,.opus,.m4a,.flac,.aac,.webm";
    }
  }

  function syncAuthModeVisibility() {
    const mode = document.getElementById("upload-auth-mode").value;
    document.getElementById("auth-byok-wrap").classList.toggle("hidden", mode !== "byok");
    document.getElementById("auth-passcode-wrap").classList.toggle("hidden", mode !== "passcode");
  }

  function openUploadModal() {
    document.getElementById("upload-modal").classList.remove("hidden");
    document.getElementById("upload-error").classList.add("hidden");
    document.getElementById("upload-progress").classList.add("hidden");
  }

  function closeUploadModal() {
    document.getElementById("upload-modal").classList.add("hidden");
  }

  async function submitUpload(evt) {
    evt.preventDefault();
    const errEl = document.getElementById("upload-error");
    const progEl = document.getElementById("upload-progress");
    const submitBtn = document.getElementById("submit-upload-btn");

    errEl.classList.add("hidden");
    const consent = document.getElementById("upload-consent").checked;
    if (!consent) {
      errEl.textContent = "Please check the consent box before uploading.";
      errEl.classList.remove("hidden");
      return;
    }

    const authMode = document.getElementById("upload-auth-mode").value;
    const headers = {};
    if (authMode === "byok") {
      const key = document.getElementById("upload-byok-key").value.trim();
      if (!key) {
        errEl.textContent = "Enter your Sarvam API key or switch to Demo passcode.";
        errEl.classList.remove("hidden");
        return;
      }
      headers["X-Sarvam-Api-Key"] = key;
    } else {
      const pass = document.getElementById("upload-passcode").value.trim();
      if (!pass) {
        errEl.textContent = "Enter the demo passcode or switch to your own Sarvam API key.";
        errEl.classList.remove("hidden");
        return;
      }
      headers["X-Demo-Passcode"] = pass;
    }

    const fd = new FormData();
    fd.append("consent", "true");
    fd.append("source_type", state.selectedModality);
    fd.append("language", document.getElementById("upload-language").value);

    if (state.selectedModality === "text") {
      const rawText = document.getElementById("upload-text").value.trim();
      if (!rawText) {
        errEl.textContent = "Paste a scam message before analyzing.";
        errEl.classList.remove("hidden");
        return;
      }
      fd.append("text", rawText);
    } else {
      const fileToSend = state.preparedFile || (document.getElementById("upload-file").files || [])[0];
      if (!fileToSend) {
        errEl.textContent = `Choose a ${state.selectedModality} file first.`;
        errEl.classList.remove("hidden");
        return;
      }
      fd.append("file", fileToSend, fileToSend.name);
      if (state.preparedImageWidth) {
        fd.append("image_width", String(state.preparedImageWidth));
      }
    }

    submitBtn.disabled = true;
    progEl.classList.remove("hidden");
    progEl.textContent = "1/3 Reading media & checking SHA-256 index...";
    const stageTimer1 = setTimeout(() => {
      progEl.textContent = "2/3 Extracting indicators & verbatim cues (Sarvam-105B)...";
    }, 1200);
    const stageTimer2 = setTimeout(() => {
      progEl.textContent = "3/3 Applying deterministic campaign linking rules...";
    }, 2600);

    try {
      const { data } = await apiJson("/api/analyze", { method: "POST", headers, body: fd });
      clearTimeout(stageTimer1);
      clearTimeout(stageTimer2);

      // Clear BYOK key input from DOM immediately after request
      document.getElementById("upload-byok-key").value = "";
      closeUploadModal();

      await loadGraph(true);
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
      clearTimeout(stageTimer1);
      clearTimeout(stageTimer2);
      progEl.classList.add("hidden");
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
    } finally {
      submitBtn.disabled = !document.getElementById("upload-consent").checked;
    }
  }

  // ── Event Binding & Initialization ────────────────────────────────────────

  function bindEvents() {
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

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
        if (btn.dataset.seed) {
          startHuntStream(btn.dataset.seed);
        }
      });
    });

    ["filter-campaign", "filter-language", "filter-source", "filter-confidence"].forEach((id) => {
      document.getElementById(id).addEventListener("change", () => {
        stopHuntStream();
        clearGraphHighlights();
        loadGraph(false);
      });
    });

    document.getElementById("btn-fit").addEventListener("click", () => {
      if (state.cy) state.cy.fit(undefined, 28);
    });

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
        statusEl.textContent = "Masked 1930 report copied to clipboard.";
      } catch (_) {
        statusEl.textContent = "Clipboard unavailable; expand and copy the report packet below.";
      }
    });

    document.getElementById("btn-print-1930").addEventListener("click", () => {
      if (state.lastWarningPacket) window.print();
    });

    document.getElementById("passive-lookup-form").addEventListener("submit", runPassiveDomainLookup);

    // Upload modal controls
    document.getElementById("open-upload-btn").addEventListener("click", openUploadModal);
    document.getElementById("close-upload-btn").addEventListener("click", closeUploadModal);
    document.getElementById("cancel-upload-btn").addEventListener("click", closeUploadModal);
    document.getElementById("upload-modal").addEventListener("click", (evt) => {
      if (evt.target === evt.currentTarget) closeUploadModal();
    });
    document.addEventListener("keydown", (evt) => {
      if (evt.key === "Escape") closeUploadModal();
    });

    document.querySelectorAll(".modality-btn").forEach((btn) => {
      btn.addEventListener("click", () => syncModalityUI(btn.dataset.modality));
    });
    document.getElementById("upload-auth-mode").addEventListener("change", syncAuthModeVisibility);
    document.getElementById("upload-file").addEventListener("change", handleFileSelected);
    document.getElementById("keep-original-cb").addEventListener("change", handleFileSelected);
    document.getElementById("upload-consent").addEventListener("change", (evt) => {
      document.getElementById("submit-upload-btn").disabled = !evt.target.checked;
    });
    document.getElementById("upload-form").addEventListener("submit", submitUpload);
  }

  async function init() {
    bindEvents();
    try {
      await loadOverview();
      await loadGraph(true);
      await inspectNode("S-001");
      loadCampaignWarning();
    } catch (err) {
      setStatusBanner(`Failed to initialize ClueHunter: ${err.message}`);
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
