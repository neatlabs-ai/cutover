(function () {
  "use strict";
  var D = JSON.parse(document.getElementById("cutover-data").textContent);
  var M = D.meta || {}, S = D.summary || {}, EP = D.endpoints || [];
  var main = document.getElementById("main");
  var DAY = 86400000;

  // ---------- tiny DOM helper: strings always become text nodes, never HTML
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "style") el.style.cssText = v; // CSSOM, allowed under the hash-pinned CSP
      else if (k === "text") el.textContent = v;
      else if (k.indexOf("on") === 0) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    var kids = Array.prototype.slice.call(arguments, 2).flat(Infinity);
    kids.forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      el.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
    });
    return el;
  }
  function fmtDate(s) { if (!s) return "-"; var d = new Date(s); return isNaN(d) ? s : d.toISOString().slice(0, 10); }
  function plural(n, a, b) { return n + " " + (n === 1 ? a : (b || a + "s")); }
  function sevTag(s) { return h("span", { class: "sev " + s, text: s === "good" ? "✓ good" : s }); }
  function gradeBadge(g) { return h("span", { class: "badge g" + (g === "?" ? "Q" : g), text: g, title: "Grade " + g }); }
  function keyTag(k, isCa) {
    var cls = "key"; if (k && k.curve === "secp256r1" && isCa) cls += " p256"; else if (k && k.curve === "secp384r1") cls += " p384";
    return h("span", { class: cls, text: (k && k.label) || "?" });
  }
  function copyBtn(getText, label) {
    return h("button", { class: "btn", type: "button", onclick: function (ev) {
      var t = getText(), b = ev.currentTarget;
      var done = function () { b.textContent = "Copied"; setTimeout(function () { b.textContent = label || "Copy"; }, 1400); };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(t).then(done, function () { fallback(t); done(); });
      else { fallback(t); done(); }
    } }, label || "Copy");
  }
  function fallback(t) { var ta = h("textarea"); ta.value = t; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch (e) {} ta.remove(); }

  // ---------- header
  var tlp = document.getElementById("tlp");
  tlp.textContent = (M.classification || "TLP:AMBER") + (M.redacted ? "  ·  SHARE-SAFE COPY: hostnames, IPs and internal CA names replaced with aliases" : "  ·  CONTAINS YOUR HOSTNAMES AND IPS: share the share-safe copy outside your team");
  if (M.redacted) tlp.className = "tlp green";
  document.getElementById("subtitle").textContent = (M.title || "Scan") + " · " + fmtDate(M.generated) + " · v" + M.version;
  document.title = "CUTOVER · " + (M.title || "report");
  var right = document.getElementById("topright");
  if (M.exports && M.exports.length) {
    var list = h("div", { class: "dd-list", hidden: true });
    M.exports.forEach(function (f) { list.appendChild(h("a", { class: "dd-item", href: f.href }, h("b", { text: f.label }), h("span", { text: f.desc }))); });
    var dd = h("div", { class: "dd" }, h("button", { class: "btn primary", type: "button", "aria-haspopup": "true", onclick: function (e) { e.stopPropagation(); list.hidden = !list.hidden; } }, "Export ▾"), list);
    document.addEventListener("click", function () { list.hidden = true; });
    right.appendChild(dd);
  }
  if (M.home) right.appendChild(h("a", { class: "btn", href: M.home }, "New scan"));

  // ---------- tabs
  var KIND = D.kind || "scan";
  var TABS = KIND === "scan" ? [["overview", "Overview"], ["endpoints", "Endpoints", EP.length], ["certs", "Certificates", (D.certificates || []).length], ["pq", "Post-quantum"], ["plan", "Plan"], ["vendors", "CA & vendor asks", (D.vendor_asks || []).length]] : [];
  if (D.inventory) TABS.push(["inventory", "Inventory", (D.inventory.findings || []).length]);
  if (D.discovery) TABS.push(["discovery", "Discovery", (D.discovery.names || []).length]);
  if (D.egress) TABS.push(["egress", "Egress"]);
  TABS.push(["method", "Method"]);
  var tabsEl = document.getElementById("tabs"), sections = {};
  TABS.forEach(function (t) {
    var b = h("button", { type: "button", role: "tab", "aria-selected": "false", "data-tab": t[0], onclick: function () { show(t[0]); } }, t[1], t[2] !== undefined ? h("span", { class: "count", text: String(t[2]) }) : null);
    tabsEl.appendChild(b);
    sections[t[0]] = h("section", { id: "tab-" + t[0], hidden: true });
    main.appendChild(sections[t[0]]);
  });
  var built = {};
  function show(id, arg) {
    Object.keys(sections).forEach(function (k) { sections[k].hidden = k !== id; });
    Array.prototype.forEach.call(tabsEl.children, function (b) { b.setAttribute("aria-selected", b.getAttribute("data-tab") === id ? "true" : "false"); });
    if (!built[id]) { BUILD[id](sections[id]); built[id] = true; }
    if (id === "endpoints" && arg) selectEndpoint(arg);
    try { history.replaceState(null, "", "#" + id + (arg ? ":" + arg : "")); } catch (e) {}
    window.scrollTo(0, 0);
  }

  // ---------- overview
  function overview(sec) {
    var bad = (S.breaks || 0) + (S.expired || 0), trap = S.renewal_trap || 0;
    var cls = bad ? "bad" : (trap || S.pq_path_broken || S.intercepted ? "warn" : "ok");
    var headline = bad ? plural(S.breaks || 0, "endpoint") + " will show a full-page warning in Chrome and Edge on 15 March 2027"
      : trap ? plural(trap, "endpoint") + " will break at the next renewal unless the CA chain changes"
      : S.reachable ? "Nothing in this scope breaks on 15 March 2027" : "Nothing could be reached";
    var sub = S.reachable ? (S.reachable + " of " + S.endpoints + " endpoints answered. " + (S.pq_ready_pct || 0) + "% already use post-quantum key exchange.") : "Check the targets, ports and network path, then scan again.";
    if (S.certificates_to_replace) sub += " Fixing it means changing " + plural(S.certificates_to_replace, "certificate") + " (see Certificates).";
    if (S.intercepted) sub += " " + plural(S.intercepted, "endpoint") + " answered through TLS interception, so those results describe the inspection device - re-scan them from outside.";
    var live = Math.ceil((new Date(M.deadline) - new Date()) / DAY);
    sec.appendChild(h("div", { class: "hero" },
      h("div", { class: "verdict " + cls }, h("div", { class: "faint small", text: "VERDICT" }), h("h1", { text: headline }), h("p", { class: "muted", text: sub }),
        h("div", { class: "toolbar", style: "margin:12px 0 0" },
          h("button", { class: "btn primary", type: "button", onclick: function () { show("endpoints"); filterTo(bad ? "breaks" : trap ? "renew" : "all"); } }, bad || trap ? "See what breaks" : "See all endpoints"),
          h("button", { class: "btn", type: "button", onclick: function () { show("plan"); } }, "Open the plan"))),
      h("div", { class: "countdown" }, h("div", { class: "big", text: live > 0 ? String(live) : "0" }),
        h("div", { class: "lbl", text: live > 0 ? "days until Chrome and Edge stop trusting P-256 CA keys (15 March 2027, 00:00 UTC)" : "The 15 March 2027 cutoff has passed" }),
        h("div", { class: "faint small", style: "margin-top:8px", text: "Renewals from a P-256 CA issued on or after 15 Dec 2026 are still valid on that date." }))));
    var tiles = [
      ["crit", S.breaks, "break on 15 Mar 2027", "breaks"], ["high", S.renewal_trap, "renewal trap", "renew"],
      ["med", (S.served_p256 || 0) + (S.private_p256 || 0), "P-256 CA served / internal", "p256"], ["high", S.pq_path_broken, "post-quantum hello broken or rejected", "pqbroken"],
      ["good", (S.pq_ready_pct || 0) + "%", "use post-quantum key exchange", "pqyes"], ["med", S.pq_no, "no post-quantum (TLS 1.3)", "pqno"],
      ["high", S.no_tls13, "no TLS 1.3", "notls13"], ["info", S.unreachable, "unreachable", "down"]];
    sec.appendChild(h("div", { class: "grid g4", style: "margin-bottom:16px" }, tiles.map(function (t) {
      return h("button", { class: "tile " + t[0], type: "button", style: "text-align:left;cursor:pointer", onclick: function () { show("endpoints"); filterTo(t[3]); } },
        h("div", { class: "bar" }), h("div", { class: "v", text: String(t[1] || 0) }), h("div", { class: "k", text: t[2] }));
    })));
    // grades
    var G = S.grades || {}, total = 0; "ABCDF?".split("").forEach(function (g) { total += G[g] || 0; });
    var bar = h("div", { class: "gradebar", role: "img", "aria-label": "Grade distribution" });
    "ABCDF?".split("").forEach(function (g) { var n = G[g] || 0; if (!n) return; bar.appendChild(h("div", { class: "g" + (g === "?" ? "Q" : g), style: "flex:" + n, title: g + ": " + n, text: g + " " + n })); });
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Grades" }), total ? bar : h("div", { class: "empty", text: "No endpoints." }),
      h("div", { class: "legend" }, [["A", "clean chain + post-quantum"], ["B", "clean chain, no post-quantum"], ["C", "needs attention (served/internal P-256, chain or name issues)"], ["D", "renewal trap, no TLS 1.3 or broken PQ path"], ["F", "breaks on 15 March or expired"], ["?", "unreachable"]].map(function (x) {
        return h("span", null, h("i", { class: "g" + (x[0] === "?" ? "Q" : x[0]) }), x[0] + " - " + x[1]);
      }))));
    // first fixes
    var order = { critical: 0, high: 1, medium: 2, low: 3, info: 4, good: 5, error: 6 };
    var top = EP.filter(function (e) { return e.reachable && order[e.worst] <= 1; }).sort(function (a, b) { return order[a.worst] - order[b.worst]; }).slice(0, 8);
    sec.appendChild(h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", { text: "Fix these first" }), top.length ? h("table", null, h("tbody", null, top.map(function (e) {
        return h("tr", { class: "row", tabindex: "0", onclick: function () { show("endpoints", e.id); }, onkeydown: function (ev) { if (ev.key === "Enter") show("endpoints", e.id); } },
          h("td", null, gradeBadge(e.grade)), h("td", { class: "mono", text: e.target }), h("td", { text: e.headline }));
      }))) : h("div", { class: "empty", text: "Nothing critical or high. Check the plan for the next steps." })),
      h("div", { class: "card" }, h("h2", { text: "Who to call" }), (D.ca_owners || []).length ? h("table", null,
        h("thead", null, h("tr", null, h("th", { text: "CA / issuer" }), h("th", { text: "Endpoints" }), h("th", { text: "P-256 CA keys" }))),
        h("tbody", null, D.ca_owners.map(function (o) { return h("tr", null, h("td", { text: o.owner }), h("td", { text: String(o.endpoints.length) }), h("td", { class: "small", text: o.p256_cas.join("; ") || "-" })); })))
        : h("div", { class: "empty", text: "No CA needs to be contacted about P-256 in this scope." }),
        h("button", { class: "btn", type: "button", style: "margin-top:10px", onclick: function () { show("vendors"); } }, "Ready-to-send questions"))));
  }

  // ---------- endpoints
  var filt = { q: "", f: "all" }, tbody, detailEl, rowsById = {};
  var FILTERS = [["all", "All"], ["breaks", "Breaks 15 Mar"], ["renew", "Renewal trap"], ["p256", "P-256 served/internal"], ["pqbroken", "PQ path broken"], ["pqno", "No PQ"], ["notls13", "No TLS 1.3"], ["pqyes", "PQ in use"], ["clean", "Grade A/B"], ["down", "Unreachable"]];
  function has(e, code) { return (e.findings || []).some(function (f) { return f.code === code; }); }
  function match(e) {
    var f = filt.f, x = e.facts || {};
    if (f === "breaks" && !has(e, "DL-BREAK")) return false;
    if (f === "renew" && !has(e, "DL-RENEW")) return false;
    if (f === "p256" && !(has(e, "DL-SERVED") || has(e, "DL-PRIVATE"))) return false;
    if (f === "pqbroken" && !(x.pq === "path-broken" || x.pq === "rejected")) return false;
    if (f === "pqno" && !(x.pq === "no" || x.pq === "supported-not-preferred")) return false;
    if (f === "notls13" && x.pq !== "no-tls13") return false;
    if (f === "pqyes" && x.pq !== "yes") return false;
    if (f === "clean" && !(e.grade === "A" || e.grade === "B")) return false;
    if (f === "down" && e.reachable) return false;
    if (filt.q) { var hay = (e.target + " " + e.headline + " " + (e.ips || []).join(" ") + " " + ((e.chain[0] || {}).sans || []).join(" ") + " " + ((e.chain[1] || {}).cn || "")).toLowerCase(); if (hay.indexOf(filt.q) < 0) return false; }
    return true;
  }
  var chipEls = {};
  function filterTo(f) { filt.f = f; Object.keys(chipEls).forEach(function (k) { chipEls[k].setAttribute("aria-pressed", k === f ? "true" : "false"); }); renderRows(); }
  function pqLabel(e) { var p = (e.facts || {}).pq; return { yes: "✓ X25519MLKEM768", "supported-not-preferred": "supported, not preferred", no: "none", "path-broken": "✗ broken in path", rejected: "✗ rejected (WAF/server)", "no-tls13": "no TLS 1.3" }[p] || "-"; }
  function dlLabel(e) { var d = (e.facts || {}).deadline; return { breaks: "✗ breaks", renewal: "renewal trap", clean: "✓ clean", "private-p256": "internal P-256", "private-clean": "internal, clean", untrusted: "unknown root" }[d] || "-"; }
  function issuer(e) { var p = (e.paths || [])[0]; var c = p ? p.certs[1] : e.chain[1]; return c ? c : null; }
  function endpoints(sec) {
    var search = h("input", { type: "search", placeholder: "Search host, IP, CA…", "aria-label": "Search endpoints", oninput: function (ev) { filt.q = ev.target.value.trim().toLowerCase(); renderRows(); } });
    var chips = h("div", { class: "toolbar" }, search, FILTERS.map(function (f) { var c = h("button", { class: "chip", type: "button", "aria-pressed": f[0] === filt.f ? "true" : "false", onclick: function () { filterTo(f[0]); } }, f[1]); chipEls[f[0]] = c; return c; }));
    tbody = h("tbody");
    var COLS = [["grade", "Grade"], ["target", "Endpoint"], ["status", "Status"], ["deadline", "15 Mar 2027"], ["pq", "Post-quantum"], ["ca", "Issuing CA"], ["expires", "Expires"]];
    var heads = COLS.map(function (c) {
      return h("th", { class: "sort", tabindex: "0", title: "Sort by " + c[1].toLowerCase(), onclick: function () {
        if (sortKey === c[0]) sortDir = -sortDir; else { sortKey = c[0]; sortDir = 1; }
        heads.forEach(function (x, i) { x.textContent = COLS[i][1] + (COLS[i][0] === sortKey ? (sortDir > 0 ? " ▴" : " ▾") : ""); });
        renderRows();
      } }, c[1] + (c[0] === sortKey ? " ▴" : ""));
    });
    var table = h("table", null, h("thead", null, h("tr", null, heads)), tbody);
    detailEl = h("div", { class: "card detail" }, h("div", { class: "empty", text: "Pick an endpoint to see its findings, certificate chain and handshake tests." }));
    sec.appendChild(chips);
    sec.appendChild(h("div", { class: "split" }, h("div", { class: "card", style: "padding:6px 8px;overflow:auto" }, table), detailEl));
    renderRows();
  }
  var GRANK = { F: 0, D: 1, C: 2, B: 3, A: 4, "?": 5 };
  var sortKey = "grade", sortDir = 1;
  var SORTS = {
    grade: function (e) { return GRANK[e.grade] * 10 + ({ critical: 0, high: 1, medium: 2, low: 3 }[e.worst] || 4); },
    target: function (e) { return e.target.toLowerCase(); },
    status: function (e) { return e.headline; },
    deadline: function (e) { return dlLabel(e); },
    pq: function (e) { return pqLabel(e); },
    ca: function (e) { var i = issuer(e); return i ? i.cn.toLowerCase() : "~"; },
    expires: function (e) { return e.chain[0] ? e.chain[0].not_after : "9999"; }
  };
  function sorted(rows) {
    var f = SORTS[sortKey];
    return rows.slice().sort(function (a, b) { var x = f(a), y = f(b); return (x < y ? -1 : x > y ? 1 : 0) * sortDir; });
  }
  function renderRows() {
    if (!tbody) return;
    tbody.textContent = ""; rowsById = {};
    var rows = sorted(EP.filter(match));
    if (!rows.length) { tbody.appendChild(h("tr", null, h("td", { colspan: "7", class: "muted", text: "No endpoints match." }))); return; }
    rows.forEach(function (e) {
      var iss = issuer(e), leaf = e.chain[0];
      var tr = h("tr", { class: "row", tabindex: "0", onclick: function () { selectEndpoint(e.id); }, onkeydown: function (ev) { if (ev.key === "Enter") selectEndpoint(e.id); } },
        h("td", null, gradeBadge(e.grade)), h("td", { class: "mono", text: e.target }), h("td", { text: e.headline }),
        h("td", { class: (e.facts || {}).deadline === "breaks" ? "probe-bad" : (e.facts || {}).deadline === "clean" ? "probe-ok" : "", text: dlLabel(e) }),
        h("td", { class: (e.facts || {}).pq === "yes" ? "probe-ok" : ((e.facts || {}).pq === "path-broken" || (e.facts || {}).pq === "rejected") ? "probe-bad" : "", text: pqLabel(e) }),
        h("td", null, iss ? h("div", { class: "cacell" }, h("span", { class: "small", text: iss.cn }), keyTag(iss.key, true)) : "-"),
        h("td", { class: "small", text: leaf ? fmtDate(leaf.not_after) : "-" }));
      rowsById[e.id] = tr; tbody.appendChild(tr);
    });
  }
  function selectEndpoint(id) {
    var e = EP.filter(function (x) { return x.id === id; })[0]; if (!e) return;
    Object.keys(rowsById).forEach(function (k) { rowsById[k].classList.toggle("sel", k === id); });
    detailEl.textContent = "";
    detailEl.appendChild(h("div", { style: "display:flex;gap:12px;align-items:center;margin-bottom:6px" }, gradeBadge(e.grade), h("div", null, h("h2", { style: "margin:0", class: "mono", text: e.target }), h("div", { class: "muted small", text: e.headline }))));
    var kv = h("dl", { class: "kv", style: "margin:10px 0 14px" });
    [["Addresses", (e.ips || []).join(", ") || "-"], ["Name tested (SNI)", e.sni || "(none - IP target)"], ["Protocol", e.starttls ? e.starttls.toUpperCase() + " + STARTTLS" : "TLS"],
     ["Best TLS version", (e.tls || {}).best_version || "-"], ["Key exchange (browser-like)", (e.tls || {}).browser_group || "-"], ["Chain read via", (e.tls || {}).chain_via || "-"], ["Trust anchor", ((e.facts || {}).anchor || "-") + " (" + ({ chrome: "Chrome Root Store", local: "this computer's store", extra: "your CA bundle", none: "none" }[(e.facts || {}).anchor_store] || "-") + ")"]]
      .forEach(function (r) { kv.appendChild(h("dt", { text: r[0] })); kv.appendChild(h("dd", { text: r[1] })); });
    detailEl.appendChild(kv);
    if (e.error) detailEl.appendChild(h("div", { class: "callout", text: e.error }));
    detailEl.appendChild(h("h3", { text: "Findings" }));
    (e.findings || []).forEach(function (f) {
      detailEl.appendChild(h("div", { class: "finding " + f.severity }, h("div", { class: "t" }, sevTag(f.severity), h("span", { text: f.title }), h("span", { class: "faint mono", text: f.code })),
        h("p", { class: "small", text: f.detail }), f.fix ? h("p", { class: "small fix" }, h("b", { text: "Do: " }), f.fix) : null));
    });
    if (!(e.findings || []).length) detailEl.appendChild(h("div", { class: "muted small", text: "No findings." }));
    var p = (e.paths || [])[0];
    if (p) {
      detailEl.appendChild(h("h3", { style: "margin-top:16px", text: "Certificate path a browser would use" }));
      detailEl.appendChild(chainView(p.certs, p.store));
      if (p.used_aia) detailEl.appendChild(h("div", { class: "small muted", text: "Completed with an intermediate downloaded from the CA (the server didn't send it)." }));
      if ((e.paths || []).length > 1) {
        var more = h("details", { class: "more" }, h("summary", { text: "Other paths (" + (e.paths.length - 1) + ")" }));
        e.paths.slice(1).forEach(function (q) { more.appendChild(h("div", { class: "small faint", style: "margin-top:8px", text: "Ends at: " + (q.anchor || "no trusted root") + " (" + q.store + ")" + (q.notes.length ? " - " + q.notes.join("; ") : "") })); more.appendChild(chainView(q.certs, q.store)); });
        detailEl.appendChild(more);
      }
    } else if (e.chain && e.chain.length) { detailEl.appendChild(h("h3", { style: "margin-top:16px", text: "Certificates the server sent" })); detailEl.appendChild(chainView(e.chain, "none")); }
    var pr = e.probes || {}, names = Object.keys(pr);
    if (names.length) {
      detailEl.appendChild(h("h3", { style: "margin-top:16px", text: "Handshake tests" }));
      var DESC = { classic: "Classic hello (X25519, small)", browser: "Browser-like hello (X25519MLKEM768 + X25519)", padded: "Classic hello padded to browser size", pq_only: "Post-quantum only (X25519MLKEM768)", kyber_draft: "Obsolete Kyber draft", cnsa: "CNSA 2.0 groups (ML-KEM-1024)", tls12: "TLS 1.2 only" };
      detailEl.appendChild(h("table", null, h("thead", null, h("tr", null, ["Test", "Size", "Result", "Version", "Group", "ms"].map(function (t) { return h("th", { text: t }); }))),
        h("tbody", null, names.map(function (n) { var r = pr[n]; var ok = r.outcome === "server_hello" || r.outcome === "hrr";
          return h("tr", null, h("td", { class: "small", text: DESC[n] || n }), h("td", { class: "mono", text: r.hello_bytes + " B" }), h("td", { class: ok ? "probe-ok" : (r.outcome === "alert" ? "probe-mid" : "probe-bad"), text: r.outcome + (r.alert ? " (" + r.alert + ")" : "") }), h("td", { class: "small", text: r.version || "-" }), h("td", { class: "small", text: r.group || "-" }), h("td", { class: "mono", text: r.ms === null || r.ms === undefined ? "-" : String(r.ms) }));
        }))));
    }
  }
  function chainView(certs, store) {
    var wrap = h("div", { class: "chain" });
    certs.forEach(function (c, i) {
      var bad = c.p256 && c.is_ca && i > 0;
      var role = i === 0 ? "Server certificate" : (i === certs.length - 1 && (store === "chrome" || store === "local" || store === "extra") ? "Root (" + ({ chrome: "Chrome Root Store", local: "this computer", extra: "your bundle" }[store]) + ")" : "Intermediate CA");
      wrap.appendChild(h("div", { class: "link" }, h("div", { class: "rail" }, h("div", { class: "dot" }), h("div", { class: "ln" })),
        h("div", { class: "cert" + (bad ? " bad" : "") }, h("div", { class: "row1" }, h("span", { class: "cn", text: c.cn }), keyTag(c.key, c.is_ca)),
          h("div", { class: "store", text: role + " · valid to " + fmtDate(c.not_after) + " · " + c.sig_alg + (c.source === "aia" ? " · downloaded (AIA)" : "") }),
          bad ? h("div", { class: "small probe-bad", text: "P-256 CA key: Chrome and Edge stop trusting chains through this from 15 March 2027" }) : null)));
    });
    return wrap;
  }

  // ---------- certificates (the unit of work)
  function certs(sec) {
    var C = D.certificates || [];
    var LBL = { breaks: ["critical", "Breaks 15 Mar"], renewal: ["high", "Renewal trap"], "private-p256": ["medium", "Internal P-256"], untrusted: ["medium", "Unknown root"], "private-clean": ["good", "Internal, clean"], clean: ["good", "Clean"], unknown: ["info", "Unknown"] };
    var todo = C.filter(function (c) { return c.status === "breaks" || c.status === "renewal"; }).length;
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Certificates" }),
      h("p", { class: "muted small", text: "Work comes in certificates, not endpoints: one wildcard can sit on dozens of hosts. " + plural(C.length, "distinct certificate") + " seen; " + plural(todo, "needs", "need") + " replacing or a different renewal before 15 March 2027." })));
    if (!C.length) { sec.appendChild(h("div", { class: "empty", text: "No certificates were read." })); return; }
    sec.appendChild(h("div", { class: "card", style: "overflow:auto" }, h("table", null,
      h("thead", null, h("tr", null, ["15 Mar 2027", "Certificate", "Issuing CA", "Key", "Expires", "Endpoints"].map(function (t) { return h("th", { text: t }); }))),
      h("tbody", null, C.map(function (c) {
        var l = LBL[c.status] || LBL.unknown;
        var eps = h("details", { class: "more" }, h("summary", { text: plural(c.endpoints.length, "endpoint") }), h("div", { class: "eps", text: c.endpoints.join("  ·  ") }));
        return h("tr", null, h("td", null, sevTag(l[0]).cloneNode(true), h("div", { class: "small", text: l[1] })),
          h("td", null, h("div", { class: "mono", text: c.cn }), h("div", { class: "small faint", text: (c.sans || []).slice(0, 4).join(", ") + (c.san_count > 4 ? " +" + (c.san_count - 4) + " more" : "") })),
          h("td", null, h("div", { class: "small", text: c.issuer + (c.issuer_org ? " (" + c.issuer_org + ")" : "") }), c.issuer_key ? keyTag({ label: c.issuer_key, curve: c.issuer_key.indexOf("P-256") >= 0 ? "secp256r1" : (c.issuer_key.indexOf("P-384") >= 0 ? "secp384r1" : null) }, true) : null,
            c.p256_cas.length ? h("div", { class: "small probe-bad", text: "P-256 CA: " + c.p256_cas.join(", ") }) : null),
          h("td", { class: "small", text: c.key }), h("td", { class: "small", text: fmtDate(c.not_after) }), h("td", null, eps));
      })))));
  }

  // ---------- post-quantum
  function pq(sec) {
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Post-quantum key exchange" }),
      h("p", { class: "muted", text: "Browsers already offer X25519MLKEM768, a hybrid of classic X25519 and ML-KEM (FIPS 203). It protects today's traffic from being recorded now and decrypted later. CUTOVER sends the same kind of hello a browser does, a post-quantum-only hello, and a classic hello padded to the same size. Comparing them tells you whether the server lacks support or something in the network path breaks the bigger hello." }),
      h("div", { class: "grid g4" }, [["good", (S.pq_yes || 0), "use it"], ["med", (S.pq_supported || 0), "support it, don't prefer it"], ["med", (S.pq_no || 0), "don't support it"], ["high", (S.pq_path_broken || 0), "broken in the path"]].map(function (t) { return h("div", { class: "tile " + t[0] }, h("div", { class: "bar" }), h("div", { class: "v", text: String(t[1]) }), h("div", { class: "k", text: t[2] })); }))));
    var rows = EP.filter(function (e) { return e.reachable; });
    sec.appendChild(h("div", { class: "card", style: "overflow:auto" }, h("table", null,
      h("thead", null, h("tr", null, ["Endpoint", "TLS", "Browser-like hello", "PQ only", "Padded classic", "ML-KEM-1024", "Classic ms", "PQ ms"].map(function (t) { return h("th", { text: t }); }))),
      h("tbody", null, rows.map(function (e) {
        var p = e.probes || {}, c = p.classic || {}, b = p.browser || {}, o = p.pq_only, pd = p.padded, cn = p.cnsa;
        function cell(r, want) { if (!r) return h("td", { class: "faint", text: "-" }); var ok = (r.outcome === "server_hello" || r.outcome === "hrr"); var good = ok && (!want || r.group === want); return h("td", { class: good ? "probe-ok" : (ok ? "" : (r.outcome === "alert" ? "probe-mid" : "probe-bad")), title: r.alert || r.error || "", text: ok ? (r.group || r.version || "ok") : (r.outcome === "alert" ? "not accepted" : r.outcome) }); }
        return h("tr", { class: "row", onclick: function () { show("endpoints", e.id); } }, h("td", { class: "mono", text: e.target }), h("td", { class: "small", text: (e.tls || {}).best_version || "-" }),
          cell(b, "X25519MLKEM768"), cell(o, "X25519MLKEM768"), cell(pd), cn ? cell(cn) : h("td", { class: "faint", text: "-" }), h("td", { class: "mono", text: c.ms === undefined || c.ms === null ? "-" : String(c.ms) }), h("td", { class: "mono", text: b.ms === undefined || b.ms === null ? "-" : String(b.ms) }));
      })))));
  }

  // ---------- plan
  function plan(sec) {
    var card = h("div", { class: "card" }, h("h2", { text: "Your plan" }), h("p", { class: "muted small", text: "Built from this scan. Dates count back from 15 March 2027; the last phase is the longer post-quantum work that starts now and continues through 2027." }));
    (D.plan || []).forEach(function (ph) {
      var ul = h("ul");
      ph.items.forEach(function (it) {
        var li = h("li", null, h("div", { text: it.text }));
        if (it.why) li.appendChild(h("div", { class: "small muted", text: "Why: " + it.why }));
        if (it.owner) li.appendChild(h("div", { class: "small muted", text: "Owner: " + it.owner }));
        if (it.count) { var d = h("details", { class: "more" }, h("summary", { text: plural(it.count, it.unit || "endpoint", it.unit === "CA" ? "CAs" : undefined) })); d.appendChild(h("div", { class: "eps", text: it.endpoints.join("  ·  ") })); li.appendChild(d); }
        ul.appendChild(li);
      });
      card.appendChild(h("div", { class: "phase" }, h("h3", null, h("span", { text: ph.phase }), ph.due ? h("span", { class: "faint small mono", text: "due " + ph.due }) : null), ul));
    });
    sec.appendChild(card);
  }

  // ---------- vendors
  function vendors(sec) {
    var asks = D.vendor_asks || [];
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "CA & vendor asks" }), h("p", { class: "muted small", text: "Ready-to-send questions, one per CA or vendor group, listing the endpoints involved. Edit before sending; in a share-safe report the hostnames are aliases." })));
    if (!asks.length) { sec.appendChild(h("div", { class: "empty", text: "No CA or vendor questions needed for this scope." })); return; }
    asks.forEach(function (a) {
      var text = "Subject: " + a.subject + "\n\n" + a.body;
      sec.appendChild(h("div", { class: "card" }, h("div", { style: "display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap" },
        h("div", null, h("h3", { style: "margin:0", text: a.to }), h("div", { class: "muted small", text: a.subject + (a.endpoints ? " · " + plural(a.endpoints, "endpoint") : "") })), copyBtn(function () { return text; }, "Copy")), h("pre", { class: "letter", text: text })));
    });
  }

  // ---------- inventory
  function inventory(sec) {
    var I = D.inventory, c = I.counts || {};
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Inventory" }), h("p", { class: "muted small", text: "Read-only look at " + ((I.folders || []).join(", ") || "this computer") + ". Private keys are counted, never read; keystores are listed, never opened." }),
      h("div", { class: "grid g4" }, [["info", c.certificates || 0, "certificates in " + (c.cert_files || 0) + " files"], ["info", c.configs || 0, "server/SSH configs read"], ["info", c.keystores || 0, "keystores (not opened)"], ["info", c.code_files || 0, "source files scanned"]].map(function (t) { return h("div", { class: "tile " + t[0] }, h("div", { class: "bar" }), h("div", { class: "v", text: String(t[1]) }), h("div", { class: "k", text: t[2] })); }))));
    var cats = {}; (I.findings || []).forEach(function (f) { (cats[f.category] = cats[f.category] || []).push(f); });
    var NAMES = { "trust-store": "Trust store", "certificate-file": "Certificate files", config: "Server & SSH configs", ssh: "SSH host keys", keystore: "Keystores", code: "Source code", error: "Skipped" };
    Object.keys(cats).forEach(function (k) {
      var card = h("div", { class: "card", style: "overflow:auto" }, h("h2", { text: (NAMES[k] || k) + " (" + cats[k].length + ")" }));
      card.appendChild(h("table", null, h("thead", null, h("tr", null, ["", "What", "Where", "Detail"].map(function (t) { return h("th", { text: t }); }))),
        h("tbody", null, cats[k].slice(0, 400).map(function (f) { return h("tr", null, h("td", null, sevTag(f.severity)), h("td", null, h("div", { text: f.title }), f.fix ? h("div", { class: "small fix muted", text: f.fix }) : null), h("td", { class: "mono", text: f.path + (f.line ? ":" + f.line : "") }), h("td", { class: "small", text: f.detail })); }))));
      if (cats[k].length > 400) card.appendChild(h("div", { class: "muted small", text: "…and " + (cats[k].length - 400) + " more in the JSON/CSV exports." }));
      sec.appendChild(card);
    });
  }

  function discovery(sec) {
    var X = D.discovery;
    sec.appendChild(h("div", { class: "card", style: "overflow:auto" }, h("h2", { text: "Certificate Transparency: " + X.domain }), h("p", { class: "muted small", text: (X.names || []).length + " names on unexpired certificates. Review them and add the live ones you own to your scope." }),
      h("table", null, h("thead", null, h("tr", null, ["Name", "Wildcard", "Issuers", "Latest expiry", "Valid on 15 Mar 2027"].map(function (t) { return h("th", { text: t }); }))),
        h("tbody", null, (X.names || []).map(function (n) { return h("tr", null, h("td", { class: "mono", text: n.name }), h("td", { text: n.wildcard ? "yes" : "" }), h("td", { class: "small", text: n.issuers.join(", ") }), h("td", { class: "small", text: n.latest_expiry }), h("td", { text: n.past_deadline ? "yes" : "" })); })))));
  }

  function egress(sec) {
    var X = D.egress;
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "Egress: " + X.summary }), h("table", null, h("thead", null, h("tr", null, ["Site", "Result", "Browser hello", "Notes"].map(function (t) { return h("th", { text: t }); }))),
      h("tbody", null, X.sites.map(function (r) { var b = r.probes.browser || {}; return h("tr", null, h("td", { class: "mono", text: r.site }), h("td", { text: r.verdict }), h("td", { class: "small", text: b.outcome + " · " + (b.group || "-") + " · " + b.hello_bytes + " B" }), h("td", { class: "small", text: r.notes.join(" ") })); })))));
  }

  // ---------- method
  function method(sec) {
    var rs = M.root_store || {}, o = M.options || {};
    if (KIND !== "scan") {
      sec.appendChild(h("div", { class: "card" }, h("h2", { text: "About this report" }), h("p", { class: "small", text: KIND === "inventory" ? "A read-only, offline look at the folders and trust store listed. Certificate files are checked against the 15 March 2027 rule using the bundled Chrome Root Store (version " + rs.version_major + "). Private keys are counted, never read; keystores are listed, never opened; nothing left this computer." : "An egress check: CUTOVER connected to the listed public sites the way a browser does, to see whether post-quantum TLS gets through this network and whether something re-signs TLS on the way." }), h("p", { class: "small muted", text: "Generated " + M.generated + " · CUTOVER v" + M.version + " · " + (M.host_os || "") })));
      return;
    }
    var kv = h("dl", { class: "kv" });
    [["Generated", M.generated], ["CUTOVER", "v" + M.version], ["Chrome Root Store", "version " + rs.version_major + ", " + rs.roots + " roots (bundled, fetched " + rs.fetched + ")"],
     ["P-256 roots in it", (rs.p256_roots || []).map(function (r) { return r.cn; }).join("; ") || "-"], ["Roots only this computer trusts", String(rs.local_roots || 0)], ["Your CA bundles", String(rs.extra_roots || 0)],
     ["Timeout / workers", o.timeout + " s / " + o.workers], ["AIA download of missing intermediates", o.aia ? "on" : "off"], ["Python / OpenSSL", (M.python || "-") + " / " + (M.openssl || "-")], ["Ran on", M.host_os || "-"]]
      .forEach(function (r) { kv.appendChild(h("dt", { text: r[0] })); kv.appendChild(h("dd", { text: String(r[1]) })); });
    sec.appendChild(h("div", { class: "grid g2" },
      h("div", { class: "card" }, h("h2", { text: "How CUTOVER decides" }),
        h("p", { class: "small", text: "The rule: from 15 March 2027 (Chrome 164+, and Edge including WebView2), a server certificate that chains to a Chrome Root Store root is rejected if any CA certificate in that chain - root, intermediate or cross-certificate - has an ECDSA P-256 key. Server (leaf) keys are not affected yet." }),
        h("p", { class: "small", text: "CUTOVER reads the chain the server sends, builds every path to a trust anchor the way a browser's path builder does (issuer name, key identifiers and a real signature check), downloading missing intermediates from the CA if needed. If every path to a Chrome root crosses a P-256 CA key, the endpoint breaks; if the certificate expires first, its renewal is the problem." }),
        h("p", { class: "small", text: "For post-quantum, CUTOVER sends hand-built TLS ClientHellos and reads only the server's unencrypted reply. It never completes those handshakes, sends no application data and tries nothing a normal browser wouldn't." }),
        h("p", { class: "small muted", text: "Limits: Google hasn't said whether privately installed roots are exempt, so internal P-256 chains are flagged as 'plan for it', not 'breaks'. Results reflect the network path you ran from; run inside and outside. Chrome may build around a stray P-256 cross-certificate, but other clients won't." })),
      h("div", { class: "card" }, h("h2", { text: "This scan" }), kv)));
    var refs = D.refs || {};
    sec.appendChild(h("div", { class: "card" }, h("h2", { text: "References" }), h("ul", null, Object.keys(refs).map(function (k) { return h("li", null, h("a", { href: refs[k].url, rel: "noopener noreferrer", target: "_blank", text: refs[k].title })); }))));
  }

  var BUILD = { overview: overview, endpoints: endpoints, certs: certs, pq: pq, plan: plan, vendors: vendors, inventory: inventory, discovery: discovery, egress: egress, method: method };
  document.getElementById("foot").textContent = "CUTOVER v" + M.version + " · open source (MIT) · github.com/neatlabs-ai/cutover · This report is a point-in-time check from where it was run. It is not a guarantee.";
  var hash = (location.hash || "").replace("#", "").split(":");
  if (hash[0] && sections[hash[0]]) show(hash[0], hash[1]); else show(TABS[0][0]);
})();
