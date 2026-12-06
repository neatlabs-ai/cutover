(function () {
  "use strict";
  var S = JSON.parse(document.getElementById("state").textContent);
  var main = document.getElementById("main");
  function h(tag, attrs) {
    var el = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k === "style") el.style.cssText = v;
      else if (k === "value") el.value = v;
      else if (k.indexOf("on") === 0) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    Array.prototype.slice.call(arguments, 2).flat(Infinity).forEach(function (c) {
      if (c === null || c === undefined || c === false) return;
      el.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
    });
    return el;
  }
  function csrf() { return h("input", { type: "hidden", name: "csrf", value: S.csrf }); }
  function busyOnSubmit(form, label) { form.addEventListener("submit", function () { var b = form.querySelector("button[type=submit]"); if (b) { b.disabled = true; b.textContent = label || "Working…"; } }); return form; }
  function code(cmd) {
    return h("div", { class: "code" }, h("code", { text: cmd }), h("button", { class: "copy", type: "button", onclick: function (e) {
      var b = e.currentTarget; var done = function () { b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy"; }, 1200); };
      if (navigator.clipboard) navigator.clipboard.writeText(cmd).then(done, done); else done();
    } }, "Copy"));
  }

  // header
  var days = Math.ceil((new Date(S.deadline) - new Date()) / 86400000);
  document.getElementById("countdown").textContent = days > 0 ? days + " days to 15 Mar 2027" : "15 Mar 2027 has passed";
  var TABS = [["scan", "/", "Scan"], ["discover", "/discover", "Discover"], ["inventory", "/inventory", "Inventory"], ["egress", "/egress", "Egress check"], ["help", "/help", "Help"]];
  var tabs = document.getElementById("tabs");
  TABS.forEach(function (t) { tabs.appendChild(h("a", { href: t[1], class: S.view === t[0] ? "active" : "" }, t[2])); });
  if (S.error) main.appendChild(h("div", { class: "error", role: "alert", text: S.error }));

  // ---------------------------------------------------------------- side panel (all views)
  function side() {
    var col = h("div");
    col.appendChild(h("div", { class: "card demo" }, h("h2", { text: "New here? Run the demo" }),
      h("p", { class: "small muted", text: "Starts eleven small TLS servers on this computer, each showing one real situation (breaks in March, renewal trap, post-quantum blocked by a firewall…), scans them and opens the report. Nothing leaves your machine." }),
      h("form", { method: "post", action: "/demo" }, csrf(), h("button", { class: "btn primary", type: "submit" }, "Run the demo"))));
    var runs = h("div", { class: "card" }, h("div", { style: "display:flex;justify-content:space-between;align-items:center" }, h("h2", { style: "margin:0", text: "Results this session" }),
      S.runs.length ? h("form", { method: "post", action: "/clear" }, csrf(), h("button", { class: "btn small", type: "submit" }, "Clear all")) : null));
    S.jobs.forEach(function (j) { runs.appendChild(h("div", { class: "run" }, h("div", { class: "run-top" }, h("span", { class: "run-title", text: j.title }), h("span", { class: "faint small", text: j.done + "/" + j.total })), h("div", { class: "run-links" }, h("a", { class: "btn small", href: "/job/" + j.id }, "Watch progress")))); });
    if (!S.runs.length && !S.jobs.length) runs.appendChild(h("p", { class: "small muted", text: "Nothing yet. Results stay in memory on this computer and disappear when you close CUTOVER." }));
    S.runs.forEach(function (r) {
      runs.appendChild(h("div", { class: "run" }, h("div", { class: "run-top" }, h("span", { class: "run-title", text: r.title }), h("span", { class: "faint small", text: r.created })),
        h("div", { class: "small muted", text: r.headline }),
        h("div", { class: "run-links" }, h("a", { class: "btn small", href: "/report/" + r.id }, "Open report"), r.kind === "scan" ? h("a", { class: "btn small", href: "/report/" + r.id + "?mode=share" }, "Share-safe") : null)));
    });
    col.appendChild(runs);
    col.appendChild(h("div", { class: "card" }, h("h2", { text: "Safe by design" }), h("ul", { class: "tight" },
      h("li", { text: "Runs on this computer only (127.0.0.1); the link in your terminal carries a one-time key." }),
      h("li", { text: "Touches only the endpoints you list, with a few browser-like handshakes each - no exploits, no logins, no load." }),
      h("li", { text: "Never asks for or reads private keys; keystores are listed, not opened." }),
      h("li", { text: "Results live in memory; share-safe exports replace hostnames, IPs and internal CA names with aliases." }),
      h("li", { text: "The only third parties contacted: your CAs' certificate download links (to complete chains; can be turned off) and crt.sh if you use Discover." }))));
    return col;
  }

  // ---------------------------------------------------------------- scan
  function scanForm(prefill, compact) {
    var ta = h("textarea", { name: "scope", spellcheck: "false", "aria-label": "Targets, one per line", placeholder: "example.com\nportal.example.com:8443\nhttps://shop.example.com\n10.20.0.5:443 name=intranet.corp.local\n10.20.1.0/28\nmail.example.com:25\nldap.corp.local:389/ldap", value: prefill || "" });
    var scopeStatus = h("div", { class: "small muted scope-status", "aria-live": "polite" });
    var form = h("form", { method: "post", action: "/scan", enctype: "multipart/form-data" }, csrf(),
      h("div", { class: "zone" }, h("div", { class: "zone-head" }, h("span", { class: "step", text: "1" }), h("div", null, h("b", { text: "What should CUTOVER check?" }), h("div", { class: "small muted", text: "One per line: hostnames, host:port, URLs, IPs or small ranges. Add name=<hostname> after an IP to test the right certificate. Ports 25/587, 143, 110, 389, 5432 and 21 use STARTTLS automatically." }))),
        ta, scopeStatus, h("div", { class: "two", style: "margin-top:10px" },
          h("label", { class: "f" }, h("span", null, "Ports for bare hostnames ", h("span", { class: "muted", text: "(comma separated)" })), h("input", { type: "text", name: "ports", value: "443" })),
          h("label", { class: "f" }, h("span", null, "…or load a scope file ", h("span", { class: "muted", text: "(.txt)" })), h("input", { type: "file", name: "scope_file", accept: ".txt,.csv,.list,text/plain" })))),
      h("div", { class: "zone" }, h("details", { class: "opts" }, h("summary", { text: "Options (sensible defaults)" }), h("div", { class: "optbody" },
        h("label", { class: "f" }, h("span", null, "Report title ", h("span", { class: "muted", text: "(optional)" })), h("input", { type: "text", name: "title", placeholder: "e.g. Public web estate - December baseline" })),
        h("div", { class: "three" },
          h("label", { class: "f" }, "Timeout (seconds)", h("input", { type: "number", name: "timeout", value: "6", min: "1", max: "30" })),
          h("label", { class: "f" }, "Parallel endpoints", h("input", { type: "number", name: "workers", value: "8", min: "1", max: "64" })),
          h("label", { class: "f" }, "Max endpoints", h("input", { type: "number", name: "max_endpoints", value: "1024", min: "1", max: "10000" }))),
        h("label", { class: "check" }, h("input", { type: "checkbox", name: "aia", checked: true }), h("span", null, h("b", { text: "Download missing intermediates " }), "from the CA's published address (like browsers do). Turn off for fully offline networks.")),
        h("label", { class: "check" }, h("input", { type: "checkbox", name: "local_roots", checked: true }), h("span", null, h("b", { text: "Use this computer's trusted roots " }), "to recognise internal and enterprise CAs.")),
        h("label", { class: "check" }, h("input", { type: "checkbox", name: "all_ips" }), h("span", null, h("b", { text: "Check every address a name resolves to " }), "- catches the one stale server in a load-balanced or DNS round-robin pool.")),
        h("label", { class: "check" }, h("input", { type: "checkbox", name: "fast" }), h("span", null, h("b", { text: "Fast mode " }), "skips the ML-KEM-1024 and obsolete-Kyber tests.")),
        h("label", { class: "f" }, h("span", null, "Your internal root CA(s) ", h("span", { class: "muted", text: "(PEM, optional - to check internal hierarchies)" })), h("input", { type: "file", name: "ca_bundle", multiple: true, accept: ".pem,.crt,.cer" }))))),
      h("div", { class: "zone" }, h("label", { class: "check strong" }, h("input", { type: "checkbox", name: "authorized", required: true }), h("span", { text: "I own these systems or have permission to test them." })),
        h("div", { class: "actions" }, h("button", { class: "btn primary", type: "submit" }, "Check readiness"), h("span", { class: "small muted", text: "About 6 handshakes per endpoint, 8 endpoints at a time." }))));
    var timer = null;
    function check() {
      var fd = new FormData();
      fd.append("csrf", S.csrf); fd.append("scope", ta.value);
      fd.append("ports", form.querySelector("input[name=ports]").value);
      fd.append("max_endpoints", form.querySelector("input[name=max_endpoints]").value);
      if (!ta.value.trim()) { scopeStatus.textContent = ""; scopeStatus.className = "small muted scope-status"; return; }
      fetch("/scope/check", { method: "POST", body: fd, credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
        if (!j.ok) { scopeStatus.className = "small scope-status bad"; scopeStatus.textContent = "✗ " + j.error; return; }
        scopeStatus.className = "small scope-status good";
        scopeStatus.textContent = "✓ " + j.count + " endpoint" + (j.count === 1 ? "" : "s") + (j.starttls ? " (" + j.starttls + " with STARTTLS)" : "") + (j.notes.length ? " · " + j.notes.join("; ") : "") + " · e.g. " + j.sample.slice(0, 3).join(", ");
      }).catch(function () {});
    }
    function later() { clearTimeout(timer); timer = setTimeout(check, 350); }
    ta.addEventListener("input", later);
    form.querySelector("input[name=ports]").addEventListener("input", later);
    if (ta.value) setTimeout(check, 50);
    return busyOnSubmit(form, "Starting…");
  }
  function scanView() {
    main.appendChild(h("h1", { text: "Will your sites still load on 15 March 2027?" }));
    main.appendChild(h("p", { class: "lead", text: "Chrome and Edge stop trusting certificate chains that use an ECDSA P-256 CA key on 15 March 2027. CUTOVER finds which of your endpoints break, which renewals will break them, what to ask your CA, and how ready each one is for post-quantum key exchange." }));
    main.appendChild(h("div", { class: "layout" }, h("div", { class: "card" }, scanForm(S.scope)), side()));
  }

  // ---------------------------------------------------------------- discover
  function discoverView() {
    main.appendChild(h("h1", { text: "Find the hostnames you forgot" }));
    main.appendChild(h("p", { class: "lead", text: "Every public certificate is logged in Certificate Transparency. CUTOVER asks crt.sh for unexpired certificates under your domain and lists the names, so your scope isn't just the sites you remember. Nothing is scanned at this step." }));
    var form = busyOnSubmit(h("form", { method: "post", action: "/discover", enctype: "multipart/form-data" }, csrf(),
      h("div", { class: "two" }, h("label", { class: "f" }, "Your domain", h("input", { type: "text", name: "domain", placeholder: "example.com", value: S.domain || "" })),
        h("label", { class: "f" }, h("span", null, "…or a saved crt.sh JSON file ", h("span", { class: "muted", text: "(if crt.sh is slow)" })), h("input", { type: "file", name: "crt_file", accept: ".json" }))),
      h("div", { class: "actions" }, h("button", { class: "btn primary", type: "submit" }, "Look up names"), h("span", { class: "small muted", text: "Only the domain is sent to crt.sh. Large domains can take a minute." }))), "Asking crt.sh…");
    var left = h("div", null, h("div", { class: "card" }, form));
    if (S.discovery) {
      var X = S.discovery;
      left.appendChild(h("div", { class: "card" }, h("h2", { text: X.names.length + " names under " + X.domain + " on unexpired certificates" }),
        h("p", { class: "small muted", text: "Review the list below - remove anything you don't own or that isn't live - then scan." }), scanForm(S.scope_text, true)));
      left.appendChild(h("div", { class: "card", style: "overflow:auto" }, h("h2", { text: "Issuers seen" }), h("table", null, h("tbody", null, X.issuers.slice(0, 20).map(function (i) { return h("tr", null, h("td", { text: i[0] }), h("td", { class: "mono", text: String(i[1]) })); })))));
    }
    main.appendChild(h("div", { class: "layout" }, left, side()));
  }

  // ---------------------------------------------------------------- inventory
  function inventoryView() {
    main.appendChild(h("h1", { text: "Look inside: trust store, certificates, configs, code" }));
    main.appendChild(h("p", { class: "lead", text: "A read-only, offline sweep of this computer. It finds locally trusted roots Chrome doesn't know (internal, enterprise or TLS-inspection CAs), checks certificate files against the March rule, spots server and SSH configs that pin key exchange to classical algorithms, and lists code that hard-codes P-256." }));
    var form = busyOnSubmit(h("form", { method: "post", action: "/inventory" }, csrf(),
      h("label", { class: "f" }, h("span", null, "Folders to look in ", h("span", { class: "muted", text: "(one per line; leave empty for the trust store only)" })),
        h("textarea", { name: "folders", style: "min-height:110px", placeholder: "/etc/nginx\n/etc/ssl\n/etc/ssh\nC:\\inetpub\nC:\\src\\my-service", value: S.folders || "" })),
      h("label", { class: "check" }, h("input", { type: "checkbox", name: "trust_store", checked: true }), h("span", null, h("b", { text: "This computer's trust store" }), " (roots and, on Windows, intermediate CAs)")),
      h("label", { class: "check" }, h("input", { type: "checkbox", name: "code", checked: true }), h("span", null, h("b", { text: "Source code" }), " - flag hard-coded P-256 (secp256r1, ES256, elliptic.P256…)")),
      h("p", { class: "note", text: "Private keys are counted, never read. Keystores (.p12/.pfx/.jks) are listed, never opened. Nothing leaves this computer." }),
      h("div", { class: "actions" }, h("button", { class: "btn primary", type: "submit" }, "Run inventory"))), "Looking…");
    main.appendChild(h("div", { class: "layout" }, h("div", { class: "card" }, form), side()));
  }

  // ---------------------------------------------------------------- egress
  function egressView() {
    main.appendChild(h("h1", { text: "Does post-quantum TLS get out of this network?" }));
    main.appendChild(h("p", { class: "lead", text: "Connects to big public sites that already use X25519MLKEM768, exactly like a browser would. If the post-quantum hello fails here but works elsewhere, a firewall, IPS or TLS-inspection box is in the way. If the certificate that comes back doesn't chain to Chrome's root store, something is intercepting TLS - and if that interception CA uses P-256, it's on your March list too." }));
    var form = busyOnSubmit(h("form", { method: "post", action: "/egress" }, csrf(),
      h("label", { class: "f" }, h("span", null, "Sites ", h("span", { class: "muted", text: "(leave empty for www.google.com and www.cloudflare.com)" })), h("input", { type: "text", name: "sites", placeholder: "www.google.com, www.cloudflare.com" })),
      h("p", { class: "small muted", text: "Run it from each network that matters: office, VPN, data centre, cloud VPC." }),
      h("div", { class: "actions" }, h("button", { class: "btn primary", type: "submit" }, "Check this network"))), "Checking…");
    main.appendChild(h("div", { class: "layout" }, h("div", { class: "card" }, form), side()));
  }

  // ---------------------------------------------------------------- job progress
  function jobView() {
    var bar = h("div"), count = h("div", { class: "small muted", text: "Starting…" }), last = h("div", { class: "joblog" }), tally = h("div", { class: "tally" });
    main.appendChild(h("div", { class: "card", style: "max-width:720px;margin:40px auto" }, h("h1", { style: "font-size:22px", text: S.job_title }),
      h("div", { class: "progress", role: "progressbar", "aria-label": "Progress" }, bar), count, tally, last,
      h("form", { method: "post", action: "/job/" + S.job_id + "/cancel", style: "margin-top:16px" }, csrf(), h("button", { class: "btn small", type: "submit" }, "Stop after the current endpoints"))));
    function poll() {
      fetch("/job/" + S.job_id + "/status", { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (j) {
        var pct = j.total ? Math.round(100 * j.done / j.total) : 0;
        bar.style.width = (j.status === "done" ? 100 : Math.max(pct, 4)) + "%";
        count.textContent = j.status === "error" ? "Stopped: " + j.error : (j.done + " of " + j.total + " done · " + j.elapsed + " s");
        tally.textContent = "";
        "FDCBA?".split("").forEach(function (g) { if (j.tally && j.tally[g]) tally.appendChild(h("span", null, h("span", { class: "badge g" + (g === "?" ? "Q" : g), text: g }), " " + j.tally[g])); });
        last.textContent = "";
        (j.log || []).slice().reverse().forEach(function (x) { last.appendChild(h("div", { class: "logrow" }, h("span", { class: "badge g" + (x.g === "?" ? "Q" : x.g), text: x.g }), h("span", { class: "mono", text: x.t }), h("span", { class: "muted", text: x.h }))); });
        if (j.status === "done" && j.run) { location.href = "/report/" + j.run; return; }
        if (j.status !== "error") setTimeout(poll, 700);
      }).catch(function () { setTimeout(poll, 1500); });
    }
    poll();
  }

  // ---------------------------------------------------------------- help
  function helpView() {
    main.appendChild(h("h1", { text: "Help" }));
    var g = function (rows) { var dl = h("dl", { class: "gloss" }); rows.forEach(function (r) { dl.appendChild(h("dt", null, r[0])); dl.appendChild(h("dd", { text: r[1] })); }); return dl; };
    main.appendChild(h("div", { class: "layout" }, h("div", null,
      h("div", { class: "card" }, h("h2", { text: "What's happening on 15 March 2027" }),
        h("p", { class: "small", text: "Chrome (164+) and Edge - including apps built on WebView2 - will reject a server certificate that chains to a Chrome Root Store root if any CA certificate in the chain (root, intermediate or cross-certificate) uses an ECDSA P-256 key. Visitors get a full-page warning. Your own server key isn't affected yet. A 90-day certificate issued from a P-256 CA on or after 15 December 2026 is still valid on 15 March, so renewals matter now." }),
        h("p", { class: "small", text: "Separately, browsers already offer post-quantum key exchange (X25519MLKEM768). Servers that accept it protect today's traffic from 'harvest now, decrypt later'. Devices that choke on the bigger browser hello cause failures or slow fallbacks." })),
      h("div", { class: "card" }, h("h2", { text: "Grades" }), g([[h("span", { class: "badge gA", text: "A" }), "Clean chain and post-quantum key exchange in use."], [h("span", { class: "badge gB", text: "B" }), "Clean chain, no post-quantum yet."], [h("span", { class: "badge gC", text: "C" }), "Needs attention: serves a P-256 CA certificate, internal P-256 chain, incomplete chain, name mismatch or expiring soon."], [h("span", { class: "badge gD", text: "D" }), "Renewal trap, no TLS 1.3, or the post-quantum hello is broken in the path."], [h("span", { class: "badge gF", text: "F" }), "Breaks on 15 March 2027, or already expired."], [h("span", { class: "badge gQ", text: "?" }), "Couldn't be reached from here."]])),
      h("div", { class: "card" }, h("h2", { text: "Scope lines" }), g([["example.com", "Port 443 (or the ports you set)."], ["host:8443", "A specific port."], ["https://host/path", "URL; the path is ignored."], ["10.0.0.5:443 name=app.corp", "Connect to the IP, ask for app.corp's certificate."], ["10.0.1.0/28", "Every address in a range (capped at 1,024 endpoints unless you raise it)."], ["mail.example.com:25", "SMTP STARTTLS (also 587, IMAP 143, POP3 110, LDAP 389, PostgreSQL 5432, FTP 21)."], ["host:3389/tls", "Force plain TLS on a port that would otherwise use STARTTLS (or /smtp, /ldap … to force one)."]])),
      h("div", { class: "card" }, h("h2", { text: "Command line" }), h("p", { class: "small muted", text: "Everything here also runs from a terminal, which is handy for big scopes, CI pipelines and scheduled re-checks." }),
        code("cutover scan -f scope.txt -o reports --formats html,pdf,xlsx,cbom"), code("cutover scan example.com --fail-on high   # exit 2 for CI"), code("cutover diff december.json february.json"),
        code("cutover chain fullchain.pem   # offline check of a certificate file"), code("cutover discover example.com -o scope.txt"), code("cutover inventory /etc/nginx /etc/ssl /etc/ssh"), code("cutover egress"))),
      h("div", null, h("div", { class: "card" }, h("h2", { text: "Questions" }),
        h("h3", { text: "Is this a vulnerability scanner?" }), h("p", { class: "small muted", text: "No. It does what a browser does when it connects, plus a few variations of the first message. It never logs in, never sends attack traffic and never completes the post-quantum test handshakes." }),
        h("h3", { text: "Why does a site work today but fail in March?" }), h("p", { class: "small muted", text: "The certificate is fine; one of the CA certificates above it has a P-256 key. The rule is about the chain." }),
        h("h3", { text: "What about our internal CA?" }), h("p", { class: "small muted", text: "Google hasn't said whether privately installed roots are exempt. CUTOVER flags internal P-256 chains for planning, not as certain breakage. Load your internal root with the CA bundle option to check that hierarchy." }),
        h("h3", { text: "Our cert provider offers ML-DSA. Do we need it now?" }), h("p", { class: "small muted", text: "For public sites, browsers are heading to Merkle Tree Certificates for post-quantum authentication. ML-DSA certificates make sense today where you control both ends (mTLS, service-to-service). Post-quantum key exchange is the part you can turn on today." }),
        h("h3", { text: "Results differ from inside and outside" }), h("p", { class: "small muted", text: "Expected: load balancers, CDNs and inspection devices change what you see. Scan from both, and use the egress check from each network." })),
        h("div", { class: "card" }, h("h2", { text: "Version" }), h("p", { class: "small muted", text: "CUTOVER v" + S.version + " · MIT licence · github.com/neatlabs-ai/cutover" })))));
  }

  ({ scan: scanView, discover: discoverView, inventory: inventoryView, egress: egressView, job: jobView, help: helpView }[S.view] || scanView)();
})();
