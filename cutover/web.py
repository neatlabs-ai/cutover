"""Local web UI.

Security model:
- Listens on 127.0.0.1 only; other machines can't reach it.
- A random access key is minted at start-up and handed to your browser once (the link printed in
  the terminal). Every request must carry it as an HttpOnly, SameSite=Strict cookie.
- The Host header must be loopback (blocks DNS rebinding); every POST carries a CSRF token and is
  checked against Origin.
- Scans only run after you tick "I own these systems or have permission to test them".
- Results live in memory only and vanish on Clear or exit. Uploaded CA bundles go to a private temp
  folder that's deleted when the scan ends.
- Strict security headers; no third-party assets.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import tempfile
import threading
import time
import webbrowser
from collections import OrderedDict
from pathlib import Path

from flask import Flask, Response, abort, jsonify, make_response, redirect, request

from . import __version__, discover, egress, exports, inventory, redact, scan, scope
from .exports import _asset, _sha, safe_json

MAX_BODY = 8 * 1024 ** 2
MAX_RUNS = 8
COOKIE = "cutover_session"


def create_app(token: str, port: int) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY
    csrf = hmac.new(token.encode(), b"cutover-csrf", hashlib.sha256).hexdigest()
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    runs: "OrderedDict[str, dict]" = OrderedDict()
    jobs: dict[str, dict] = {}
    lock = threading.Lock()
    app_css, app_js = _asset("app.css"), _asset("app.js")
    app_csp = (f"default-src 'none'; script-src {_sha(app_js)}; style-src {_sha(app_css)}; img-src data:; "
               "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")

    @app.before_request
    def guard():
        if request.host not in allowed_hosts:
            abort(421)
        if request.path == "/login":
            return None
        cookie = request.cookies.get(COOKIE, "")
        if not cookie or not hmac.compare_digest(cookie, token):
            return Response("CUTOVER is locked. Open it with the link printed in the terminal window "
                            "(it carries a one-time access key).", status=403, mimetype="text/plain")
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin and origin not in {f"http://{h}" for h in allowed_hosts}:
                abort(403)
            if not hmac.compare_digest(request.form.get("csrf", "") or request.headers.get("X-CSRF", ""), csrf):
                abort(403)
        return None

    @app.after_request
    def headers(resp: Response):
        resp.headers.setdefault("Content-Security-Policy", app_csp)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), clipboard-read=()"
        return resp

    @app.get("/login")
    def login():
        if not hmac.compare_digest(request.args.get("t", ""), token):
            return Response("Wrong or missing access key.", status=403, mimetype="text/plain")
        resp = make_response(redirect("/"))
        resp.set_cookie(COOKIE, token, httponly=True, samesite="Strict", path="/")
        return resp

    def page(state: dict, status: int = 200) -> Response:
        html = (_asset("app.html").replace("__CSS__", app_css).replace("__JS__", app_js)
                .replace("__STATE__", safe_json(state)))
        return Response(html, status=status, mimetype="text/html")

    def state(view="scan", **kw) -> dict:
        with lock:
            items = [{"id": k, "title": v["title"], "created": v["created"], "kind": v["data"].get("kind", "scan"),
                      "summary": v["data"]["summary"], "headline": v["headline"]} for k, v in reversed(runs.items())]
            active = [{"id": k, "title": j["title"], "done": j["done"], "total": j["total"]}
                      for k, j in jobs.items() if j["status"] == "running"]
        return {"csrf": csrf, "version": __version__, "view": view, "runs": items, "jobs": active,
                "deadline": scan.DEADLINE.isoformat(), **kw}

    @app.get("/")
    def index():
        return page(state("scan", scope=request.args.get("scope", "")[:20000]))

    @app.get("/<view>")
    def views(view):
        if view not in ("discover", "inventory", "egress", "help"):
            abort(404)
        return page(state(view))

    # ------------------------------------------------------------ jobs
    def _headline(data: dict) -> str:
        s = data["summary"]
        if data.get("kind", "scan") == "inventory":
            n = sum(1 for f in data["inventory"]["findings"] if f["severity"] in ("critical", "high", "medium"))
            return f"{n} item(s) to look at"
        if data.get("kind") == "egress":
            return data["egress"]["summary"]
        if s["breaks"]:
            return f"{s['breaks']} break on 15 Mar"
        if s["renewal_trap"]:
            return f"{s['renewal_trap']} renewal trap(s)"
        return f"{s['reachable']}/{s['endpoints']} answered · {s['pq_ready_pct']}% PQ"

    def _store(data: dict, title: str) -> str:
        rid = secrets.token_urlsafe(9)
        with lock:
            runs[rid] = {"title": title[:90], "created": time.strftime("%H:%M:%S"), "data": data,
                         "share": None, "headline": _headline(data)}
            while len(runs) > MAX_RUNS:
                runs.popitem(last=False)
        return rid

    def _start(title: str, total: int, fn) -> str:
        jid = secrets.token_urlsafe(9)
        job = {"title": title, "status": "running", "done": 0, "total": total, "last": "", "run": None, "error": None,
               "cancel": threading.Event(), "started": time.time(), "log": [], "tally": {}}
        with lock:
            jobs[jid] = job

        def progress(done, total_, res=None):
            job["done"], job["total"] = done, total_
            if res:
                job["last"] = f"{res.get('target')}: {res.get('headline')}"
                job["log"] = (job["log"] + [{"g": res.get("grade", "?"), "t": res.get("target", ""),
                                             "h": res.get("headline", "")}])[-12:]
                g = res.get("grade", "?")
                job["tally"][g] = job["tally"].get(g, 0) + 1

        def runner():
            try:
                data = fn(progress, job["cancel"])
                job["run"] = _store(data, title)
                job["status"] = "done"
            except Exception as exc:  # noqa: BLE001 - surface to the UI, never crash the server
                job["status"], job["error"] = "error", f"{type(exc).__name__}: {exc}"
        threading.Thread(target=runner, daemon=True).start()
        return jid

    @app.post("/scan")
    def start_scan():
        f = request.form
        text = f.get("scope", "")[:1_000_000]
        up = request.files.get("scope_file")
        if up and up.filename:
            text += "\n" + up.read(2 * 1024 ** 2).decode("utf-8", "replace")
        if f.get("authorized") != "on":
            return page(state("scan", scope=text, error="Tick the box to confirm you own these systems or have "
                                                         "permission to test them."), 400)
        try:
            ports = [int(p) for p in re.split(r"[\s,]+", f.get("ports", "443")) if p.strip()] or [443]
            max_ep = max(1, min(int(f.get("max_endpoints") or scope.DEFAULT_MAX), 10000))
            timeout = float(f.get("timeout") or 6)
            workers = int(f.get("workers") or 8)
            eps, notes = scope.parse(text, ports=ports, max_endpoints=max_ep)
        except scope.ScopeError as exc:
            return page(state("scan", scope=text, error=str(exc)), 400)
        except ValueError:
            return page(state("scan", scope=text, error="Ports, timeout, workers and max endpoints must be numbers."), 400)
        if not eps:
            return page(state("scan", scope=text, error="Add at least one target."), 400)
        tmp = tempfile.TemporaryDirectory(prefix="cutover-")
        bundles = []
        for i, b in enumerate(request.files.getlist("ca_bundle")):
            if b and b.filename:
                p = Path(tmp.name) / f"bundle-{i}.pem"
                b.save(p)
                bundles.append(p)
        opt = scan.Options(timeout=timeout, workers=workers,
                           aia=f.get("aia") == "on", fast=f.get("fast") == "on",
                           include_local=f.get("local_roots") == "on", ca_bundles=bundles,
                           all_ips=f.get("all_ips") == "on")
        title = (f.get("title") or "").strip() or f"Scan of {len(eps)} endpoint(s)"

        def work(progress, cancel):
            try:
                return scan.run(eps, opt, progress=progress, cancel=cancel, scope_notes=notes, title=title)
            finally:
                tmp.cleanup()
        return redirect(f"/job/{_start(title, len(eps), work)}")

    @app.post("/scope/check")
    def scope_check():
        f = request.form
        text = f.get("scope", "")[:1_000_000]
        try:
            ports = [int(p) for p in re.split(r"[\s,]+", f.get("ports", "443")) if p.strip()] or [443]
            max_ep = max(1, min(int(f.get("max_endpoints") or scope.DEFAULT_MAX), 10000))
            eps, notes = scope.parse(text, ports=ports, max_endpoints=max_ep)
        except scope.ScopeError as exc:
            return jsonify({"ok": False, "error": str(exc)})
        except ValueError:
            return jsonify({"ok": False, "error": "Ports and max endpoints must be numbers."})
        starttls = sum(1 for e in eps if e.starttls)
        return jsonify({"ok": True, "count": len(eps), "starttls": starttls, "notes": notes,
                        "sample": [e.label for e in eps[:6]]})

    @app.post("/demo")
    def demo():
        from . import lab

        def work(progress, cancel):
            with lab.Lab() as L:
                eps, notes = scope.parse(L.scope_text)
                opt = scan.Options(timeout=4, demo_public=L.public_roots, ca_bundles=[L.private_bundle], lab=True,
                                   pause=0.02, include_local=False)
                return scan.run(eps, opt, progress=progress, cancel=cancel, scope_notes=notes,
                                title=L.title)
        return redirect(f"/job/{_start('Demo: built-in lab on this computer', 11, work)}")

    @app.post("/inventory")
    def start_inventory():
        f = request.form
        folders = [x.strip().strip('"') for x in f.get("folders", "").splitlines() if x.strip()][:20]
        missing = [x for x in folders if not Path(x).expanduser().exists()]
        if missing:
            return page(state("inventory", folders="\n".join(folders), error="Not found: " + ", ".join(missing)), 400)

        def work(progress, cancel):
            res = inventory.run(folders, include_trust_store=f.get("trust_store") == "on", include_code=f.get("code") == "on")
            return scan.wrap("inventory", res, "Inventory: " + (", ".join(folders) or "trust store"))
        return redirect(f"/job/{_start('Inventory', 1, work)}")

    @app.post("/egress")
    def start_egress():
        sites = [x.strip().lower() for x in re.split(r"[\s,]+", request.form.get("sites", "")) if x.strip()][:10]
        bad = [s for s in sites if not scope.HOST_RE.match(s)]
        if bad:
            return page(state("egress", error="Not a hostname: " + ", ".join(bad)), 400)

        def work(progress, cancel):
            return scan.wrap("egress", egress.check(sites or None), "Egress check from this network")
        return redirect(f"/job/{_start('Egress check', 1, work)}")

    @app.post("/discover")
    def do_discover():
        domain = request.form.get("domain", "").strip()
        up = request.files.get("crt_file")
        try:
            if up and up.filename:
                rows = json.loads(up.read(200 * 1024 ** 2) or b"[]")
            else:
                rows = discover.fetch_crtsh(domain, timeout=45)
            summary = discover.summarize(domain or "unknown", rows)
        except (ValueError, ConnectionError, json.JSONDecodeError) as exc:
            return page(state("discover", domain=domain, error=str(exc)), 400)
        for n in summary["names"]:
            n["issuers"] = n["issuers"][:4]
        return page(state("discover", domain=domain, discovery=summary, scope_text=discover.scope_text(summary)))

    @app.get("/job/<jid>")
    def job_page(jid):
        j = jobs.get(jid)
        if not j:
            abort(404)
        if j["status"] == "done":
            return redirect(f"/report/{j['run']}")
        return page(state("job", job_id=jid, job_title=j["title"]))

    @app.get("/job/<jid>/status")
    def job_status(jid):
        j = jobs.get(jid)
        if not j:
            abort(404)
        return jsonify({"status": j["status"], "done": j["done"], "total": j["total"], "last": j["last"],
                        "log": j["log"], "tally": j["tally"],
                        "error": j["error"], "run": j["run"], "elapsed": int(time.time() - j["started"])})

    @app.post("/job/<jid>/cancel")
    def job_cancel(jid):
        j = jobs.get(jid)
        if j:
            j["cancel"].set()
        return redirect(f"/job/{jid}")

    def _run(rid: str) -> dict:
        with lock:
            r = runs.get(rid)
        if not r:
            abort(404)
        return r

    def _data(r: dict, share: bool) -> dict:
        if not share or r["data"].get("kind", "scan") != "scan":
            return r["data"]
        if r["share"] is None:
            r["share"] = redact.share_safe(r["data"])
        return r["share"]

    @app.get("/report/<rid>")
    def view(rid):
        r = _run(rid)
        share = request.args.get("mode") == "share"
        data = dict(_data(r, share))
        meta = dict(data["meta"])
        q = "?mode=share" if share else ""
        meta["exports"] = [{"label": exports.FORMATS[k][0], "desc": exports.FORMATS[k][3], "href": f"/export/{rid}/{k}{q}"}
                           for k in exports.formats_for(data)]
        if data.get("kind", "scan") == "scan":
            meta["exports"].append({"label": "Share-safe view" if not share else "Full view",
                                    "desc": "Hostnames, IPs and internal CA names swapped for aliases (TLP:GREEN)."
                                    if not share else "Back to the full report (TLP:AMBER).",
                                    "href": f"/report/{rid}" + ("" if share else "?mode=share")})
        meta["home"] = "/"
        data["meta"] = meta
        html, csp = exports.render_html(data)
        resp = Response(html, mimetype="text/html")
        resp.headers["Content-Security-Policy"] = csp + "; frame-ancestors 'none'"
        return resp

    @app.get("/export/<rid>/<fmt>")
    def export(rid, fmt):
        r = _run(rid)
        data = _data(r, request.args.get("mode") == "share")
        if fmt not in exports.formats_for(data):
            abort(404)
        body, fname, mime = exports.render(data, fmt)
        resp = Response(body, mimetype=mime)
        resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
        return resp

    @app.post("/clear")
    def clear():
        with lock:
            runs.clear()
        return redirect("/")

    @app.errorhandler(413)
    def too_big(_):
        return page(state("scan", error=f"Upload is larger than {MAX_BODY // 1024 ** 2} MB."), 413)

    return app


def serve(port: int = 8770, open_browser: bool = True, host: str = "127.0.0.1") -> int:
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback:
        print("Refusing to listen on a non-loopback address. CUTOVER's web UI is for this computer only.")
        return 1
    import socket
    for candidate in range(port, port + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            if probe.connect_ex(("127.0.0.1", candidate)) != 0:
                break
    else:
        print(f"Ports {port}-{port + 19} are all busy. Pick one: cutover serve --port 9000")
        return 1
    if candidate != port:
        print(f"  Port {port} is busy (is CUTOVER already open?). Using {candidate}.")
        port = candidate
    token = secrets.token_urlsafe(32)
    app = create_app(token, port)
    url = f"http://127.0.0.1:{port}/login?t={token}"
    print(f"\n  CUTOVER {__version__} is running on this computer only.")
    print(f"  Open: {url}")
    print("  (the link carries a one-time key; press Ctrl+C to stop and wipe results)\n")
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        from waitress import serve as wserve
        wserve(app, host="127.0.0.1", port=port, threads=8, max_request_body_size=MAX_BODY)
    except ImportError:
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False, threaded=True)
    return 0
