"""Find the hostnames you forgot about, from public Certificate Transparency logs (crt.sh).

Only the domain you type is sent to crt.sh. Nothing is scanned at this step: you get a list of
names to review, and you decide what goes into your scope file. If crt.sh is slow or blocked,
open https://crt.sh/?q=%25.example.com&output=json in a browser, save the file, and pass it with
--from-file."""
from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone

from . import DEADLINE

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def fetch_crtsh(domain: str, timeout: float = 60.0, include_expired: bool = False) -> list[dict]:
    domain = domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        raise ValueError(f"{domain!r} doesn't look like a registered domain (e.g. example.com)")
    q = urllib.parse.quote(f"%.{domain}")
    url = f"https://crt.sh/?q={q}&output=json" + ("" if include_expired else "&exclude=expired")
    req = urllib.request.Request(url, headers={"User-Agent": "cutover-discover/0.1 (+github.com/neatlabs-ai/cutover)"})
    last = None
    for _ in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https host
                body = resp.read(200 * 1024 * 1024)
            return json.loads(body or b"[]")
        except Exception as exc:  # noqa: BLE001 - crt.sh is often busy; retry
            last = exc
    raise ConnectionError(f"crt.sh didn't answer ({type(last).__name__}). Try again later, or use --from-file.")


def summarize(domain: str, rows: list[dict]) -> dict:
    domain = domain.lower().rstrip(".")
    now = datetime.now(timezone.utc)
    names: dict[str, dict] = {}
    issuers: Counter = Counter()
    for row in rows:
        try:
            na = datetime.fromisoformat(str(row.get("not_after", "")).replace("Z", "")).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        if na < now:
            continue
        iss = row.get("issuer_name", "")
        m = re.search(r"CN=([^,]+)", iss)
        iss_cn = m.group(1).strip() if m else iss[:80]
        issuers[iss_cn] += 1
        for n in str(row.get("name_value", "")).lower().split("\n"):
            n = n.strip().rstrip(".")
            if not n or "@" in n or not (n == domain or n.endswith("." + domain)):
                continue
            wildcard = n.startswith("*.")
            host = n[2:] if wildcard else n
            d = names.setdefault(host, {"name": host, "wildcard": False, "issuers": set(), "past_deadline": False,
                                        "latest_expiry": na})
            d["wildcard"] |= wildcard
            d["issuers"].add(iss_cn)
            d["past_deadline"] |= na >= DEADLINE
            d["latest_expiry"] = max(d["latest_expiry"], na)
    out = sorted(names.values(), key=lambda d: d["name"])
    for d in out:
        d["issuers"] = sorted(d["issuers"])
        d["latest_expiry"] = d["latest_expiry"].date().isoformat()
    return {"domain": domain, "names": out, "issuers": issuers.most_common(), "certificates": len(rows)}


def scope_text(summary: dict) -> str:
    lines = [f"# Hostnames for {summary['domain']} from Certificate Transparency (crt.sh), "
             f"{datetime.now(timezone.utc).date().isoformat()}",
             "# Review before scanning: remove anything you don't own or that isn't live.",
             "# Wildcard-only names are listed as the base name; add the real hosts behind them."]
    for d in summary["names"]:
        note = "wildcard" if d["wildcard"] else ""
        note += ("; " if note else "") + "issuers: " + ", ".join(d["issuers"][:3])
        lines.append(f"{d['name']:<50} # {note}")
    return "\n".join(lines) + "\n"
