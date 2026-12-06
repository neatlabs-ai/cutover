# Quick start

## 1. Install (Python 3.10+)

- **Windows:** unzip, then in PowerShell from that folder: `powershell -ExecutionPolicy Bypass -File .\install.ps1`. You get a **CUTOVER** desktop shortcut (web app) and `cutover-cli.bat` (command line).
- **macOS / Linux:** `./install.sh`, then use `./.venv/bin/cutover` (or `pip install .` into an environment you already use).

## 2. See it work, safely

```bash
cutover demo --open
```

Eleven throwaway TLS servers on 127.0.0.1, one per real-world situation. They get scanned, every report format is written to `cutover-reports/`, and the HTML report opens.

## 3. Write your scope

Make `scope.txt` with one target per line. Start with what you know, then let Certificate Transparency fill in what you forgot:

```bash
cutover discover example.com -o scope.txt     # review it: delete anything you don't own or that isn't live
```

Add the internal things: `10.20.0.5:443 name=intranet.corp.local`, VPN and SSO portals, `mail.example.com:25`, `ldap.corp.local:389`.

## 4. Scan

```bash
cutover scan -f scope.txt --share-safe --formats html,pdf,xlsx,cbom,letters --open
```

Or use the web app: `cutover serve`, paste the scope, tick the authorisation box, and click **Check readiness**.

Internal CA? Add `--ca-bundle corp-root.pem` so CUTOVER can check that hierarchy.

## 5. Act on it

1. **Overview** tells you the verdict and how many days are left.
2. **Endpoints** → anything **F** (breaks on 15 March) or **D** (renewal trap, broken post-quantum path, no TLS 1.3) first.
3. **CA & vendor asks** → send the letters.
4. **Plan** → put it in your tracker (the Excel export has a Status column).

## 6. Keep checking

Re-run weekly, then compare:

```bash
cutover diff cutover-reports/old.json cutover-reports/new.json
```

See [AUTOMATION.md](AUTOMATION.md) for CI and scheduled runs.

## Also useful

```bash
cutover chain fullchain.pem --host www.example.com   # check a certificate file before you install it
cutover inventory /etc/nginx /etc/ssl /etc/ssh        # configs that pin classical crypto, local roots, code using P-256
cutover egress                                        # run on each network: does post-quantum TLS get out?
```
