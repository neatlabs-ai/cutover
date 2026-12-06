# Automation: CI, schedules, diffs

## Exit codes

- `cutover scan … --fail-on high` exits **2** if any finding is high or critical (`critical`, `medium` and `low` also work).
- `cutover diff old.json new.json` exits **2** if an endpoint gained a high or critical finding.
- `cutover chain file.pem` exits **2** if the chain breaks on 15 March. Put it in your certificate deployment pipeline so a P-256 chain never ships.

## Weekly re-check (Linux cron)

```cron
17 6 * * 1  cd /opt/cutover && ./.venv/bin/cutover scan -f scope.txt -o reports/$(date +\%F) --formats json,html -q --yes
```

## Weekly re-check (Windows Task Scheduler)

Action: `C:\Tools\cutover\cutover-cli.bat`
Arguments: `scan -f C:\Tools\cutover\scope.txt -o C:\Tools\cutover\reports --formats json,html -q --yes`

## GitHub Actions (for public endpoints)

```yaml
- run: pip install git+https://github.com/neatlabs-ai/cutover
- run: cutover scan -f scope.txt --fail-on high --formats json,md -o cutover-out -q --yes
- uses: actions/upload-artifact@v4
  if: always()
  with: {name: cutover, path: cutover-out}
```

Scan from where your users are: hosted runners only see public endpoints.

## Comparing runs

```bash
cutover diff reports/2026-12-07/*.json reports/2026-12-14/*.json
```

The diff shows grade changes, findings that appeared or went away, and whether the certificate was replaced. That's how you catch a renewal that quietly landed back on a P-256 chain.
