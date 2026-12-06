## What this changes

## Checklist
- [ ] `pytest` passes
- [ ] No real hostnames, IPs or certificates of real organisations in tests (use the built-in lab, example.com and RFC 5737 ranges)
- [ ] Scanning stays polite: no new probe types without a clear reason; nothing a normal browser wouldn't send
- [ ] Server- or file-derived text is rendered with `textContent` / escaped in every export
- [ ] New findings: test + plain-language detail and fix + entry in docs/FINDINGS.md
