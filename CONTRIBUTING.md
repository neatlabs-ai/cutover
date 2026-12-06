# Contributing

Thanks for helping people get through 15 March 2027 and the post-quantum move.

1. **Polite by default.** CUTOVER must never send anything a normal browser wouldn't, and should stay light on servers. New probe types need a clear reason.
2. **Treat server data as hostile.** Render with `textContent`, never `innerHTML`. Keep the CSP strict. Escape in every export.
3. **No real organisations in tests.** Use the built-in lab (`cutover/lab.py`), example.com and RFC 5737 ranges.
4. **Every new finding** needs a test, plain-language detail and fix text, and a row in `docs/FINDINGS.md`.
5. **Keep the verdict honest.** If something isn't known (e.g. whether private roots are exempt), say so in the finding.

Dev setup:

```bash
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
cutover demo --open
```

The lab needs OpenSSL 3.5+ in your Python for the post-quantum server tests; they're skipped otherwise.

**Updating the Chrome Root Store:** replace `cutover/data/chrome_root_store.pem` and `.json` from Chromium's `net/data/ssl/chrome_root_store/` (`root_store.certs` and `version_major` in `root_store.textproto`), then run the tests.
