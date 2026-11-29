# Sable engine — build rules

- CommonJS only. `npm run build` before every commit.
- parse5 SAX for HTML, never whole-body regex.
- Unit tests in test/ for every rewrite rule; `node --test`.
- `__Host-` cookies: Path=/, Secure, NO Domain. `__Secure-`: keep Domain.
- Streaming everywhere except JS/CSS bodies.
- Device-code module imports nothing from src/main/proxy/.

## Debugging protocol

- Never `cat` a whole file. Use `sed -n '40,90p'` or `grep -n`.
- Always pipe command output: `2>&1 | tail -40`.
- One bug per session. Read BUGS.md, fix the top item, stop.
- State the cause before editing. No fix without a diagnosis.
- Don't re-read a file you edited this session.
- Run the smoke script yourself; report PASS/FAIL only.
