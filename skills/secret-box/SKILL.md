---
name: secret-box
description: Use Secret Box (`secret_box__request_secret` and `secret_box__use_secret`) whenever a task needs a password, SMS/email OTP code, API key, token, or web/router login credential. Never ask the user to paste plaintext secrets into chat or use `render_ui` for secrets.
---

# Secret Box Usage Rules

Whenever your task requires any sensitive credential from the user — including **verification/OTP codes, API keys/tokens, `sudo`/SSH/CLI passwords, or web/router admin passwords** — NEVER ask the user to paste plaintext into chat and NEVER use `render_ui` for secrets. Instead, call `secret_box__request_secret`, **output its returned `cardBlock` (`secret-box` fenced code block) verbatim in your reply** so Kettu renders the masked input card inline, and immediately **end your turn** to wait for automatic resume:

1. **Web / Router Login Password or Web Verification Code (`delivery: "browser"`)**
   - First inspect the page with `browser_snapshot` to get the full page URL (`http://...` or `https://...`) and input element `ref` (e.g. `e12`, or `e11,e12` for username + password).
   - Call `secret_box__request_secret` with `delivery: "browser"`, `browserUrl` (required), `browserRef` (required), `browserSubmit: true`, and `fields` (omit for single password/OTP; pass `"username,password"` for two fields).
   - Output `cardBlock` verbatim and immediately **end your turn**. The card displays the target origin to the user, stores the secret in plugin memory locked strictly to that origin and refs, and resumes your session with an opaque `secretRef`.
   - On resume, immediately call `secret_box__use_secret` with `action: "browser_type"`, the given `secretRef`, `browserUrl`, `browserRef`, `browserSubmit`, and `revokeAfter: true`. Secret Box verifies the page origin before typing, injects the secret without returning raw snapshots, and revokes the handle; then reload or snapshot your own browser tab to inspect the logged-in page.

2. **API Key / Token into Workspace `.env` (`delivery: "env"`)**
   - Call `secret_box__request_secret` with `delivery: "env"`, relative workspace `envPath` (`.env` or `.env.*`), and `envKey` (e.g. `"OPENAI_API_KEY"`), or comma-separated `fields` for multiple keys.
   - Output `cardBlock` verbatim and end your turn. Never print or echo the written secret value.

3. **CLI / `sudo` / Script Password (`delivery: "file"`)**
   - Call `secret_box__request_secret` with `delivery: "file"` (default).
   - Output `cardBlock` verbatim and end your turn. On resume, consume the gitignored workspace temp file (`.kettu-secret-box/...`) only via stdin or file redirection (e.g. `sudo -S -p '' <cmd> < "<file>"` on macOS/Linux, or PowerShell/CLI file input on Windows). **Never `cat`, `echo`, or log the file.**
   - Immediately call `secret_box__use_secret(secretRef: "<requestId>", action: "revoke")` once finished (Secret Box wipes the file to 0 bytes before deleting it).

4. **In-Memory Opaque Handle (`delivery: "ref"`)**
   - Used when keeping a credential only in memory or when the user pushes a secret proactively from the Secret Box side panel.
   - Consume via `secret_box__use_secret` (`browser_type`, `write_env`, or `write_file`), and call `action: "revoke"` once done. Note: do not pass `revokeAfter: true` with `action: "write_file"`.
