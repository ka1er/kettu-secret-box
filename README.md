# Secret Box

> **Current version**: `v0.1.0` (Kettu Marketplace `@chunluren/secret-box`) | **Release policy**: [RELEASING.md](./RELEASING.md) | **Changelog**: [CHANGELOG.md](./CHANGELOG.md) | **中文说明**: [README.zh-CN.md](./README.zh-CN.md)

Native masked secret input cards for Kettu — collect passwords, OTP codes, API keys, and web/router logins without pasting plaintext into chat.

## What it does

- **Inline masked input cards**: When an agent calls `secret_box__request_secret` and outputs its `secret-box` card block, Kettu renders a native masked (`••••`) form inline (Desktop and Web) and in the **Secret Box** side panel.
- **Session-isolated delivery modes**:
  1. `browser` — Locks the credential in plugin memory to the exact URL origin and element refs shown on the card, then resumes the session so `use_secret(action="browser_type")` verifies the landed origin, types into Kettu's browser, and immediately revokes the handle.
  2. `env` — Upserts keys into a non-symlink `.env` or `.env.*` file inside the current session workspace using Kettu's sandboxed `files.*` API with optimistic version locking and strict round-trip parsing checks.
  3. `file` — Writes temporary files into a gitignored `.kettu-secret-box/` directory inside the session workspace and schedules automatic cleanup via `background.schedule` (overwrites the file to 0 bytes before calling `files.delete` so zero secret bytes enter the OS Trash).
  4. `ref` — Keeps credentials strictly in plugin memory as a session-bound opaque `secretRef` handle until revoked or expired.
- **Proactive panel push & composer shortcuts**: Click the 🔒 button in the composer (`composer.action`) or open **Plugins › Secret Box** in any session to fill pending requests or send an OTP code/secret directly. A session-scoped status bar indicator (`statusbar.item`) surfaces pending requests or active temporary secrets under the composer and hides automatically when idle.
- **Zero external dependencies & zero `process.run`**: Runs purely inside Kettu's Tier 2 sandbox across macOS, Linux, and Windows with no network permissions and no shell/host module access.

## Platform notes

- **macOS / Linux / Windows**: All four modes work out of the box with no external runtimes required.
- **Mobile**: Native Kettu plugin views currently render on Desktop and Web (`app.kettu.sh`); native mobile apps fall back to plain code text.
- **Temporary files note**: Because Kettu's Tier 2 `files.write` API does not set custom POSIX `chmod` or Windows ACL flags, use `browser` or `ref` mode whenever a credential does not need to touch disk, and always revoke temp files immediately after use.

## Permissions explained

- `tools`: Registers `request_secret` and `use_secret` for all agents.
- `sessions.summary`: Identifies the active session so cards and the side panel remain strictly isolated per session.
- `sessions.control`: Resumes only the originating session with non-secret metadata (handle, workspace-relative file path, or updated key names) after you submit.
- `browser.control`: Verifies the landed target origin and types submitted credentials into Kettu's browser via `use_secret(action="browser_type")`.
- `files.read` & `files.write`: Reads and updates workspace `.env`/`.env.*` files (with symlink checks and version locking), manages gitignored `.kettu-secret-box/` temporary files, and overwrites temp files to empty content before deleting them.
- `background`: Schedules `background.wake` cleanup so expired temporary secret files are still cleared even after plugin reloads or Kettu restarts.
