// @ts-check
/// <reference types="@kettuai/plugin-api" />

// Secret Box: native masked secret input cards for Kettu (pure Tier 2 sandbox — zero host modules,
// zero shell commands, zero external runtime dependencies).
// Security boundaries:
// - Submitted secret values are never written to plugin `storage`, logs, or `sessions.send`.
// - Every tool call, card view, and panel action is strictly scoped to its owning Kettu session.
// - `delivery: "browser"` handles are locked to their user-approved URL origin and element refs
//   and cannot be redirected to another site or diverted to disk.
// - `.env` writes use Kettu's sandboxed `files.*` API, refuse symlinks, reject duplicate keys or
//   multiline files, verify pure-JS round-trip parsing, and use optimistic `version` locking.
// - Temp files live inside gitignored `.kettu-secret-box/` in the session workspace; cleanup ALWAYS
//   overwrites with empty content BEFORE calling `files.delete` so zero secret bytes enter Trash,
//   and `background.schedule` guarantees cleanup survives plugin reloads and Kettu restarts.

/** @typedef {'file' | 'browser' | 'env' | 'ref'} DeliveryMode */
/** @typedef {'pending' | 'submitted' | 'cancelled' | 'revoked' | 'expired'} RequestStatus */

/**
 * @typedef {object} SecretRequestMeta
 * @property {string} id
 * @property {string} sessionId
 * @property {string} label
 * @property {string} reason
 * @property {DeliveryMode} delivery
 * @property {string[]} fields
 * @property {string} [browserUrl]
 * @property {string} [browserOrigin]
 * @property {string[]} browserRefs
 * @property {string} [browserElement]
 * @property {boolean} browserSubmit
 * @property {string} [envPath]
 * @property {string} [envKey]
 * @property {string} [placeholder]
 * @property {number} ttlMinutes
 * @property {RequestStatus} status
 * @property {number} createdAt
 * @property {number} [submittedAt]
 * @property {number} [expiresAt]
 * @property {string} [secretRef]
 * @property {Record<string, string>} [filePaths]
 * @property {boolean} [cleanupFailed]
 * @property {string} [resultSummary]
 */

const STORAGE_KEY = 'requests_v1'
const BG_SWEEP_NAME = 'sweep-expired'
const TEMP_DIR_NAME = '.kettu-secret-box'
const COMPOSER_SLOT_ID = 'composer-secret-box'
const STATUSBAR_SLOT_ID = 'statusbar-secret-box'
const MAX_HISTORY_FINALIZED = 40
const DEFAULT_TTL_MINUTES = 15
const MAX_TTL_MINUTES = 1440
const MAX_FIELDS = 10
const BROWSER_REF_RE = /^e\d+$/
const FIELD_KEY_RE = /^[A-Za-z0-9_.-]{1,64}$/
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/
const ENV_BASENAME_RE = /^\.env(?:\.[A-Za-z0-9._-]+)?$/
const MULTI_FIELD_PLAIN_NAMES = new Set([
  'username',
  'user',
  'account',
  'login',
  'email',
  'host',
  'url',
  'port',
])

/**
 * In-memory ephemeral vault keyed by `secretRef`. Never persisted to storage or disk.
 * @type {Map<string, { requestId: string, sessionId: string, values: Record<string, string>, expiresAt: number }>}
 */
const secretVault = new Map()

/**
 * Active in-process TTL timers keyed by requestId (backed up by `background.schedule`).
 * @type {Map<string, number>}
 */
const expiryTimers = new Map()

// ---- Locale helpers ------------------------------------------------------------------------------

/**
 * @param {string | undefined} locale
 * @returns {boolean}
 */
function isZh(locale) {
  return typeof locale === 'string' && locale.toLowerCase().startsWith('zh')
}

/**
 * @param {string | undefined} locale
 * @param {string} zh
 * @param {string} en
 */
function t(locale, zh, en) {
  return isZh(locale) ? zh : en
}

// ---- Validation, scrubbing & safe error helpers --------------------------------------------------

/**
 * Replaces every secret value (including single-character values) before any truncation.
 * @param {string} text
 * @param {Iterable<string>} secrets
 * @returns {string}
 */
function scrubSecrets(text, secrets) {
  let out = String(text ?? '')
  const sorted = [...new Set([...secrets].filter((s) => typeof s === 'string' && s.length > 0))].sort(
    (a, b) => b.length - a.length,
  )
  for (const secret of sorted) {
    out = out.split(secret).join('[REDACTED]')
  }
  return out
}

/**
 * Pure-ECMAScript http/https URL & origin parser (Kettu Tier 2 sandbox has no global `URL`).
 * Refuses embedded credentials (`user:pass@host`) and malformed hosts/ports.
 * @param {string | undefined} raw
 * @returns {{ url: string, origin: string }}
 */
function parseAuthorizedBrowserUrl(raw) {
  const trimmed = String(raw || '').trim()
  if (!trimmed || trimmed.length > 2000 || /[\s\0]/.test(trimmed)) {
    throw new Error('browserUrl is required and must be an http:// or https:// URL.')
  }
  const m = trimmed.match(/^(https?):\/\/([^/?#]+)(\/[^#]*)?(?:#.*)?$/i)
  if (!m) {
    throw new Error('browserUrl must be a valid http:// or https:// URL.')
  }
  const proto = m[1].toLowerCase()
  const authority = m[2]
  const pathAndQuery = m[3] || '/'
  if (authority.includes('@')) {
    throw new Error('browserUrl must not embed credentials.')
  }
  let host
  let port = ''
  if (authority.startsWith('[')) {
    const ipv6 = authority.match(/^(\[[0-9a-fA-F:]+\])(?::(\d+))?$/)
    if (!ipv6) throw new Error('browserUrl has an invalid IPv6 host.')
    host = ipv6[1].toLowerCase()
    port = ipv6[2] || ''
  } else {
    const hp = authority.match(/^([A-Za-z0-9.-]+)(?::(\d+))?$/)
    if (!hp || !hp[1] || hp[1].startsWith('.') || hp[1].endsWith('.') || hp[1].includes('..')) {
      throw new Error('browserUrl has an invalid hostname.')
    }
    host = hp[1].toLowerCase()
    port = hp[2] || ''
  }
  if (port) {
    const portNum = Number(port)
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      throw new Error('browserUrl has an invalid port.')
    }
  }
  const isDefaultPort = (proto === 'http' && port === '80') || (proto === 'https' && port === '443')
  const normalizedPort = port && !isDefaultPort ? `:${port}` : ''
  const origin = `${proto}://${host}${normalizedPort}`
  return { url: `${origin}${pathAndQuery}`, origin }
}

/**
 * Validates that `envPath` is a relative `.env` or `.env.*` path inside the session workspace.
 * Normalizes path separators to POSIX `/` as required by Kettu's `files.*` API.
 * @param {string | undefined} raw
 * @returns {string}
 */
function validateEnvPath(raw) {
  const trimmed = String(raw || '').trim()
  if (!trimmed || trimmed.length > 500) {
    throw new Error('envPath is required (e.g. ".env" or "server/.env.local").')
  }
  if (trimmed.includes('\0')) throw new Error('envPath must not contain NUL bytes.')
  if (/^(?:[\\/]|[A-Za-z]:)/.test(trimmed)) {
    throw new Error('envPath must be a relative path inside the session workspace.')
  }
  const parts = trimmed.split(/[\\/]+/).filter((p) => p !== '' && p !== '.')
  if (parts.length === 0 || parts.some((p) => p === '..')) {
    throw new Error('envPath must stay inside the session workspace (no ".." segments).')
  }
  const base = parts[parts.length - 1]
  if (!ENV_BASENAME_RE.test(base)) {
    throw new Error('envPath target filename must be ".env" or ".env.<suffix>".')
  }
  return parts.join('/')
}

/**
 * Parses a comma-separated field list.
 * @param {string | undefined} raw
 * @returns {string[]}
 */
function parseFields(raw) {
  if (!raw || !raw.trim()) return ['secret']
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  if (items.length === 0 || items.length > MAX_FIELDS) {
    throw new Error(`fields must contain 1 to ${MAX_FIELDS} comma-separated names.`)
  }
  const seen = new Set()
  for (const item of items) {
    if (!FIELD_KEY_RE.test(item)) {
      throw new Error(`Invalid field name "${item}". Use letters, digits, "_", "-" or ".".`)
    }
    if (seen.has(item)) throw new Error(`Duplicate field name "${item}".`)
    seen.add(item)
  }
  return items
}

/**
 * Parses comma-separated browser element refs.
 * @param {string | undefined} raw
 * @returns {string[]}
 */
function parseBrowserRefs(raw) {
  if (!raw || !raw.trim()) return []
  const refs = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  for (const ref of refs) {
    if (!BROWSER_REF_RE.test(ref)) {
      throw new Error(`Invalid browserRef "${ref}". Expected refs like "e12" from browser_snapshot.`)
    }
  }
  return refs
}

/**
 * Builds the `env` key map from submitted values and request metadata.
 * @param {Record<string, string>} values
 * @param {string[]} fields
 * @param {string | undefined} envKey
 * @returns {Record<string, string>}
 */
function buildEnvEntries(values, fields, envKey) {
  /** @type {Record<string, string>} */
  const entries = {}
  if (fields.length === 1) {
    const k = (envKey || fields[0]).trim()
    if (!ENV_KEY_RE.test(k)) {
      throw new Error(`Invalid envKey "${k}". Use letters, digits and "_", not starting with a digit.`)
    }
    entries[k] = values[fields[0]]
    return entries
  }
  for (const f of fields) {
    if (!ENV_KEY_RE.test(f)) {
      throw new Error(`Invalid env key "${f}" in fields. Use valid environment variable names.`)
    }
    entries[f] = values[f]
  }
  return entries
}

/**
 * Maps internal file error codes to safe, non-leaking user messages.
 * @param {string} code
 * @param {string | undefined} locale
 */
function formatFileError(code, locale) {
  /** @type {Record<string, [string, string]>} */
  const table = {
    ENV_SYMLINK_REJECTED: [
      '目标 .env 是符号链接或非普通文件，已拒绝写入。',
      'Target .env is a symlink or non-regular file and was rejected.',
    ],
    ENV_DUPLICATE_KEY: [
      '目标 .env 中存在重复同名键，为防写坏配置已中止，请先清理重复项。',
      'Target .env contains duplicate entries for this key; clean duplicates before updating.',
    ],
    ENV_MULTILINE_UNSUPPORTED: [
      '目标 .env 包含多行引号值或无法安全解析的行，为防误改已中止写入。',
      'Target .env contains multiline quoted values and cannot be updated automatically.',
    ],
    ENV_UNSAFE_VALUE: [
      '密钥包含换行或同时含单双引号，无法安全往返写入 .env；请改用临时文件模式。',
      'Secret contains newlines or both single and double quotes; use file delivery instead of .env.',
    ],
    ENV_ROUNDTRIP_MISMATCH: [
      '写入前往返校验未通过，为防写坏配置已取消落盘。',
      'Round-trip .env verification failed; aborted before writing.',
    ],
    ENV_CONCURRENT_MODIFICATION: [
      '写入期间目标 .env 已被外部修改，请重试提交。',
      'Target .env changed while updating; please retry.',
    ],
    ENV_WRITE_FAILED: [
      '写入工作区 .env 文件失败，请检查工作区权限。',
      'Failed to write workspace .env file.',
    ],
    TEMP_WRITE_FAILED: [
      '写入临时密钥文件失败，已清理残留文件。',
      'Failed to write temporary secret file; cleaned up partial files.',
    ],
    SHRED_FAILED: [
      '临时密钥文件清空或删除失败，记录已保留以便重试销毁。',
      'Failed to wipe or delete temporary secret file; kept record active so you can retry.',
    ],
  }
  const pair = table[code]
  if (pair) return t(locale, pair[0], pair[1])
  return t(locale, `文件操作失败（${code}）`, `File operation failed (${code}).`)
}

// ---- Pure-JS `.env` formatting & round-trip verification -----------------------------------------

/**
 * Formats one `.env` value without backslash-escape ambiguity (compatible with Node `util.parseEnv`
 * and `dotenv`). Refuses newlines, NUL bytes, or values containing both single and double quotes.
 * @param {string} val
 * @param {string | undefined} locale
 * @returns {string}
 */
function formatEnvValue(val, locale) {
  const s = String(val)
  if (/[\r\n\0]/.test(s)) throw new Error(formatFileError('ENV_UNSAFE_VALUE', locale))
  if (/^[A-Za-z0-9_.:/@+-]+$/.test(s)) return s
  if (!s.includes("'")) return `'${s}'`
  if (!s.includes('"')) return `"${s}"`
  throw new Error(formatFileError('ENV_UNSAFE_VALUE', locale))
}

/**
 * Checks whether existing `.env` lines contain multiline quoted entries or unparseable lines.
 * @param {string[]} lines
 * @returns {boolean}
 */
function hasMultilineOrUnparseableLines(lines) {
  for (const line of lines) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const eq = line.indexOf('=')
    if (eq === -1) return true
    const val = line.slice(eq + 1).trim()
    if (val.startsWith('"') && (val.length < 2 || !val.endsWith('"'))) return true
    if (val.startsWith("'") && (val.length < 2 || !val.endsWith("'"))) return true
    if (val.startsWith('`') && (val.length < 2 || !val.endsWith('`'))) return true
  }
  return false
}

/**
 * Pure-JS strict `.env` parser matching `util.parseEnv` / `dotenv` single-line quoting semantics
 * used to verify round-trip fidelity before writing.
 * @param {string} text
 * @returns {Record<string, string>}
 */
function parseEnvStrict(text) {
  /** @type {Record<string, string>} */
  const out = {}
  const lines = text.split(/\r?\n/)
  for (const line of lines) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#')) continue
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/)
    if (!m) continue
    const key = m[1]
    const rawVal = m[2].trim()
    if (rawVal.startsWith("'") && rawVal.endsWith("'") && rawVal.length >= 2) {
      out[key] = rawVal.slice(1, -1)
    } else if (rawVal.startsWith('"') && rawVal.endsWith('"') && rawVal.length >= 2) {
      out[key] = rawVal.slice(1, -1)
    } else {
      const hashIdx = rawVal.search(/\s+#/)
      out[key] = (hashIdx === -1 ? rawVal : rawVal.slice(0, hashIdx)).trim()
    }
  }
  return out
}

// ---- Sandboxed Kettu `files.*` operations --------------------------------------------------------

/**
 * Upserts entries into a non-symlink `.env`/`.env.*` file inside the session workspace
 * using Kettu's native `files.*` API (optimistic `version` concurrency, pure-JS round-trip check).
 * @param {string} sessionId
 * @param {string} envPath
 * @param {Record<string, string>} entries
 * @param {string | undefined} [locale]
 * @returns {Promise<{ path: string, keys: string[] }>}
 */
async function upsertWorkspaceEnv(sessionId, envPath, entries, locale) {
  const safePath = validateEnvPath(envPath)
  let st = null
  try {
    st = await kettu.call('files.stat', { session: sessionId, path: safePath })
  } catch {
    throw new Error(formatFileError('ENV_WRITE_FAILED', locale))
  }
  if (st && (st.link || st.kind !== 'file')) {
    throw new Error(formatFileError('ENV_SYMLINK_REJECTED', locale))
  }

  let existing = ''
  let version
  if (st) {
    try {
      const readRes = await kettu.call('files.read', { session: sessionId, path: safePath })
      if (readRes.nextOffset != null) {
        throw new Error(formatFileError('ENV_MULTILINE_UNSUPPORTED', locale))
      }
      existing = readRes.text || ''
      version = readRes.version
    } catch (err) {
      if (err instanceof Error && err.message === formatFileError('ENV_MULTILINE_UNSUPPORTED', locale)) {
        throw err
      }
      throw new Error(formatFileError('ENV_WRITE_FAILED', locale))
    }
  }

  const lines = existing ? existing.split(/\r?\n/) : []
  if (hasMultilineOrUnparseableLines(lines)) {
    throw new Error(formatFileError('ENV_MULTILINE_UNSUPPORTED', locale))
  }

  const entryKeys = Object.keys(entries)
  /** @type {Map<string, number>} */
  const seenCounts = new Map()
  for (const line of lines) {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/)
    if (m && Object.prototype.hasOwnProperty.call(entries, m[1])) {
      seenCounts.set(m[1], (seenCounts.get(m[1]) || 0) + 1)
    }
  }
  for (const count of seenCounts.values()) {
    if (count > 1) throw new Error(formatFileError('ENV_DUPLICATE_KEY', locale))
  }

  const remaining = new Set(entryKeys)
  const updated = lines.map((line) => {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/)
    if (m && remaining.has(m[1])) {
      const k = m[1]
      remaining.delete(k)
      const prefix = /^\s*export\s+/.test(line) ? 'export ' : ''
      return `${prefix}${k}=${formatEnvValue(entries[k], locale)}`
    }
    return line
  })
  while (updated.length > 0 && updated[updated.length - 1] === '') updated.pop()
  for (const k of remaining) {
    updated.push(`${k}=${formatEnvValue(entries[k], locale)}`)
  }
  const out = `${updated.join('\n')}\n`

  const parsed = parseEnvStrict(out)
  for (const k of entryKeys) {
    if (parsed[k] !== String(entries[k])) {
      throw new Error(formatFileError('ENV_ROUNDTRIP_MISMATCH', locale))
    }
  }

  try {
    await kettu.call('files.write', {
      session: sessionId,
      path: safePath,
      text: out,
      mode: st ? 'replace' : 'create',
      ...(version ? { version } : {}),
    })
  } catch (err) {
    const msg = err instanceof Error ? err.message : ''
    const code = /version|changed|exists/i.test(msg) ? 'ENV_CONCURRENT_MODIFICATION' : 'ENV_WRITE_FAILED'
    throw new Error(formatFileError(code, locale))
  }

  return { path: safePath, keys: entryKeys }
}

/**
 * Overwrites a workspace temp secret file with empty content FIRST, then deletes it via
 * `files.delete` so zero secret bytes ever reach the OS Trash.
 * @param {string} sessionId
 * @param {string} relPath
 * @param {string | undefined} [locale]
 */
async function wipeWorkspaceTempFile(sessionId, relPath, locale) {
  let st = null
  try {
    st = await kettu.call('files.stat', { session: sessionId, path: relPath })
  } catch {
    throw new Error(formatFileError('SHRED_FAILED', locale))
  }
  if (!st) return
  if (st.link || st.kind !== 'file') {
    throw new Error(formatFileError('SHRED_FAILED', locale))
  }
  try {
    await kettu.call('files.write', {
      session: sessionId,
      path: relPath,
      text: '',
      mode: 'replace',
    })
    await kettu.call('files.delete', { session: sessionId, path: relPath })
  } catch {
    throw new Error(formatFileError('SHRED_FAILED', locale))
  }
}

/**
 * Writes temporary secret file(s) inside gitignored `.kettu-secret-box/` in the session workspace.
 * On any mid-flight failure, wipes and deletes every file created in this batch.
 * @param {string} sessionId
 * @param {string} requestId
 * @param {Record<string, string>} entries
 * @param {string | undefined} [locale]
 * @returns {Promise<Record<string, string>>}
 */
async function writeWorkspaceTempSecrets(sessionId, requestId, entries, locale) {
  /** @type {Record<string, string>} */
  const paths = {}
  /** @type {string[]} */
  const created = []
  try {
    const gitignorePath = `${TEMP_DIR_NAME}/.gitignore`
    const giStat = await kettu.call('files.stat', { session: sessionId, path: gitignorePath })
    if (!giStat) {
      await kettu.call('files.write', {
        session: sessionId,
        path: gitignorePath,
        text: '# Temporary secrets managed by Secret Box — never commit\n*\n',
        mode: 'create',
      })
    }

    for (const [key, val] of Object.entries(entries)) {
      const safeKey = String(key).replace(/[^A-Za-z0-9_.-]/g, '_')
      const relPath = `${TEMP_DIR_NAME}/${requestId}_${safeKey}.secret`
      await kettu.call('files.write', {
        session: sessionId,
        path: relPath,
        text: String(val),
        mode: 'create',
      })
      created.push(relPath)
      paths[key] = relPath
    }
    return paths
  } catch {
    for (const p of created) {
      try {
        await wipeWorkspaceTempFile(sessionId, p, locale)
      } catch {
        // Best-effort rollback of already-written partial batch files
      }
    }
    throw new Error(formatFileError('TEMP_WRITE_FAILED', locale))
  }
}

// ---- Storage, vault & lifecycle helpers ----------------------------------------------------------

/** @param {SecretRequestMeta} req */
function isRetainedActive(req) {
  if (req.status === 'pending') return true
  if (req.status !== 'submitted') return false
  const hasVault = Boolean(req.secretRef && secretVault.has(req.secretRef))
  const hasFiles = Boolean(req.filePaths && Object.keys(req.filePaths).length > 0)
  return hasVault || hasFiles
}

/** @returns {Promise<SecretRequestMeta[]>} */
async function loadRequests() {
  const raw = await kettu.call('storage.get', STORAGE_KEY)
  return Array.isArray(raw) ? /** @type {SecretRequestMeta[]} */ (raw) : []
}

/**
 * Persists requests while NEVER dropping pending requests or active un-shredded secrets.
 * @param {SecretRequestMeta[]} list
 */
async function saveRequests(list) {
  /** @type {SecretRequestMeta[]} */
  const kept = []
  let finalizedCount = 0
  for (const req of list) {
    if (isRetainedActive(req)) {
      kept.push(req)
    } else if (finalizedCount < MAX_HISTORY_FINALIZED) {
      kept.push(req)
      finalizedCount++
    }
  }
  await kettu.call('storage.set', STORAGE_KEY, kept)
}

/**
 * Schedules (or cancels) a persistent `background.schedule` wake for the earliest active expiry
 * so temporary files are still cleaned up after plugin reloads or Kettu restarts.
 * @param {SecretRequestMeta[]} list
 */
async function syncBackgroundSweep(list) {
  let earliest = Infinity
  for (const req of list) {
    if (req.status === 'submitted' && req.expiresAt && isRetainedActive(req)) {
      if (req.expiresAt < earliest) earliest = req.expiresAt
    }
  }
  try {
    if (!Number.isFinite(earliest)) {
      await kettu.call('background.cancel', BG_SWEEP_NAME)
    } else {
      const targetAt = Math.max(Date.now() + 65_000, earliest)
      await kettu.call('background.schedule', BG_SWEEP_NAME, { at: targetAt })
    }
  } catch {
    // Do not fail user flow if background scheduler is unavailable in an environment.
  }
}

/**
 * Schedules an in-process timer for immediate cleanup while the script stays loaded.
 * @param {string} requestId
 * @param {number} delayMs
 */
function scheduleInProcessExpiry(requestId, delayMs) {
  const prev = expiryTimers.get(requestId)
  if (prev !== undefined) clearTimeout(prev)
  const bounded = Math.max(1000, Math.min(delayMs, 24 * 60 * 60 * 1000))
  const id = setTimeout(() => {
    expiryTimers.delete(requestId)
    void sweepExpired()
  }, bounded)
  expiryTimers.set(requestId, id)
}

/**
 * Wipes a request's in-memory secret and empties+deletes any temp files.
 * Never swallows cleanup failures: keeps remaining `filePaths` intact and throws.
 * @param {SecretRequestMeta} req
 * @param {'revoked' | 'expired'} nextStatus
 * @param {string | undefined} [locale]
 */
async function wipeRequestSecret(req, nextStatus, locale) {
  const timer = expiryTimers.get(req.id)
  if (timer !== undefined) {
    clearTimeout(timer)
    expiryTimers.delete(req.id)
  }
  if (req.secretRef) {
    secretVault.delete(req.secretRef)
  }
  const entries = req.filePaths ? Object.entries(req.filePaths) : []
  if (entries.length > 0) {
    /** @type {Record<string, string>} */
    const remaining = {}
    let failedErr = null
    for (const [k, relPath] of entries) {
      try {
        await wipeWorkspaceTempFile(req.sessionId, relPath, locale)
      } catch (err) {
        remaining[k] = relPath
        failedErr = err
      }
    }
    if (Object.keys(remaining).length > 0) {
      req.filePaths = remaining
      req.cleanupFailed = true
      throw failedErr || new Error(formatFileError('SHRED_FAILED', locale))
    }
    req.filePaths = undefined
    req.cleanupFailed = undefined
  }
  if (req.status === 'submitted') {
    req.status = nextStatus
  }
}

/**
 * Sweeps any submitted secrets past their TTL; keeps failed cleanups active for retry.
 * @param {boolean} [forceResync] Always recalculate next background wake (required on `background.wake`).
 */
async function sweepExpired(forceResync = false) {
  const list = await loadRequests()
  const now = Date.now()
  let changed = false
  /** @type {Set<string>} */
  const affectedSessions = new Set()
  for (const req of list) {
    if (req.status === 'submitted' && req.expiresAt && req.expiresAt <= now && isRetainedActive(req)) {
      try {
        await wipeRequestSecret(req, 'expired')
        changed = true
        affectedSessions.add(req.sessionId)
      } catch {
        changed = true
        affectedSessions.add(req.sessionId)
      }
    }
  }
  for (const [ref, entry] of secretVault.entries()) {
    if (entry.expiresAt <= now) {
      secretVault.delete(ref)
      affectedSessions.add(entry.sessionId)
    }
  }
  if (changed) {
    await saveRequests(list)
    await syncBackgroundSweep(list)
    await kettu.call('views.refresh')
    await syncStatusbarForSessions(list, affectedSessions)
  } else {
    if (affectedSessions.size > 0) {
      await syncStatusbarForSessions(list, affectedSessions)
    }
    if (forceResync) {
      await syncBackgroundSweep(list)
    }
  }
  return list
}

/**
 * Shared in-memory vault registration for `browser` and `ref` deliveries.
 * @param {SecretRequestMeta} req
 * @param {Record<string, string>} values
 * @returns {Promise<{ secretRef: string, expiresAt: number }>}
 */
async function storeInVault(req, values) {
  const now = Date.now()
  const expiresAt = now + req.ttlMinutes * 60 * 1000
  const refHex = await kettu.call('random.bytes', 12)
  const secretRef = `sec_${refHex}`
  secretVault.set(secretRef, {
    requestId: req.id,
    sessionId: req.sessionId,
    values: { ...values },
    expiresAt,
  })
  req.status = 'submitted'
  req.submittedAt = now
  req.expiresAt = expiresAt
  req.secretRef = secretRef
  scheduleInProcessExpiry(req.id, req.ttlMinutes * 60 * 1000)
  return { secretRef, expiresAt }
}

/**
 * Extracts exact requestId from a `code.fence` (`secret-box`) block. Never falls back globally.
 * @param {import('@kettuai/plugin-api').ViewSubject | undefined} subject
 * @returns {string | null}
 */
function requestIdFromSubject(subject) {
  const codeText = subject?.code?.text
  if (typeof codeText !== 'string') return null
  const match = codeText.trim().match(/^req_[a-f0-9]{16}$/)
  return match ? match[0] : null
}

/**
 * Extracts the active tab URL from `browser_tabs(list)` text or `browser_navigate` text.
 * @param {string} text
 * @returns {string | null}
 */
function extractUrlFromBrowserText(text) {
  const s = String(text || '')
  const currentTab = s.match(/^\s*-\s*\d+\s*:\s*\(current\)[^\r\n]*?(https?:\/\/\S+)/m)
  if (currentTab) return currentTab[1]
  const opened = s.match(/Opened\s+(https?:\/\/[^\s,]+)/)
  if (opened) return opened[1]
  const pageLine = s.match(/-\s*Page:[^\r\n]*?\((https?:\/\/[^)\s]+)\)/)
  if (pageLine) return pageLine[1]
  return null
}

/**
 * Verifies the plugin's browser tab is on `authorizedOrigin` before typing a single character.
 * Navigates to `targetUrl` if no tab is open or the current tab is on a different origin,
 * and refuses to type if the landed origin cannot be verified or does not match.
 * @param {string} sessionId
 * @param {string} targetUrl
 * @param {string} authorizedOrigin
 */
async function ensureBrowserOnAuthorizedOrigin(sessionId, targetUrl, authorizedOrigin) {
  let currentOrigin = null
  try {
    const listRes = await kettu.call('tools.call', 'browser_tabs', { action: 'list' }, { session: sessionId })
    if (!listRes.failed) {
      const currentUrl = extractUrlFromBrowserText(listRes.text || '')
      if (currentUrl) {
        try {
          currentOrigin = parseAuthorizedBrowserUrl(currentUrl).origin
        } catch {
          currentOrigin = null
        }
      }
    }
  } catch {
    throw new Error('BROWSER_TABS_FAILED: failed to inspect browser tabs before typing.')
  }

  if (currentOrigin === authorizedOrigin) {
    let snapRes
    try {
      snapRes = await kettu.call('tools.call', 'browser_snapshot', {}, { session: sessionId })
    } catch {
      throw new Error('BROWSER_SNAPSHOT_FAILED: failed to verify the current page snapshot.')
    }
    if (snapRes.failed) {
      throw new Error('BROWSER_SNAPSHOT_FAILED: failed to verify the current page snapshot.')
    }
    const snapUrl = extractUrlFromBrowserText(snapRes.text || '')
    if (snapUrl) {
      let snapOrigin = null
      try {
        snapOrigin = parseAuthorizedBrowserUrl(snapUrl).origin
      } catch {
        snapOrigin = null
      }
      if (!snapOrigin || snapOrigin !== authorizedOrigin) {
        throw new Error('BROWSER_ORIGIN_MISMATCH: current page origin no longer matches authorized origin.')
      }
    }
    return
  }

  let navRes
  try {
    navRes = await kettu.call(
      'tools.call',
      'browser_navigate',
      { url: targetUrl, keep_open: true },
      { session: sessionId },
    )
  } catch {
    throw new Error('BROWSER_NAVIGATE_FAILED: failed to open the authorized target page.')
  }
  if (navRes.failed) {
    throw new Error('BROWSER_NAVIGATE_FAILED: failed to open the authorized target page.')
  }
  const landedUrl = extractUrlFromBrowserText(navRes.text || '')
  let landedOrigin = null
  if (landedUrl) {
    try {
      landedOrigin = parseAuthorizedBrowserUrl(landedUrl).origin
    } catch {
      landedOrigin = null
    }
  }
  if (!landedOrigin) {
    throw new Error('BROWSER_ORIGIN_UNVERIFIED: could not confirm the landed page origin after navigation.')
  }
  if (landedOrigin !== authorizedOrigin) {
    throw new Error(
      `BROWSER_ORIGIN_MISMATCH: page redirected to ${landedOrigin}, which does not match authorized origin ${authorizedOrigin}.`,
    )
  }
}

/**
 * Human-readable delivery mode label.
 * @param {DeliveryMode} mode
 * @param {string | undefined} locale
 */
function deliveryLabel(mode, locale) {
  if (mode === 'browser') return t(locale, '网页安全输入（绑定域名）', 'Secure browser input (origin-locked)')
  if (mode === 'env') return t(locale, '写入工作区 .env', 'Write workspace .env')
  if (mode === 'ref') return t(locale, '内存凭据句柄', 'In-memory handle')
  return t(locale, '临时凭据文件（自动忽略 Git）', 'Temporary secret file (gitignored)')
}

// ---- Tool 1: request_secret ----------------------------------------------------------------------

/**
 * @param {{
 *   label: string
 *   reason: string
 *   delivery?: DeliveryMode
 *   fields?: string
 *   browserUrl?: string
 *   browserRef?: string
 *   browserElement?: string
 *   browserSubmit?: boolean
 *   envPath?: string
 *   envKey?: string
 *   placeholder?: string
 *   ttlMinutes?: number
 * }} args
 * @param {{ session: string | null }} ctx
 */
exports.request_secret = async (args, { session }) => {
  if (!session) {
    throw new Error('request_secret must be called from an active Kettu session.')
  }
  const label = String(args.label || '').trim()
  const reason = String(args.reason || '').trim()
  if (!label) throw new Error('label is required.')
  if (!reason) throw new Error('reason is required.')

  /** @type {DeliveryMode} */
  const delivery = args.delivery || 'file'
  const fields = parseFields(args.fields)
  const browserRefs = parseBrowserRefs(args.browserRef)
  const browserSubmit = args.browserSubmit !== undefined ? Boolean(args.browserSubmit) : true
  const ttlMinutes = Math.max(
    1,
    Math.min(MAX_TTL_MINUTES, Number.isInteger(args.ttlMinutes) ? Number(args.ttlMinutes) : DEFAULT_TTL_MINUTES),
  )

  let browserUrl
  let browserOrigin
  if (delivery === 'browser') {
    const parsed = parseAuthorizedBrowserUrl(args.browserUrl)
    browserUrl = parsed.url
    browserOrigin = parsed.origin
    if (browserRefs.length === 0) {
      throw new Error('browserRef is required when delivery is "browser" (e.g. "e12" from browser_snapshot).')
    }
    if (browserRefs.length !== fields.length) {
      throw new Error(
        `browserRef count (${browserRefs.length}) must match fields count (${fields.length}).`,
      )
    }
  }

  let envPath
  let envKey
  if (delivery === 'env') {
    envPath = validateEnvPath(args.envPath)
    if (fields.length === 1) {
      envKey = String(args.envKey || '').trim()
      if (!envKey) throw new Error('envKey is required when delivery is "env" with a single field.')
      if (!ENV_KEY_RE.test(envKey)) throw new Error(`Invalid envKey "${envKey}".`)
    } else {
      for (const f of fields) {
        if (!ENV_KEY_RE.test(f)) throw new Error(`Invalid env key "${f}" in fields.`)
      }
    }
  }

  const list = await sweepExpired()
  const hex = await kettu.call('random.bytes', 8)
  const requestId = `req_${hex}`

  /** @type {SecretRequestMeta} */
  const record = {
    id: requestId,
    sessionId: session,
    label: label.slice(0, 120),
    reason: reason.slice(0, 400),
    delivery,
    fields,
    ...(browserUrl ? { browserUrl, browserOrigin } : {}),
    browserRefs,
    ...(args.browserElement ? { browserElement: String(args.browserElement).slice(0, 160) } : {}),
    browserSubmit,
    ...(envPath ? { envPath } : {}),
    ...(envKey ? { envKey } : {}),
    ...(args.placeholder ? { placeholder: String(args.placeholder).slice(0, 120) } : {}),
    ttlMinutes,
    status: 'pending',
    createdAt: Date.now(),
  }

  list.unshift(record)
  await saveRequests(list)
  await kettu.call('views.refresh')
  await syncStatusbarForSessions(list, [session])
  await kettu.call('ui.openView', 'secret-panel')

  const cardBlock = `\`\`\`secret-box\n${requestId}\n\`\`\``
  return {
    requestId,
    status: 'pending',
    delivery,
    label: record.label,
    fields: record.fields,
    ...(browserOrigin ? { browserOrigin } : {}),
    cardBlock,
    message:
      'Output `cardBlock` verbatim in your reply to render the masked secret input card inline, then STOP your turn and wait. Do NOT ask the user to paste the secret in chat. Secret Box will resume this session once submitted.',
  }
}

// ---- Tool 2: use_secret --------------------------------------------------------------------------

/**
 * @param {{
 *   secretRef: string
 *   action: 'browser_type' | 'write_env' | 'write_file' | 'revoke'
 *   field?: string
 *   browserUrl?: string
 *   browserRef?: string
 *   browserElement?: string
 *   browserSubmit?: boolean
 *   envPath?: string
 *   envKey?: string
 *   revokeAfter?: boolean
 * }} args
 * @param {{ session: string | null }} ctx
 */
exports.use_secret = async (args, { session }) => {
  if (!session) {
    throw new Error('use_secret must be called from an active Kettu session.')
  }
  const ref = String(args.secretRef || '').trim()
  if (!ref) throw new Error('secretRef is required.')

  const list = await sweepExpired()
  const req = list.find((r) => r.secretRef === ref || r.id === ref)

  if (args.action === 'revoke') {
    if (!req) {
      return { ok: true, status: 'not_found' }
    }
    if (req.sessionId !== session) {
      throw new Error('This secret belongs to another session and cannot be revoked from here.')
    }
    if (!isRetainedActive(req)) {
      return { ok: true, status: req.status, requestId: req.id }
    }
    try {
      await wipeRequestSecret(req, 'revoked')
    } catch (err) {
      await saveRequests(list)
      await syncBackgroundSweep(list)
      await kettu.call('views.refresh')
      await syncStatusbarForSessions(list, [session])
      throw err
    }
    await saveRequests(list)
    await syncBackgroundSweep(list)
    await kettu.call('views.refresh')
    await syncStatusbarForSessions(list, [session])
    return { ok: true, status: 'revoked', requestId: req.id }
  }

  if (args.action === 'write_file' && args.revokeAfter) {
    throw new Error(
      'revokeAfter cannot be combined with action="write_file" because it would immediately delete the file before you use it. Call action="revoke" after consuming the file.',
    )
  }

  const entry = secretVault.get(ref)
  if (!entry || !req || req.status !== 'submitted') {
    throw new Error('Secret handle is missing, expired, or already revoked. Call request_secret again.')
  }
  if (entry.sessionId !== session || req.sessionId !== session) {
    throw new Error('This secretRef belongs to another session and cannot be used here.')
  }

  if (req.delivery === 'browser' && args.action !== 'browser_type') {
    throw new Error(
      'Secrets requested with delivery="browser" can only be used with action="browser_type" or action="revoke".',
    )
  }

  const fieldKeys = Object.keys(entry.values)
  const chosenField = args.field ? String(args.field).trim() : fieldKeys[0]
  if (!chosenField || !(chosenField in entry.values)) {
    throw new Error(`Unknown field "${args.field}". Available fields: ${fieldKeys.join(', ')}.`)
  }
  const secretValue = entry.values[chosenField]

  /** @type {Record<string, unknown>} */
  let result

  if (args.action === 'browser_type') {
    let targetUrl
    let authorizedOrigin
    let targetRefs
    let targetFields
    let targetSubmit

    if (req.delivery === 'browser') {
      if (!req.browserUrl || !req.browserOrigin || req.browserRefs.length === 0) {
        throw new Error('Authorized browser target metadata is missing.')
      }
      if (args.browserUrl) {
        const callerUrl = parseAuthorizedBrowserUrl(args.browserUrl)
        if (callerUrl.url !== req.browserUrl) {
          throw new Error(
            'browserUrl does not match the URL authorized by the user. Call request_secret again if the target page changed.',
          )
        }
      }
      if (args.browserRef) {
        const callerRefs = parseBrowserRefs(args.browserRef)
        if (callerRefs.join(',') !== req.browserRefs.join(',')) {
          throw new Error(
            'browserRef does not match the element ref(s) authorized by the user. Call request_secret again if the form changed.',
          )
        }
      }
      targetUrl = req.browserUrl
      authorizedOrigin = req.browserOrigin
      targetRefs = req.browserRefs
      targetFields = req.fields
      targetSubmit = req.browserSubmit
    } else {
      const parsed = parseAuthorizedBrowserUrl(args.browserUrl)
      targetUrl = parsed.url
      authorizedOrigin = parsed.origin
      targetRefs = parseBrowserRefs(args.browserRef)
      if (targetRefs.length === 0) {
        throw new Error('browserRef must be a valid snapshot ref like "e12".')
      }
      targetFields = args.field ? [chosenField] : fieldKeys
      if (targetRefs.length !== targetFields.length) {
        throw new Error(
          `browserRef count (${targetRefs.length}) must match field count (${targetFields.length}).`,
        )
      }
      targetSubmit = Boolean(args.browserSubmit)
    }

    await ensureBrowserOnAuthorizedOrigin(session, targetUrl, authorizedOrigin)

    for (let i = 0; i < targetFields.length; i++) {
      const fKey = targetFields[i]
      const bRef = targetRefs[i]
      const isLast = i === targetFields.length - 1
      let callRes
      try {
        callRes = await kettu.call(
          'tools.call',
          'browser_type',
          {
            ref: bRef,
            text: entry.values[fKey],
            ...(args.browserElement || req.browserElement
              ? { element: String(args.browserElement || req.browserElement).slice(0, 160) }
              : {}),
            submit: isLast && targetSubmit,
          },
          { session },
        )
      } catch {
        throw new Error(`BROWSER_TYPE_FAILED: failed to type into element ${bRef} on ${authorizedOrigin}.`)
      }
      if (callRes.failed) {
        throw new Error(`BROWSER_TYPE_FAILED: failed to type into element ${bRef} on ${authorizedOrigin}.`)
      }
    }

    result = {
      ok: true,
      action: 'browser_type',
      origin: authorizedOrigin,
      browserRefs: targetRefs,
      submitted: targetSubmit,
      note: 'Typed securely into the authorized origin. Reload or snapshot your browser tab to inspect the resulting page.',
    }
  } else if (args.action === 'write_env') {
    const safeEnvPath = validateEnvPath(args.envPath)
    const entries = args.field
      ? buildEnvEntries({ [chosenField]: secretValue }, [chosenField], args.envKey || chosenField)
      : buildEnvEntries(entry.values, fieldKeys, args.envKey)
    const out = await upsertWorkspaceEnv(session, safeEnvPath, entries)
    result = { ok: true, action: 'write_env', path: out.path, keys: out.keys }
  } else if (args.action === 'write_file') {
    const entries = args.field ? { [chosenField]: secretValue } : entry.values
    const writtenPaths = await writeWorkspaceTempSecrets(session, req.id, entries)
    req.filePaths = { ...(req.filePaths || {}), ...writtenPaths }
    await saveRequests(list)
    await syncBackgroundSweep(list)
    result = {
      ok: true,
      action: 'write_file',
      ...(Object.keys(writtenPaths).length === 1
        ? { file: Object.values(writtenPaths)[0] }
        : { files: writtenPaths }),
      expiresAt: req.expiresAt,
      note: 'NEVER print or cat this file. Call use_secret(action="revoke") immediately after use.',
    }
  } else {
    throw new Error(`Unsupported action: ${args.action}`)
  }

  if (args.revokeAfter) {
    await wipeRequestSecret(req, 'revoked')
    await saveRequests(list)
    await syncBackgroundSweep(list)
    await kettu.call('views.refresh')
    await syncStatusbarForSessions(list, [session])
    result.revoked = true
  }

  return result
}

// ---- Delivery execution on user form submission --------------------------------------------------

/**
 * Delivers user-submitted secret values locally without exposing plaintext to the LLM,
 * then returns a non-secret resume message for `sessions.send`.
 * @param {SecretRequestMeta} req
 * @param {Record<string, string>} submittedValues
 * @param {string | undefined} locale
 * @returns {Promise<{ summary: string, resumeText: string }>}
 */
async function deliverSubmittedSecret(req, submittedValues, locale) {
  const now = Date.now()

  if (req.delivery === 'browser') {
    const { secretRef } = await storeInVault(req, submittedValues)
    const refsJoined = req.browserRefs.join(',')
    const summary = t(
      locale,
      `已暂存至内存并绑定目标 ${req.browserOrigin}，正在唤醒智能体安全输入到网页（${refsJoined}）`,
      `Stored in memory locked to ${req.browserOrigin}; resuming agent to type into (${refsJoined}).`,
    )
    req.resultSummary = summary

    const callArgs = {
      secretRef,
      action: 'browser_type',
      browserUrl: req.browserUrl,
      browserRef: refsJoined,
      ...(req.browserElement ? { browserElement: req.browserElement } : {}),
      browserSubmit: req.browserSubmit,
      revokeAfter: true,
    }
    const resumeText = [
      `[Secret Box] User submitted "${req.label}" (${req.id}) for ${req.browserOrigin}.`,
      `In-memory secretRef: ${secretRef} (locked to ${req.browserOrigin}; plaintext not sent to chat).`,
      `Call secret_box__use_secret right now with: ${JSON.stringify(callArgs)}.`,
      'After it completes, reload/snapshot your browser tab to verify the page state and continue.',
    ].join('\n')

    return { summary, resumeText }
  }

  if (req.delivery === 'env') {
    const entries = buildEnvEntries(submittedValues, req.fields, req.envKey)
    const out = await upsertWorkspaceEnv(req.sessionId, String(req.envPath || ''), entries, locale)
    req.status = 'submitted'
    req.submittedAt = now
    const writtenKeys = out.keys.join(', ')
    const summary = t(
      locale,
      `已安全写入 ${out.path}（键：${writtenKeys}），明文未进对话`,
      `Updated ${out.path} (keys: ${writtenKeys}) with zero plaintext in chat.`,
    )
    req.resultSummary = summary

    const resumeText = [
      `[Secret Box] User submitted "${req.label}" (${req.id}).`,
      `Updated workspace .env file (${out.path}) with key(s): ${writtenKeys}. Plaintext was not sent to chat.`,
      'Do NOT print or echo these secret values. Please continue the task.',
    ].join('\n')

    return { summary, resumeText }
  }

  if (req.delivery === 'ref') {
    const { secretRef } = await storeInVault(req, submittedValues)
    const summary = t(
      locale,
      `已存入插件内存，句柄 ${secretRef}（${req.ttlMinutes} 分钟后自动清除）`,
      `Stored in plugin memory as ${secretRef} (auto-expires in ${req.ttlMinutes} min).`,
    )
    req.resultSummary = summary

    const resumeText = [
      `[Secret Box] User submitted "${req.label}" (${req.id}).`,
      `In-memory secretRef: ${secretRef} (fields: ${req.fields.join(', ')}, expires in ${req.ttlMinutes} min).`,
      'Consume with secret_box__use_secret (browser_type / write_env / write_file), and call action="revoke" when finished.',
    ].join('\n')

    return { summary, resumeText }
  }

  // Default: 'file' (gitignored temp file in session workspace with scheduled zero-overwrite cleanup)
  const expiresAt = now + req.ttlMinutes * 60 * 1000
  const paths = await writeWorkspaceTempSecrets(req.sessionId, req.id, submittedValues, locale)
  req.status = 'submitted'
  req.submittedAt = now
  req.expiresAt = expiresAt
  req.filePaths = paths
  scheduleInProcessExpiry(req.id, req.ttlMinutes * 60 * 1000)

  const pathList = Object.entries(paths)
  const summary = t(
    locale,
    `已写入工作区临时文件（${req.ttlMinutes} 分钟后自动清零删除），明文未进对话`,
    `Saved to gitignored workspace temp file (auto-cleans in ${req.ttlMinutes} min).`,
  )
  req.resultSummary = summary

  const fileLine =
    pathList.length === 1
      ? `Secret file (workspace-relative): ${pathList[0][1]}`
      : `Secret files (workspace-relative):\n${pathList.map(([k, p]) => `- ${k}: ${p}`).join('\n')}`

  const resumeText = [
    `[Secret Box] User submitted "${req.label}" (${req.id}).`,
    fileLine,
    `Expires in ${req.ttlMinutes} min. Read via stdin/file redirection only.`,
    `NEVER print, cat, or echo the file content. Call secret_box__use_secret(secretRef="${req.id}", action="revoke") immediately after use.`,
  ].join('\n')

  return { summary, resumeText }
}

// ---- UI block builders ---------------------------------------------------------------------------

/**
 * Renders one request card (pending form or completed/revoked status).
 * @param {SecretRequestMeta} req
 * @param {string | undefined} locale
 * @returns {import('@kettuai/plugin-api').PageBlock[]}
 */
function renderRequestBlocks(req, locale) {
  /** @type {import('@kettuai/plugin-api').PageBlock[]} */
  const blocks = []

  if (req.status === 'pending') {
    const isMultiField = req.fields.length > 1
    /** @type {import('@kettuai/plugin-api').PageFormField[]} */
    const formFields = req.fields.map((fieldKey) => {
      const isPlain = isMultiField && MULTI_FIELD_PLAIN_NAMES.has(fieldKey.toLowerCase())
      const fieldLabel = isMultiField ? fieldKey : req.label
      if (isPlain) {
        return {
          key: fieldKey,
          label: fieldLabel,
          type: 'text',
          required: true,
        }
      }
      return {
        key: fieldKey,
        label: fieldLabel,
        type: 'secret',
        ...(req.placeholder && !isMultiField ? { placeholder: req.placeholder } : {}),
        required: true,
      }
    })

    const targetHint =
      req.delivery === 'browser'
        ? t(
            locale,
            `${req.reason} · 目标站点：${req.browserOrigin}（元素 ${req.browserRefs.join(', ')}${req.browserSubmit ? '，提交后回车' : ''}）`,
            `${req.reason} · Target origin: ${req.browserOrigin} (refs ${req.browserRefs.join(', ')}${req.browserSubmit ? ', submit Enter' : ''})`,
          )
        : req.delivery === 'env'
          ? t(
              locale,
              `${req.reason} · 写入工作区 ${req.envPath}（${req.envKey || req.fields.join(', ')}）`,
              `${req.reason} · Write workspace ${req.envPath} (${req.envKey || req.fields.join(', ')})`,
            )
          : `${req.reason} · ${deliveryLabel(req.delivery, locale)}`

    blocks.push({
      type: 'heading',
      text: req.label,
      level: 3,
      icon: 'lock',
      description: targetHint,
      badges: [{ text: t(locale, '待输入', 'Waiting'), tone: 'warning' }],
    })
    blocks.push({
      type: 'form',
      id: `form-${req.id}`,
      fields: formFields,
      submit: {
        id: `submit:${req.id}`,
        label:
          req.delivery === 'browser'
            ? t(locale, '安全输入到网页', 'Type into Browser Securely')
            : t(locale, '安全提交', 'Submit Securely'),
        icon: 'lock',
        primary: true,
      },
      actions: [
        {
          id: `cancel:${req.id}`,
          label: t(locale, '取消', 'Cancel'),
        },
      ],
    })
    return blocks
  }

  if (req.status === 'submitted') {
    const canRevoke = isRetainedActive(req)
    const tone = req.cleanupFailed ? 'warning' : 'success'
    const title = req.cleanupFailed
      ? `${req.label} · ${t(locale, '临时文件待重试清理', 'Cleanup retry needed')}`
      : `${req.label} · ${t(locale, '已安全提交', 'Submitted')}`
    const text = req.cleanupFailed
      ? t(locale, '上次清理临时文件失败，请点击下方按钮重试销毁。', 'Previous temp file cleanup failed. Click below to retry.')
      : req.resultSummary || t(locale, '明文未进入对话记录', 'Plaintext was not sent to chat.')
    blocks.push({
      type: 'notice',
      tone,
      title,
      text,
      ...(canRevoke
        ? {
            actions: [
              {
                id: `revoke:${req.id}`,
                label: t(locale, '立即销毁', 'Revoke Now'),
                icon: 'trash',
                destructive: true,
              },
            ],
          }
        : {}),
    })
    return blocks
  }

  const tone = req.status === 'cancelled' ? 'neutral' : 'info'
  const statusText =
    req.status === 'cancelled'
      ? t(locale, '已取消', 'Cancelled')
      : req.status === 'revoked'
        ? t(locale, '已销毁', 'Revoked')
        : t(locale, '已过期清理', 'Expired')
  blocks.push({
    type: 'notice',
    tone,
    title: `${req.label} · ${statusText}`,
    text: req.reason,
  })
  return blocks
}

// ---- Statusbar slot helpers ----------------------------------------------------------------------

/**
 * Collapses whitespace and truncates labels cleanly for single-line statusbar display.
 * @param {string} raw
 * @param {number} maxLen
 * @returns {string}
 */
function shortLabel(raw, maxLen) {
  const clean = String(raw || '').replace(/\s+/g, ' ').trim()
  if (clean.length <= maxLen) return clean
  return `${clean.slice(0, Math.max(1, maxLen - 1))}…`
}

/**
 * Builds the session-scoped `statusbar.item` payload, or `null` when idle (zero UI noise).
 * Priority: failed temp-file cleanup (danger) > pending secret request (warning) > active temporary secret (info).
 * @param {SecretRequestMeta[]} list
 * @param {string} sessionId
 * @param {string | undefined} locale
 * @returns {import('@kettuai/plugin-api').SlotItem | null}
 */
function buildStatusbarItem(list, sessionId, locale) {
  if (!sessionId) return null
  const sessionReqs = list.filter((r) => r.sessionId === sessionId)
  const pending = sessionReqs.filter((r) => r.status === 'pending')
  const active = sessionReqs.filter((r) => r.status === 'submitted' && isRetainedActive(r))
  const failedCleanup = active.filter((r) => r.cleanupFailed)
  const healthyActive = active.filter((r) => !r.cleanupFailed)

  if (failedCleanup.length > 0) {
    const detail =
      pending.length > 0
        ? t(
            locale,
            `点击打开密钥盒重试销毁 · 另有 ${pending.length} 项待填密钥`,
            `Click to retry cleanup in Secret Box · ${pending.length} pending request(s)`,
          )
        : t(locale, '点击打开密钥盒重试销毁临时文件', 'Click to open Secret Box and retry temp file cleanup')
    return {
      text: t(locale, '临时密钥待重试清理', 'Secret cleanup retry'),
      ...(failedCleanup.length > 1 ? { value: String(failedCleanup.length) } : {}),
      detail,
      tone: 'danger',
      icon: 'lock',
    }
  }

  if (pending.length > 0) {
    const label = shortLabel(pending[0].label, isZh(locale) ? 16 : 22)
    const text =
      pending.length === 1
        ? t(locale, `待填密钥：${label}`, `Secret needed: ${label}`)
        : t(locale, '待填密钥', 'Secrets needed')
    const detail =
      healthyActive.length > 0
        ? t(
            locale,
            `点击打开密钥盒填写 · 另有 ${healthyActive.length} 项临时密钥生效中`,
            `Click to fill in Secret Box · ${healthyActive.length} active secret(s)`,
          )
        : t(locale, '点击打开密钥盒填写', 'Click to open Secret Box')
    return {
      text,
      ...(pending.length > 1 ? { value: String(pending.length) } : {}),
      detail,
      tone: 'warning',
      icon: 'lock',
    }
  }

  if (healthyActive.length > 0) {
    return {
      text:
        healthyActive.length === 1
          ? t(locale, '临时密钥生效中', 'Active secret')
          : t(locale, '临时密钥生效中', 'Active secrets'),
      ...(healthyActive.length > 1 ? { value: String(healthyActive.length) } : {}),
      detail: t(locale, '点击打开密钥盒查看或立即销毁', 'Click to view or revoke in Secret Box'),
      tone: 'info',
      icon: 'lock',
    }
  }

  return null
}

/**
 * Pushes updated statusbar items for the affected sessions only (strict session isolation).
 * Never throws into callers so UI updates cannot block secret delivery or revocation.
 * @param {SecretRequestMeta[]} list
 * @param {Iterable<string>} sessionIds
 * @param {string | undefined} [locale]
 */
async function syncStatusbarForSessions(list, sessionIds, locale) {
  const unique = [...new Set([...sessionIds].filter((id) => typeof id === 'string' && id.length > 0))]
  if (unique.length === 0) return
  let resolvedLocale = locale
  if (!resolvedLocale) {
    try {
      resolvedLocale = await kettu.call('app.locale')
    } catch {
      resolvedLocale = 'en'
    }
  }
  for (const sessionId of unique) {
    const item = buildStatusbarItem(list, sessionId, resolvedLocale)
    try {
      await kettu.call('ui.setItem', STATUSBAR_SLOT_ID, item, { session: sessionId })
    } catch {
      // Ignore UI sync errors so core secret flows never fail.
    }
  }
}

// ---- Kettu Event Listeners (top-level) -----------------------------------------------------------

kettu.on('background.wake', async () => {
  await sweepExpired(true)
})

kettu.on('app.locale', async ({ locale }) => {
  const list = await sweepExpired()
  const activeSessions = new Set(list.filter((r) => isRetainedActive(r)).map((r) => r.sessionId))
  await syncStatusbarForSessions(list, activeSessions, locale)
})

kettu.on('slot.item', async ({ id, session, locale }) => {
  if (id !== STATUSBAR_SLOT_ID) return null
  if (!session?.id) return null
  const list = await sweepExpired()
  return buildStatusbarItem(list, session.id, locale)
})

kettu.on('slot.run', ({ id }) => {
  if (id === COMPOSER_SLOT_ID || id === STATUSBAR_SLOT_ID) {
    return { open: { view: 'secret-panel' } }
  }
})

kettu.on('view.data', async ({ view, subject, context, locale }) => {
  const list = await sweepExpired()
  const activeSessionId = context?.session?.id

  // Inline conversation card (`code.fence`: ```secret-box)
  if (view === 'secret-card') {
    const reqId = requestIdFromSubject(subject)
    const req = reqId ? list.find((r) => r.id === reqId) : undefined
    if (!req) {
      return {
        blocks: [
          {
            type: 'notice',
            tone: 'info',
            title: t(locale, '密钥请求不存在或已失效', 'Secret request unavailable'),
            text: t(locale, '未匹配到有效的密钥请求编号。', 'No valid secret request ID matched this block.'),
          },
        ],
      }
    }
    if (!activeSessionId || req.sessionId !== activeSessionId) {
      return {
        blocks: [
          {
            type: 'notice',
            tone: 'warning',
            title: t(locale, '非当前会话的密钥卡片', 'Secret card belongs to another session'),
            text: t(locale, '为防止跨会话误投，只能在发起该请求的原会话中提交。', 'For session isolation, submit this card only in its originating session.'),
          },
        ],
      }
    }
    return { blocks: renderRequestBlocks(req, locale) }
  }

  // Side panel (`secret-panel`): strictly scoped to the currently open session.
  if (!activeSessionId) {
    return {
      blocks: [
        {
          type: 'empty',
          icon: 'lock',
          title: t(locale, '请先打开一个会话', 'Open a session first'),
          description: t(
            locale,
            '密钥盒按会话严格隔离，打开会话后即可在此填写待处理密钥或主动推送临时凭据。',
            'Secret Box isolates credentials per session. Open a session to fill pending requests or push temporary secrets.',
          ),
        },
      ],
    }
  }

  const sessionRequests = list.filter((r) => r.sessionId === activeSessionId)
  const pending = sessionRequests.filter((r) => r.status === 'pending')
  const activeSubmitted = sessionRequests.filter(
    (r) => r.status === 'submitted' && isRetainedActive(r),
  )

  /** @type {import('@kettuai/plugin-api').PageBlock[]} */
  const blocks = []

  if (pending.length > 0) {
    for (const req of pending) {
      blocks.push(...renderRequestBlocks(req, locale))
      blocks.push({ type: 'divider' })
    }
  }

  blocks.push({
    type: 'heading',
    text: t(locale, '主动发送临时涉密内容', 'Send a Secret to This Session'),
    level: 3,
    icon: 'lock',
    description: t(
      locale,
      '收到验证码、密钥或密码时，可在此直接提交给当前会话，明文不进聊天记录。',
      'Push an OTP code, token, or password to this session without pasting plaintext in chat.',
    ),
  })
  blocks.push({
    type: 'form',
    id: 'quick-send',
    fields: [
      {
        key: 'label',
        label: t(locale, '用途名称', 'Label'),
        type: 'text',
        placeholder: t(locale, '例如：短信验证码 / API 密钥', 'e.g. SMS OTP / API key'),
        required: true,
      },
      {
        key: 'secret',
        label: t(locale, '涉密内容', 'Secret value'),
        type: 'secret',
        required: true,
      },
      {
        key: 'delivery',
        label: t(locale, '传递方式', 'Delivery'),
        type: 'choice',
        value: 'ref',
        options: [
          {
            value: 'ref',
            label: t(locale, '内存句柄（可用于网页安全输入或写 .env）', 'In-memory handle (secure browser input or .env)'),
          },
          {
            value: 'file',
            label: t(locale, '临时凭据文件（适合 CLI / 脚本读取）', 'Temporary secret file (CLI / scripts)'),
          },
        ],
      },
    ],
    submit: {
      id: 'quick-send',
      label: t(locale, '安全发给当前会话', 'Send Securely'),
      icon: 'lock',
      primary: pending.length === 0,
    },
  })

  if (activeSubmitted.length > 0) {
    blocks.push({ type: 'divider' })
    blocks.push({
      type: 'heading',
      text: t(locale, `本会话生效中的临时密钥（${activeSubmitted.length}）`, `Active Session Secrets (${activeSubmitted.length})`),
      level: 3,
    })
    for (const req of activeSubmitted) {
      blocks.push(...renderRequestBlocks(req, locale))
    }
    blocks.push({
      type: 'buttons',
      actions: [
        {
          id: 'revoke-all',
          label: t(locale, '销毁本会话全部临时密钥', 'Revoke All in This Session'),
          icon: 'trash',
          destructive: true,
          confirm: t(
            locale,
            '立即销毁当前会话所有未过期的内存句柄和临时文件？（不影响已写入的 .env）',
            'Revoke all active in-memory handles and temp files in this session? (.env files are untouched.)',
          ),
        },
      ],
    })
  }

  return { blocks }
})

kettu.on('view.action', async ({ action, values, context, locale }) => {
  const list = await sweepExpired()
  const activeSessionId = context?.session?.id

  if (action === 'revoke-all') {
    if (!activeSessionId) {
      return { error: t(locale, '请先打开目标会话再执行销毁', 'Open a session first.') }
    }
    let count = 0
    let failed = 0
    for (const req of list) {
      if (req.sessionId === activeSessionId && req.status === 'submitted' && isRetainedActive(req)) {
        try {
          await wipeRequestSecret(req, 'revoked', locale)
          count++
        } catch {
          failed++
        }
      }
    }
    await saveRequests(list)
    await syncBackgroundSweep(list)
    await kettu.call('views.refresh')
    await syncStatusbarForSessions(list, [activeSessionId], locale)
    if (failed > 0) {
      return {
        error: t(
          locale,
          `已销毁 ${count} 项，但有 ${failed} 项临时文件清理失败，请重试`,
          `Revoked ${count} item(s), but ${failed} temp file(s) failed to clean up. Please retry.`,
        ),
      }
    }
    return {
      notice: t(locale, `已销毁本会话 ${count} 项临时密钥`, `Revoked ${count} active secret(s) in this session.`),
    }
  }

  if (action === 'quick-send') {
    if (!activeSessionId) {
      return { error: t(locale, '请先打开一个会话窗口', 'Open a session first.') }
    }
    const label = String(values?.label || '').trim()
    const secretVal = String(values?.secret || '')
    const delivery = values?.delivery === 'file' ? 'file' : 'ref'
    if (!label || !secretVal) {
      return { error: t(locale, '请填写用途名称和涉密内容', 'Both label and secret value are required.') }
    }
    const hex = await kettu.call('random.bytes', 8)
    /** @type {SecretRequestMeta} */
    const req = {
      id: `req_${hex}`,
      sessionId: activeSessionId,
      label: label.slice(0, 120),
      reason: t(locale, '用户主动发送', 'User-initiated secret push'),
      delivery,
      fields: ['secret'],
      browserRefs: [],
      browserSubmit: false,
      ttlMinutes: DEFAULT_TTL_MINUTES,
      status: 'pending',
      createdAt: Date.now(),
    }
    try {
      const { summary, resumeText } = await deliverSubmittedSecret(req, { secret: secretVal }, locale)
      list.unshift(req)
      await saveRequests(list)
      await syncBackgroundSweep(list)
      await kettu.call('views.refresh')
      await syncStatusbarForSessions(list, [activeSessionId], locale)
      await kettu.call('sessions.send', { id: activeSessionId, text: resumeText })
      return { notice: summary }
    } catch (err) {
      const msg = scrubSecrets(err instanceof Error ? err.message : String(err), [secretVal]).slice(0, 300)
      return { error: msg }
    }
  }

  const colonIdx = action.indexOf(':')
  if (colonIdx === -1) return
  const verb = action.slice(0, colonIdx)
  const reqId = action.slice(colonIdx + 1)
  const req = list.find((r) => r.id === reqId)
  if (!req) {
    return { error: t(locale, '未找到该密钥请求', 'Secret request not found.') }
  }
  if (!activeSessionId || req.sessionId !== activeSessionId) {
    return {
      error: t(locale, '缺少会话上下文或该请求属于其他会话，拒绝操作', 'Missing session context or request belongs to another session.'),
    }
  }

  if (verb === 'cancel') {
    if (req.status !== 'pending') return
    req.status = 'cancelled'
    await saveRequests(list)
    await kettu.call('views.refresh')
    await syncStatusbarForSessions(list, [req.sessionId], locale)
    try {
      await kettu.call('sessions.send', {
        id: req.sessionId,
        text: `[Secret Box] User cancelled secret request "${req.label}" (${req.id}).`,
      })
    } catch {
      // Session may have been closed
    }
    return { notice: t(locale, '已取消本次密钥请求', 'Secret request cancelled.') }
  }

  if (verb === 'revoke') {
    if (!isRetainedActive(req)) {
      return { notice: t(locale, '该记录没有可销毁的临时密钥', 'No active temporary secret to revoke.') }
    }
    try {
      await wipeRequestSecret(req, 'revoked', locale)
      await saveRequests(list)
      await syncBackgroundSweep(list)
      await kettu.call('views.refresh')
      await syncStatusbarForSessions(list, [req.sessionId], locale)
      return { notice: t(locale, '临时密钥已销毁', 'Temporary secret revoked.') }
    } catch (err) {
      await saveRequests(list)
      await kettu.call('views.refresh')
      await syncStatusbarForSessions(list, [req.sessionId], locale)
      return { error: err instanceof Error ? err.message : formatFileError('SHRED_FAILED', locale) }
    }
  }

  if (verb === 'submit') {
    if (req.status !== 'pending') {
      return { error: t(locale, '该请求已处理，无需重复提交', 'This request was already handled.') }
    }
    /** @type {Record<string, string>} */
    const submittedValues = {}
    for (const fieldKey of req.fields) {
      const v = values?.[fieldKey]
      if (typeof v !== 'string' || v.length === 0) {
        return {
          error: t(locale, `请填写「${fieldKey}」`, `Please fill in "${fieldKey}".`),
        }
      }
      submittedValues[fieldKey] = v
    }

    try {
      const { summary, resumeText } = await deliverSubmittedSecret(req, submittedValues, locale)
      await saveRequests(list)
      await syncBackgroundSweep(list)
      await kettu.call('views.refresh')
      await syncStatusbarForSessions(list, [req.sessionId], locale)
      await kettu.call('sessions.send', { id: req.sessionId, text: resumeText })
      return { notice: summary }
    } catch (err) {
      const cleanErr = scrubSecrets(
        err instanceof Error ? err.message : String(err),
        Object.values(submittedValues),
      ).slice(0, 300)
      return { error: cleanErr }
    }
  }
})

kettu.on('action.run', () => ({ open: { view: 'secret-panel' } }))
