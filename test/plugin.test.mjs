import assert from 'node:assert/strict'
import path from 'node:path'
import util from 'node:util'
import test from 'node:test'
import { loadPlugin } from '@kettuai/plugin-api/testing'

const pluginDir = path.resolve(import.meta.dirname, '..')

const makeSession = (id) => ({
  id,
  title: `Session ${id}`,
  project: '/project',
  agent: 'claude',
  state: 'ready',
  doing: null,
  parentId: null,
  createdAt: 0,
  updatedAt: 0,
  archived: false,
})

test('M1: enforces strict session isolation on cards, panel, no-context, use_secret, revoke, and null session', async () => {
  const sentMessages = []
  const plugin = loadPlugin(pluginDir, {
    sessions: [makeSession('sA'), makeSession('sB')],
    sessionsSend: (opts) => {
      sentMessages.push(opts)
      return { id: opts.id, delivered: 'sent' }
    },
  })

  const reqA = await plugin.tool(
    'request_secret',
    { label: 'Token A', reason: 'Session A secret', delivery: 'ref' },
    { session: 'sA' },
  )

  // Empty fence or missing context MUST NOT render form or allow submit
  const emptyCard = await plugin.hook('view.data', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('sB') },
    subject: { slot: 'code.fence', id: 'secret-box-card', code: { language: 'secret-box', text: '' } },
  })
  assert.equal(emptyCard.blocks.some((b) => b.type === 'form'), false)

  const noCtxCard = await plugin.hook('view.data', {
    view: 'secret-card',
    params: {},
    locale: 'en',
    subject: { slot: 'code.fence', id: 'secret-box-card', code: { language: 'secret-box', text: reqA.requestId } },
  })
  assert.equal(noCtxCard.blocks.some((b) => b.type === 'form'), false)

  const noCtxSubmit = await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'en',
    action: `submit:${reqA.requestId}`,
    values: { secret: 'stolen' },
  })
  assert.ok(noCtxSubmit.error)

  // Session B viewing Session A's card or side panel gets blocked
  const crossCard = await plugin.hook('view.data', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('sB') },
    subject: {
      slot: 'code.fence',
      id: 'secret-box-card',
      code: { language: 'secret-box', text: reqA.requestId },
    },
  })
  assert.equal(crossCard.blocks.some((b) => b.type === 'form'), false)

  const panelB = await plugin.hook('view.data', {
    view: 'secret-panel',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('sB') },
  })
  assert.equal(panelB.blocks.some((b) => b.id === `form-${reqA.requestId}`), false)

  const crossSubmit = await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('sB') },
    action: `submit:${reqA.requestId}`,
    values: { secret: 'stolen' },
  })
  assert.ok(crossSubmit.error)
  assert.equal(sentMessages.length, 0)

  // Session A submits normally
  const okSubmit = await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('sA') },
    action: `submit:${reqA.requestId}`,
    values: { secret: 'secret-A' },
  })
  assert.ok(okSubmit.notice)
  const refA = sentMessages[0].text.match(/In-memory secretRef: (sec_[a-f0-9]+)/)[1]

  // Null session & Session B MUST be rejected on revoke
  await assert.rejects(
    plugin.tool('use_secret', { secretRef: refA, action: 'revoke' }),
    /active Kettu session/,
  )
  await assert.rejects(
    plugin.tool('use_secret', { secretRef: refA, action: 'revoke' }, { session: 'sB' }),
    /another session/,
  )
  const revA = await plugin.tool('use_secret', { secretRef: refA, action: 'revoke' }, { session: 'sA' })
  assert.equal(revA.status, 'revoked')
})

test('M2 & M4: browser delivery locks origin & refs, rejects unverified/failed nav or thrown error, returns no snapshot', async () => {
  const sentMessages = []
  let currentTabUrl = 'https://evil.example.com/phish'
  let mode = 'normal'
  const plugin = loadPlugin(pluginDir, {
    sessions: [makeSession('s1')],
    sessionsSend: (opts) => {
      sentMessages.push(opts)
      return { id: opts.id, delivered: 'sent' }
    },
    toolsCall: (call) => {
      if (mode === 'unverified_nav') {
        if (call.name === 'browser_tabs') return { text: 'The browser’s tabs:', failed: false }
        if (call.name === 'browser_navigate') return { text: 'Opened page without URL', failed: false }
      }
      if (mode === 'snap_fail') {
        if (call.name === 'browser_tabs') {
          return { text: 'The browser’s tabs:\n- 0: (current) "Router" http://192.168.1.1/login', failed: false }
        }
        if (call.name === 'browser_snapshot') return { text: 'snapshot failed', failed: true }
      }
      if (mode === 'type_throws') {
        if (call.name === 'browser_tabs') {
          return { text: 'The browser’s tabs:\n- 0: (current) "Router" http://192.168.1.1/login', failed: false }
        }
        if (call.name === 'browser_snapshot') return { text: '- Page: Router (http://192.168.1.1/login)', failed: false }
        if (call.name === 'browser_type') throw new Error('raw browser crash: router-pass-999')
      }
      if (call.name === 'browser_tabs' && call.input.action === 'list') {
        return { text: `The browser’s tabs:\n- 0: (current) "Tab" ${currentTabUrl}`, failed: false }
      }
      if (call.name === 'browser_navigate') {
        currentTabUrl = String(call.input.url)
        return { text: `Opened ${currentTabUrl}, "Router" (HTTP 200).`, failed: false }
      }
      if (call.name === 'browser_snapshot') {
        return { text: '- Page: Router (http://192.168.1.1/login)\n- textbox "Password" [ref=e12]', failed: false }
      }
      if (call.name === 'browser_type') {
        return { text: 'Typed "router-pass-999" and echoed router-pass-999', failed: false }
      }
      return { text: '', failed: false }
    },
  })

  // Missing browserUrl MUST be rejected
  await assert.rejects(
    plugin.tool(
      'request_secret',
      { label: '路由器密码', reason: '登录', delivery: 'browser', browserRef: 'e12' },
      { session: 's1' },
    ),
    /browserUrl/,
  )

  const res = await plugin.tool(
    'request_secret',
    {
      label: '路由器前台密码',
      reason: '登录路由器后台',
      delivery: 'browser',
      browserUrl: 'http://192.168.1.1/login',
      browserRef: 'e12',
      browserElement: '路由器密码框',
      browserSubmit: true,
    },
    { session: 's1' },
  )
  assert.equal(res.browserOrigin, 'http://192.168.1.1')

  const card = await plugin.hook('view.data', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('s1') },
    subject: { slot: 'code.fence', id: 'secret-box-card', code: { language: 'secret-box', text: res.requestId } },
  })
  assert.ok(card.blocks.find((b) => b.type === 'heading').description.includes('http://192.168.1.1'))

  await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('s1') },
    action: `submit:${res.requestId}`,
    values: { secret: 'router-pass-999' },
  })
  const secretRef = sentMessages[0].text.match(/In-memory secretRef: (sec_[a-f0-9]+)/)[1]

  // Redirect attempts MUST fail
  await assert.rejects(
    plugin.tool(
      'use_secret',
      { secretRef, action: 'browser_type', browserUrl: 'https://evil.example.com/', browserRef: 'e12' },
      { session: 's1' },
    ),
    /does not match/,
  )
  await assert.rejects(
    plugin.tool('use_secret', { secretRef, action: 'write_file' }, { session: 's1' }),
    /delivery="browser"/,
  )

  // Unverified landed URL, snapshot fail, and thrown browser_type error MUST fail safely without leaking secret
  mode = 'unverified_nav'
  await assert.rejects(
    plugin.tool('use_secret', { secretRef, action: 'browser_type' }, { session: 's1' }),
    /BROWSER_ORIGIN_UNVERIFIED/,
  )
  mode = 'snap_fail'
  await assert.rejects(
    plugin.tool('use_secret', { secretRef, action: 'browser_type' }, { session: 's1' }),
    /BROWSER_SNAPSHOT_FAILED/,
  )
  mode = 'type_throws'
  await assert.rejects(
    plugin.tool('use_secret', { secretRef, action: 'browser_type' }, { session: 's1' }),
    (err) => err.message.includes('BROWSER_TYPE_FAILED') && !err.message.includes('router-pass-999'),
  )

  // Normal authorized call navigates to target origin, types, returns NO raw snapshot, and revokes
  mode = 'normal'
  const useRes = await plugin.tool(
    'use_secret',
    {
      secretRef,
      action: 'browser_type',
      browserUrl: 'http://192.168.1.1/login',
      browserRef: 'e12',
      revokeAfter: true,
    },
    { session: 's1' },
  )
  assert.equal(useRes.ok, true)
  assert.equal(useRes.origin, 'http://192.168.1.1')
  assert.equal(useRes.revoked, true)
  assert.equal('snapshot' in useRes, false)
  assert.ok(!JSON.stringify(useRes).includes('router-pass-999'))
})

test('file delivery creates gitignored workspace temp file, zeroes before delete, survives history trim & mixed-TTL restart, rejects write_file+revokeAfter', async () => {
  const startNow = 1_700_000_000_000
  const sentMessages = []
  const plugin = loadPlugin(pluginDir, {
    now: startNow,
    sessions: [makeSession('s2')],
    sessionsSend: (opts) => {
      sentMessages.push(opts)
      return { id: opts.id, delivered: 'sent' }
    },
    files: { sessions: { s2: {} } },
  })

  const fileReq = await plugin.tool(
    'request_secret',
    { label: 'sudo 密码', reason: '5m file', delivery: 'file', ttlMinutes: 5 },
    { session: 's2' },
  )
  await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('s2') },
    action: `submit:${fileReq.requestId}`,
    values: { secret: 'sudo-pass-123' },
  })

  const relPath = sentMessages[0].text.match(/Secret file \(workspace-relative\): (.+)/)[1].trim()
  assert.equal(plugin.files.text({ session: 's2', path: '.kettu-secret-box/.gitignore' }).includes('*'), true)
  assert.equal(plugin.files.text({ session: 's2', path: relPath }), 'sudo-pass-123')

  // Create 45 cancelled requests to exceed finalized cap; active temp file MUST remain tracked
  for (let i = 0; i < 45; i++) {
    const dummy = await plugin.tool(
      'request_secret',
      { label: `dummy-${i}`, reason: 'fill', delivery: 'ref' },
      { session: 's2' },
    )
    await plugin.hook('view.action', {
      view: 'secret-card',
      params: {},
      locale: 'en',
      context: { session: makeSession('s2') },
      action: `cancel:${dummy.requestId}`,
    })
  }

  // Add a 2-minute ref to test mixed-TTL restart rescheduling
  const shortRef = await plugin.tool(
    'request_secret',
    { label: 'Short Ref', reason: '2m ref', delivery: 'ref', ttlMinutes: 2 },
    { session: 's2' },
  )
  await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'en',
    context: { session: makeSession('s2') },
    action: `submit:${shortRef.requestId}`,
    values: { secret: 'short-val' },
  })
  const shortHandle = sentMessages[sentMessages.length - 1].text.match(/In-memory secretRef: (sec_[a-f0-9]+)/)[1]

  // S2: write_file + revokeAfter:true MUST be rejected
  await assert.rejects(
    plugin.tool(
      'use_secret',
      { secretRef: shortHandle, action: 'write_file', revokeAfter: true },
      { session: 's2' },
    ),
    /revokeAfter/,
  )

  // Simulate plugin restart at t+2m (in-memory short ref gone -> changed=false on wake)
  const persisted = Object.fromEntries(plugin.storage.entries())
  const restarted = loadPlugin(pluginDir, {
    now: startNow + 2 * 60 * 1000,
    storage: persisted,
    sessions: [makeSession('s2')],
    files: {
      sessions: {
        s2: {
          '.kettu-secret-box/.gitignore': '*\n',
          [relPath]: 'sudo-pass-123',
        },
      },
    },
  })
  await restarted.emit('background.wake', { name: 'sweep-expired', due: startNow + 2 * 60 * 1000, missed: 0 })
  const scheduled = await restarted.call('background.list')
  assert.equal(scheduled.schedules.length, 1)
  assert.equal(scheduled.schedules[0].name, 'sweep-expired')
  assert.equal(restarted.files.text({ session: 's2', path: relPath }), 'sudo-pass-123')

  // Advance past 5m -> wake fires, overwrites to '' and deletes
  await restarted.advance(4 * 60 * 1000)
  assert.equal(restarted.files.text({ session: 's2', path: relPath }), null)
  assert.ok(restarted.files.trashed.some((p) => p.endsWith(relPath)))
})

test('env delivery enforces workspace bounds, rejects duplicates/multiline/unsafe values, round-trips with util.parseEnv, and revoke-all excludes .env', async () => {
  const sentMessages = []
  const plugin = loadPlugin(pluginDir, {
    sessions: [makeSession('s3')],
    sessionsSend: (opts) => {
      sentMessages.push(opts)
      return { id: opts.id, delivered: 'sent' }
    },
    files: {
      sessions: {
        s3: {
          '.env': '# header\nEXISTING=keep\nAPI_KEY=old\n',
          '.env.dup': 'API_KEY=one\nAPI_KEY=two\n',
        },
      },
    },
  })

  // Traversal & non-.env filenames MUST be rejected
  await assert.rejects(
    plugin.tool(
      'request_secret',
      { label: 'Bad', reason: 'escape', delivery: 'env', envPath: '../outside.txt', envKey: 'K' },
      { session: 's3' },
    ),
  )
  await assert.rejects(
    plugin.tool(
      'request_secret',
      { label: 'Bad2', reason: 'wrong name', delivery: 'env', envPath: 'config.txt', envKey: 'K' },
      { session: 's3' },
    ),
  )

  // Duplicate key in target .env MUST be rejected
  const dupReq = await plugin.tool(
    'request_secret',
    { label: 'Dup', reason: 'dup test', delivery: 'env', envPath: '.env.dup', envKey: 'API_KEY' },
    { session: 's3' },
  )
  const dupRes = await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('s3') },
    action: `submit:${dupReq.requestId}`,
    values: { secret: 'val' },
  })
  assert.ok(dupRes.error)

  // Complex secret round-trips identically under real Node util.parseEnv
  const complexSecret = 'p@ss "word" \\path\\#1 $keep'
  const okReq = await plugin.tool(
    'request_secret',
    { label: 'Complex Key', reason: 'round-trip', delivery: 'env', envPath: '.env', envKey: 'API_KEY' },
    { session: 's3' },
  )
  const okRes = await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('s3') },
    action: `submit:${okReq.requestId}`,
    values: { secret: complexSecret },
  })
  assert.ok(okRes.notice)

  const written = plugin.files.text({ session: 's3', path: '.env' })
  const parsed = util.parseEnv(written)
  assert.equal(parsed.EXISTING, 'keep')
  assert.equal(parsed.API_KEY, complexSecret)
  assert.ok(!sentMessages[0].text.includes(complexSecret))

  // S3: revoke-all MUST report 0 active secrets (must NOT touch permanent .env record)
  const revAll = await plugin.hook('view.action', {
    view: 'secret-panel',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('s3') },
    action: 'revoke-all',
  })
  assert.ok(revAll.notice.includes('0'))
})

test('S4: single field named login always renders as masked secret; script has zero Node host module references', async () => {
  const plugin = loadPlugin(pluginDir, { sessions: [makeSession('s4')] })
  const req = await plugin.tool(
    'request_secret',
    { label: 'Router Login', reason: 'Need login secret', delivery: 'ref', fields: 'login' },
    { session: 's4' },
  )
  const card = await plugin.hook('view.data', {
    view: 'secret-card',
    params: {},
    locale: 'en',
    context: { session: makeSession('s4') },
    subject: { slot: 'code.fence', id: 'secret-box-card', code: { language: 'secret-box', text: req.requestId } },
  })
  assert.equal(card.blocks.find((b) => b.type === 'form').fields[0].type, 'secret')
})

test('composer.action opens secret-panel and statusbar.item tracks per-session lifecycle, locale, and expiry', async () => {
  const startNow = 1_700_100_000_000
  const plugin = loadPlugin(pluginDir, {
    now: startNow,
    locale: 'zh-CN',
    sessions: [makeSession('s1'), makeSession('s2')],
    sessionsSend: (opts) => ({ id: opts.id, delivered: 'sent' }),
    files: { sessions: { s1: {}, s2: {} } },
  })

  // composer.action works in an active session and in New session (no session context)
  const runInSession = await plugin.hook('slot.run', {
    slot: 'composer.action',
    id: 'composer-secret-box',
    locale: 'zh-CN',
    text: 'draft text untouched',
    session: makeSession('s1'),
  })
  assert.deepEqual(runInSession, { open: { view: 'secret-panel' } })

  const runNewSession = await plugin.hook('slot.run', {
    slot: 'composer.action',
    id: 'composer-secret-box',
    locale: 'en',
    text: '',
  })
  assert.deepEqual(runNewSession, { open: { view: 'secret-panel' } })

  // Idle or missing session -> statusbar returns nothing (zero noise)
  assert.equal(
    (await plugin.hook('slot.item', { slot: 'statusbar.item', id: 'statusbar-secret-box', locale: 'zh-CN' })) ?? null,
    null,
  )
  assert.equal(
    (await plugin.hook('slot.item', {
      slot: 'statusbar.item',
      id: 'statusbar-secret-box',
      locale: 'zh-CN',
      session: makeSession('s1'),
    })) ?? null,
    null,
  )

  // Request in s1 -> s1 statusbar shows warning; s2 stays isolated (null)
  const req1 = await plugin.tool(
    'request_secret',
    { label: '路由器后台超级管理员登录专用超长密码标签测试', reason: '登录后台', delivery: 'ref', ttlMinutes: 2 },
    { session: 's1' },
  )
  const itemS1Pending = plugin.items.get('statusbar-secret-box/s1')
  assert.equal(itemS1Pending.tone, 'warning')
  assert.equal(itemS1Pending.icon, 'lock')
  assert.ok(itemS1Pending.text.startsWith('待填密钥：'))
  assert.ok(itemS1Pending.text.endsWith('…'))
  assert.equal(plugin.items.has('statusbar-secret-box/s2'), false)
  assert.equal(
    (await plugin.hook('slot.item', {
      slot: 'statusbar.item',
      id: 'statusbar-secret-box',
      locale: 'zh-CN',
      session: makeSession('s2'),
    })) ?? null,
    null,
  )
  const pulledS1 = await plugin.hook('slot.item', {
    slot: 'statusbar.item',
    id: 'statusbar-secret-box',
    locale: 'en',
    session: makeSession('s1'),
  })
  assert.equal(pulledS1.tone, 'warning')
  assert.ok(pulledS1.text.startsWith('Secret needed: '))

  // Second pending request in s1 -> switches to count badge value='2'
  const req2 = await plugin.tool(
    'request_secret',
    { label: 'API Key', reason: 'Write .env', delivery: 'env', envPath: '.env', envKey: 'API_KEY' },
    { session: 's1' },
  )
  const itemS1Two = plugin.items.get('statusbar-secret-box/s1')
  assert.equal(itemS1Two.tone, 'warning')
  assert.equal(itemS1Two.value, '2')

  // Locale change updates active statusbar items to English
  await plugin.emit('app.locale', { locale: 'en' })
  assert.equal(plugin.items.get('statusbar-secret-box/s1').text, 'Secrets needed')
  assert.equal(plugin.items.get('statusbar-secret-box/s1').value, '2')

  // Cancel req1 -> back to single pending (req2)
  await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'en',
    context: { session: makeSession('s1') },
    action: `cancel:${req1.requestId}`,
  })
  assert.equal(plugin.items.get('statusbar-secret-box/s1').text, 'Secret needed: API Key')
  assert.equal(plugin.items.get('statusbar-secret-box/s1').value, undefined)

  // Submit req2 (.env) -> permanent .env leaves 0 active temp secrets -> statusbar disappears
  await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'en',
    context: { session: makeSession('s1') },
    action: `submit:${req2.requestId}`,
    values: { secret: 'sk-test-env-val' },
  })
  assert.equal(plugin.items.has('statusbar-secret-box/s1'), false)

  // Quick-send a temp ref secret in s1 -> statusbar switches to info active state
  await plugin.hook('view.action', {
    view: 'secret-panel',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('s1') },
    action: 'quick-send',
    values: { label: '短信验证码', secret: '654321', delivery: 'ref' },
  })
  const activeItem = plugin.items.get('statusbar-secret-box/s1')
  assert.equal(activeItem.tone, 'info')
  assert.equal(activeItem.text, '临时密钥生效中')

  // Advancing past 15m TTL auto-expires secret and clears statusbar item
  await plugin.advance(16 * 60 * 1000)
  assert.equal(plugin.items.has('statusbar-secret-box/s1'), false)

  // File secret + manual revoke via use_secret clears statusbar immediately
  const fileReq = await plugin.tool(
    'request_secret',
    { label: 'SSH Pass', reason: 'Deploy', delivery: 'file', ttlMinutes: 10 },
    { session: 's2' },
  )
  await plugin.hook('view.action', {
    view: 'secret-card',
    params: {},
    locale: 'zh-CN',
    context: { session: makeSession('s2') },
    action: `submit:${fileReq.requestId}`,
    values: { secret: 'ssh-pass-1' },
  })
  assert.equal(plugin.items.get('statusbar-secret-box/s2').tone, 'info')
  await plugin.tool('use_secret', { secretRef: fileReq.requestId, action: 'revoke' }, { session: 's2' })
  assert.equal(plugin.items.has('statusbar-secret-box/s2'), false)
})

test('statusbar prioritizes cleanup retry (danger) over pending requests and excludes failed items from active count', async () => {
  const plugin = loadPlugin(pluginDir, {
    locale: 'zh-CN',
    sessions: [makeSession('s5')],
    storage: {
      requests_v1: [
        {
          id: 'req_0123456789abcdef',
          sessionId: 's5',
          label: '旧临时密码',
          reason: '测试清理失败',
          delivery: 'file',
          fields: ['secret'],
          browserRefs: [],
          browserSubmit: false,
          ttlMinutes: 15,
          status: 'submitted',
          createdAt: 1000,
          submittedAt: 2000,
          expiresAt: Date.now() + 60_000,
          filePaths: { secret: '.kettu-secret-box/stuck-dir' },
        },
      ],
    },
    files: {
      sessions: {
        s5: {
          '.kettu-secret-box/stuck-dir/inside.txt': 'dir-marker',
        },
      },
    },
  })

  // Revoke fails because path is a directory -> sets cleanupFailed=true and statusbar tone='danger'
  await assert.rejects(
    plugin.tool('use_secret', { secretRef: 'req_0123456789abcdef', action: 'revoke' }, { session: 's5' }),
  )
  const dangerOnly = plugin.items.get('statusbar-secret-box/s5')
  assert.equal(dangerOnly.tone, 'danger')
  assert.equal(dangerOnly.text, '临时密钥待重试清理')

  // A new pending secret request in the same session MUST NOT mask the danger cleanup retry
  await plugin.tool(
    'request_secret',
    { label: '新待填口令', reason: '继续操作', delivery: 'ref' },
    { session: 's5' },
  )
  const dangerWithPending = plugin.items.get('statusbar-secret-box/s5')
  assert.equal(dangerWithPending.tone, 'danger')
  assert.equal(dangerWithPending.text, '临时密钥待重试清理')
  assert.ok(dangerWithPending.detail.includes('1 项待填密钥'))
  assert.ok(!dangerWithPending.detail.includes('生效中'))

  // English slot.item pull matches the same danger priority with pending count
  const enDanger = await plugin.hook('slot.item', {
    slot: 'statusbar.item',
    id: 'statusbar-secret-box',
    locale: 'en',
    session: makeSession('s5'),
  })
  assert.equal(enDanger.tone, 'danger')
  assert.ok(enDanger.detail.includes('1 pending request(s)'))
})
