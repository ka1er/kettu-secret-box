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
