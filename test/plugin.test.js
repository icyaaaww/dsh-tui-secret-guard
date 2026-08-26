import assert from 'node:assert/strict'
import test from 'node:test'
import { apply, scanSecrets } from '../index.js'

function user(text) {
  return { source: { kind: 'user' }, content: [{ type: 'text', text }] }
}

function createContext({ mediated = true } = {}) {
  const listeners = new Map()
  const decisions = new Map()
  const statuses = []
  const effects = []
  const host = mediated ? {
    subscribeDecision(_ctx, event, listener) {
      decisions.set(event, listener)
      return () => decisions.delete(event)
    },
  } : undefined
  const status = {
    set(key, text) {
      statuses.push({ key, text })
      return () => {}
    },
  }
  return {
    listeners,
    decisions,
    statuses,
    on(event, listener) {
      listeners.set(event, listener)
    },
    get(service) {
      if (service === 'tuiPluginHost') return host
      if (service === 'tuiStatus') return status
      return undefined
    },
    effect(factory) {
      effects.push(factory())
    },
  }
}

test('detects provider credentials without returning secret material', () => {
  const secret = `sk-${'aB3'.repeat(12)}`
  const findings = scanSecrets(`Use this key: ${secret}`)
  assert.deepEqual(findings, ['OpenAI/DeepSeek API key'])
  assert.equal(findings.join(' ').includes(secret), false)
})

test('detects private keys and generic assigned credentials', () => {
  assert.deepEqual(scanSecrets('-----BEGIN OPENSSH PRIVATE KEY-----'), ['private key'])
  assert.deepEqual(
    scanSecrets('CLIENT_SECRET=Ab3def_Ghij456Klmno789Pqrst'),
    ['assigned secret'],
  )
})

test('ignores placeholders and normal technical prompts', () => {
  assert.deepEqual(scanSecrets('Set API_KEY=${DEEPSEEK_API_KEY} and explain the config.'), [])
  assert.deepEqual(scanSecrets('Use API_KEY=YOUR_API_KEY_HERE in the example.'), [])
  assert.deepEqual(scanSecrets('Review the token parser and password form.'), [])
})

test('can disable generic assignment detection', () => {
  assert.deepEqual(
    scanSecrets('PASSWORD=Ab3def_Ghij456Klmno789Pqrst', { genericAssignments: false }),
    [],
  )
})

test('mediated TUI decision blocks before delivery and does not echo the value', () => {
  const ctx = createContext()
  apply(ctx)
  const secret = `github_pat_${'Ab1_'.repeat(12)}`
  const decision = ctx.decisions.get('tui/input')({ text: secret })

  assert.equal(decision.cancel, true)
  assert.match(decision.reason, /GitHub token/u)
  assert.equal(decision.reason.includes(secret), false)
  assert.deepEqual(ctx.statuses.at(-1), { key: 'secret-guard', text: 'secret guard: blocked 1' })
})

test('pre-step fallback rejects a secret before the model request', () => {
  const ctx = createContext({ mediated: false })
  apply(ctx)
  const listener = ctx.listeners.get('agent/pre-step')
  const secret = `npm_${'Ab3'.repeat(12)}`
  const result = listener({ messages: [user(`publish with ${secret}`)] }, () => ({ kind: 'enter' }))
  assert.deepEqual(result, { kind: 'reject' })
})

test('pre-step fallback delegates unchanged for safe input', () => {
  const ctx = createContext({ mediated: false })
  apply(ctx)
  const listener = ctx.listeners.get('agent/pre-step')
  const delegated = { kind: 'enter', messages: [user('safe')] }
  assert.equal(listener({ messages: [user('Explain this function.')] }, () => delegated), delegated)
})

test('invalid generic length fails during configuration', () => {
  const ctx = createContext()
  assert.throws(() => apply(ctx, { minGenericLength: 7 }), /between 8 and 4096/u)
})
