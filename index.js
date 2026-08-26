import Schema from '@deepseek-ai/schemastery'

export const name = 'dsh-tui-secret-guard'

const DEFAULT_MIN_GENERIC_LENGTH = 24

export const Config = Schema.object({
  enabled: Schema.boolean().default(true),
  genericAssignments: Schema.boolean().default(true),
  minGenericLength: Schema.number().default(DEFAULT_MIN_GENERIC_LENGTH),
  showStatus: Schema.boolean().default(true),
})

const PROVIDER_RULES = Object.freeze([
  ['private key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/iu],
  ['AWS access key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/u],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})\b/u],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{32,}\b/u],
  ['OpenAI/DeepSeek API key', /\bsk-[A-Za-z0-9]{32,}\b/u],
  ['Google API key', /\bAIza[A-Za-z0-9_-]{35}\b/u],
  ['Slack token', /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/u],
  ['Stripe live key', /\b[rs]k_live_[A-Za-z0-9]{20,}\b/u],
  ['npm access token', /\bnpm_[A-Za-z0-9]{32,}\b/u],
])

const GENERIC_ASSIGNMENT = /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|password|passwd)\b\s*(?:=|:)\s*["']?([^\s"'`,;]{8,})/giu
const PLACEHOLDER = /^(?:x{8,}|\*{8,}|redacted|masked|example|sample|placeholder|changeme|your[_-]|<[^>]+>|\$\{[^}]+\})/iu

function positiveInteger(value, field) {
  if (!Number.isInteger(value) || value < 8 || value > 4096) {
    throw new Error(`dsh-tui-secret-guard: \`${field}\` must be an integer between 8 and 4096`)
  }
  return value
}

function isLikelyCredential(value, minLength) {
  if (value.length < minLength || PLACEHOLDER.test(value)) return false
  const normalized = value.toLowerCase()
  if (normalized.includes('process.env') || normalized.includes('import.meta.env')) return false
  return new Set(value).size >= 8
}

/**
 * Return credential categories without retaining or returning matched values.
 * @param {string} text
 * @param {{ genericAssignments?: boolean, minGenericLength?: number }} [options]
 * @returns {string[]}
 */
export function scanSecrets(text, options = {}) {
  if (typeof text !== 'string' || text.length === 0) return []
  const minGenericLength = positiveInteger(
    options.minGenericLength ?? DEFAULT_MIN_GENERIC_LENGTH,
    'minGenericLength',
  )
  const findings = new Set()

  for (const [label, pattern] of PROVIDER_RULES) {
    if (pattern.test(text)) findings.add(label)
  }

  if (options.genericAssignments ?? true) {
    for (const match of text.matchAll(GENERIC_ASSIGNMENT)) {
      if (isLikelyCredential(match[1] ?? '', minGenericLength)) findings.add('assigned secret')
    }
  }

  return [...findings]
}

function userMessageText(messages) {
  if (!Array.isArray(messages)) return ''
  for (let index = messages.length - 1; index >= 0; index -= 1) {
    const message = messages[index]
    if (message?.source?.kind !== 'user' || !Array.isArray(message.content)) continue
    return message.content
      .filter(block => block?.type === 'text' && typeof block.text === 'string')
      .map(block => block.text)
      .join('\n')
  }
  return ''
}

function reasonFor(findings) {
  return `Secret Guard blocked this input (${findings.join(', ')}). Remove or redact the credential and retry.`
}

/** Install the input guard and its pre-step compatibility fallback. */
export function apply(ctx, config = {}) {
  const enabled = config.enabled ?? true
  const genericAssignments = config.genericAssignments ?? true
  const minGenericLength = positiveInteger(
    config.minGenericLength ?? DEFAULT_MIN_GENERIC_LENGTH,
    'minGenericLength',
  )
  const showStatus = config.showStatus ?? true
  if (!enabled) return

  let blocked = 0
  let clearStatus
  const status = ctx.get?.('tuiStatus', false)

  function updateStatus() {
    if (!showStatus || typeof status?.set !== 'function') return
    clearStatus?.()
    clearStatus = status.set('secret-guard', blocked === 0 ? 'secret guard: armed' : `secret guard: blocked ${blocked}`)
  }

  function inspect(text) {
    const findings = scanSecrets(text, { genericAssignments, minGenericLength })
    if (findings.length > 0) {
      blocked += 1
      updateStatus()
    }
    return findings
  }

  updateStatus()
  if (typeof ctx.effect === 'function') {
    ctx.effect(() => () => clearStatus?.(), 'dsh-tui-secret-guard status')
  }

  const host = ctx.get?.('tuiPluginHost', false)
  if (typeof host?.subscribeDecision === 'function') {
    try {
      const release = host.subscribeDecision(
        ctx,
        'tui/input',
        payload => {
          const findings = inspect(typeof payload.text === 'string' ? payload.text : '')
          return findings.length > 0 ? { cancel: true, reason: reasonFor(findings) } : undefined
        },
        { scope: 'tui/input', order: '10-secret-guard' },
      )
      if (typeof ctx.effect === 'function') {
        ctx.effect(() => () => release(), 'dsh-tui-secret-guard decision subscription')
      }
    } catch {
      // Hosts predating loader-owned Component admission use the pre-step path below.
    }
  }

  ctx.on('agent/pre-step', (payload, next) => {
    const findings = inspect(userMessageText(payload?.messages))
    if (findings.length > 0) return { kind: 'reject' }
    return next()
  })
}
