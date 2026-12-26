// Claude Code hook. After an Edit or Write, scans only the code the agent just wrote and,
// if it chose quantum-vulnerable cryptography, tells the agent what to use instead.
//
// It never blocks the edit (it runs after it) and it fails open: any error means silence.
// Exit 2 on PostToolUse hands stderr back to the agent as feedback.

import path from 'node:path'
import { findConfig, loadConfig, type LoadedConfig } from './config'
import { fileKind } from './files'
import { compileExclude } from './glob'
import { scanText } from './scan'
import type { Finding } from './types'

const FEEDBACK = 2
const EDIT_TOOLS = new Set(['Edit', 'Write', 'MultiEdit'])

interface HookPayload {
  hook_event_name?: string
  tool_name?: string
  tool_input?: Record<string, unknown>
  cwd?: string
}

function readStdin(): Promise<string> {
  return new Promise((resolve) => {
    let data = ''
    process.stdin.setEncoding('utf8')
    process.stdin.on('data', (chunk: string) => { data += chunk })
    process.stdin.on('end', () => resolve(data))
    process.stdin.on('error', () => resolve(''))
  })
}

/** What the edit wrote and what it replaced: `content` for Write, `new_string` / `old_string` for Edit. */
export function editedText(input: Record<string, unknown> | undefined): { added: string; removed: string } {
  const added: string[] = []
  const removed: string[] = []
  if (input) {
    if (typeof input.content === 'string') added.push(input.content)
    if (typeof input.new_string === 'string') added.push(input.new_string)
    if (typeof input.old_string === 'string') removed.push(input.old_string)
    if (Array.isArray(input.edits)) {
      for (const e of input.edits as Array<{ new_string?: unknown; old_string?: unknown }>) {
        if (typeof e?.new_string === 'string') added.push(e.new_string)
        if (typeof e?.old_string === 'string') removed.push(e.old_string)
      }
    }
  }
  return { added: added.join('\n'), removed: removed.join('\n') }
}

/** The project's quantumsafe.json for a file, or null when there is none or it doesn't load. */
function configFor(file: string): LoadedConfig | null {
  try {
    const found = findConfig(path.dirname(path.resolve(file)))
    return found ? loadConfig(found) : null
  } catch {
    return null
  }
}

/**
 * Findings in the added text that the replaced text didn't already have, after the
 * project's quantumsafe.json (excluded files are silent, rule settings apply).
 */
export function newFindings(file: string, added: string, removed: string, config: LoadedConfig | null = configFor(file)): Finding[] {
  const kind = fileKind(file)
  if (!kind || !added) return []
  if (config?.config.exclude?.length) {
    const abs = path.resolve(file)
    if (compileExclude(config.config.exclude, config.dir)(abs, path.relative(config.dir, abs))) return []
  }
  const rules = config?.config.rules
  const before = new Set(scanText(removed, file, kind, true, rules).map(f => `${f.rule}:${f.algorithm}`))
  return scanText(added, file, kind, false, rules).filter(f => !before.has(`${f.rule}:${f.algorithm}`))
}

export function feedback(file: string, findings: Finding[]): string {
  const lines = [`quantumsafe: the code just written to ${file} uses cryptography that quantum computers will break.`, '']
  const fixes = new Set<string>()
  for (const f of findings) {
    lines.push(`  • ${f.message} (${f.priority} priority)`)
    if (f.fix) fixes.add(f.fix)
  }
  lines.push('', ...[...fixes].map(x => `  → ${x}`), '')
  lines.push(
    'Use the post-quantum alternative if the platform supports it. If the classical algorithm is required ' +
    '(interoperability with an existing system, a protocol that has no post-quantum option yet), keep it, ' +
    'add a "quantumsafe-ignore" comment on that line saying why, and mention it to the user.',
  )
  return lines.join('\n')
}

export async function runHook(): Promise<number> {
  try {
    if (process.env.QUANTUMSAFE_HOOK === 'off') return 0
    const raw = await readStdin()
    const payload = JSON.parse(raw || '{}') as HookPayload
    if (!EDIT_TOOLS.has(payload.tool_name ?? '')) return 0
    const filePath = typeof payload.tool_input?.file_path === 'string' ? payload.tool_input.file_path : ''
    if (!filePath) return 0

    const { added, removed } = editedText(payload.tool_input)
    const findings = newFindings(filePath, added, removed)
    if (findings.length === 0) return 0

    const shown = path.relative(payload.cwd ?? process.cwd(), filePath) || filePath
    process.stderr.write(feedback(shown.split(path.sep).join('/'), findings) + '\n')
    return FEEDBACK
  } catch {
    return 0
  }
}
