import path from 'node:path'
import { fingerprint } from './baseline'
import { isInside } from './paths'
import { findingsBase } from './scan'
import type { Finding, Priority, ScanResult } from './types'

const HEADINGS: Record<Exclude<Priority, 'info'>, string> = {
  high: 'HIGH    key exchange and encryption: harvest now, decrypt later',
  medium: 'MEDIUM  signatures and keys',
  low: 'LOW     symmetric crypto weakened by Grover',
}

interface Paint { bold: (s: string) => string; dim: (s: string) => string; red: (s: string) => string; yellow: (s: string) => string; cyan: (s: string) => string; green: (s: string) => string }

export function paint(color: boolean): Paint {
  const wrap = (code: number) => (s: string) => color ? `\x1b[${code}m${s}\x1b[0m` : s
  return { bold: wrap(1), dim: wrap(2), red: wrap(31), yellow: wrap(33), cyan: wrap(36), green: wrap(32) }
}

export function counts(findings: Finding[]): Record<Priority, number> {
  const c: Record<Priority, number> = { high: 0, medium: 0, low: 0, info: 0 }
  for (const f of findings) c[f.priority]++
  return c
}

/**
 * Where a finding's file is, as the person running the command would type it: relative to
 * cwd when it is inside it, absolute otherwise, so editors and grep-mode can open it.
 */
function displayPath(result: ScanResult, file: string, cwd: string): string {
  const abs = path.resolve(findingsBase(result.root), file)
  const rel = path.relative(cwd, abs)
  const shown = rel === '' || rel.startsWith('..') || path.isAbsolute(rel) ? abs : rel
  return shown.split(path.sep).join('/')
}

/**
 * The human-readable report. Every finding is one compiler-style `file:line:column: message`
 * line with no indentation, which Emacs grep-mode, Vim's quickfix and terminal link detection
 * all recognise. Headings start with `#`; snippet and fix go on indented lines below.
 */
/**
 * Findings of one priority grouped by message, the most frequent first (then by message), so a
 * large project reads as a short list of kinds of problem. Within a group the scan's order (file,
 * line) is kept, and every line still carries its message, so the output stays grep-style.
 */
function byMessage(findings: Finding[]): Finding[][] {
  const groups = new Map<string, Finding[]>()
  for (const f of findings) {
    const group = groups.get(f.message)
    if (group) group.push(f)
    else groups.set(f.message, [f])
  }
  return [...groups.values()].sort((a, b) => b.length - a.length || (a[0].message < b[0].message ? -1 : a[0].message > b[0].message ? 1 : 0))
}

export function formatText(result: ScanResult, color = false, cwd = process.cwd()): string {
  const p = paint(color)
  const tone: Record<Priority, (s: string) => string> = { high: p.red, medium: p.yellow, low: p.cyan, info: p.green }
  const where = (f: Finding) => `${displayPath(result, f.file, cwd)}:${f.line}:${f.column}:`
  const out: string[] = []
  out.push(p.dim(`# quantumsafe  ${result.filesScanned} files scanned in ${result.root}`))
  const c = counts(result.findings)

  const shownFixes = new Set<string>()
  for (const level of ['high', 'medium', 'low'] as const) {
    const items = result.findings.filter(f => f.priority === level)
    if (items.length === 0) continue
    out.push('', tone[level](p.bold(`# ${HEADINGS[level]}  (${items.length})`)))
    for (const group of byMessage(items)) {
      out.push('', tone[level](`## ${group[0].message}  (${group.length})`))
      for (const f of group) {
        out.push(`${p.bold(where(f))} ${f.message}`)
        out.push(`    ${p.dim(f.snippet)}`)
        if (f.fix && !shownFixes.has(f.fix)) {
          shownFixes.add(f.fix)
          out.push(`    ${tone[level]('→')} ${f.fix}`)
        }
      }
    }
  }

  const safe = result.findings.filter(f => f.priority === 'info')
  if (safe.length) {
    out.push('', p.green(p.bold(`# Already post-quantum  (${safe.length})`)))
    for (const group of byMessage(safe)) {
      out.push('', p.green(`## ${group[0].message}  (${group.length})`))
      for (const f of group) out.push(`${where(f)} ${f.message}`)
    }
  }

  out.push('')
  const b = result.baseline
  if (b) {
    out.push(p.dim(`# ${b.hidden} known finding${b.hidden === 1 ? '' : 's'} hidden by the baseline ${b.file}`))
    if (b.fixed) {
      // Rewriting the baseline from a narrower scan would lose the entries outside it
      const hint = isInside(result.root, path.dirname(path.resolve(cwd, b.file)))
        ? `: run --write-baseline ${b.file} to drop ${b.fixed === 1 ? 'it' : 'them'}`
        : ''
      out.push(p.dim(`# ${b.fixed} baseline entr${b.fixed === 1 ? 'y is' : 'ies are'} gone (fixed or moved)${hint}`))
    }
  }
  if (c.high + c.medium + c.low === 0) {
    out.push(p.green(p.bold(b ? '# No new quantum-vulnerable cryptography.' : '# No quantum-vulnerable cryptography found.')))
  } else {
    out.push(`# ${p.bold('Summary')}  ${p.red(`${c.high} high`)} · ${p.yellow(`${c.medium} medium`)} · ${p.cyan(`${c.low} low`)}${c.info ? ` · ${p.green(`${c.info} already post-quantum`)}` : ''}`)
  }
  return out.join('\n')
}

/** Where each rule is documented: a heading per rule id in docs/rules.md. */
export const RULES_DOC = 'https://github.com/FGuerreir0/quantumsafe/blob/main/docs/rules.md'

/** Version of the --json output's shape. Raised only on a breaking change (a field removed or changed). */
export const JSON_SCHEMA_VERSION = 1

/** The --json output: schemaVersion first, then the scan, then a summary of counts per priority. */
export function formatJson(result: ScanResult, version?: string): string {
  return JSON.stringify({
    schemaVersion: JSON_SCHEMA_VERSION,
    ...(version ? { tool: { name: 'quantumsafe', version } } : {}),
    ...result,
    summary: counts(result.findings),
  }, null, 2)
}

/** SARIF 2.1.0, for GitHub code scanning and other CI viewers. Post-quantum mentions are left out. */
export function formatSarif(result: ScanResult, version: string): string {
  const findings = result.findings.filter(f => f.priority !== 'info')
  const ruleIds = [...new Set(findings.map(f => f.rule))]
  const level = (p: Priority) => (p === 'high' ? 'error' : p === 'medium' ? 'warning' : 'note')
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'quantumsafe',
          version,
          informationUri: 'https://github.com/FGuerreir0/quantumsafe',
          rules: ruleIds.map(id => {
            const f = findings.find(x => x.rule === id)!
            return {
              id,
              name: id,
              shortDescription: { text: `Quantum-vulnerable cryptography (${f.category})` },
              help: { text: f.fix },
              helpUri: `${RULES_DOC}#${id}`,
              properties: { tags: ['security', 'cryptography', 'post-quantum'] },
            }
          }),
        },
      },
      results: findings.map(f => ({
        ruleId: f.rule,
        level: level(f.priority),
        message: { text: `${f.message}. ${f.fix}` },
        partialFingerprints: { 'quantumsafe/v1': fingerprint(f) },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.file },
            region: { startLine: f.line, startColumn: f.column },
          },
        }],
        properties: { algorithm: f.algorithm, category: f.category, priority: f.priority },
      })),
    }],
  }
  return JSON.stringify(sarif, null, 2)
}
