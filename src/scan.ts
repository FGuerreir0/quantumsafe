import path from 'node:path'
import { PRIORITY } from './advice'
import { fileKind, listFiles, readText, type FileKind } from './files'
import { pemHit, sshKeyHit } from './keys'
import { PEM_BLOCK, RULES, SSH_PUBLIC_KEY, type Hit } from './rules'
import type { Finding, Priority, ScanOptions, ScanResult } from './types'

const IGNORE_MARK = /quantumsafe-ignore/
/** A line that is only a comment carrying the ignore mark: it applies to the next line */
const IGNORE_LINE = /^\s*(\/\/|#|\/\*|\*|--|;|<!--|rem\b).*quantumsafe-ignore/i

const ORDER: Record<Priority, number> = { high: 0, medium: 1, low: 2, info: 3 }

/** Offsets where each line starts, for turning a match index into line and column. */
function lineStarts(text: string): number[] {
  const starts = [0]
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1)
  return starts
}

function position(starts: number[], index: number): { line: number; column: number } {
  let lo = 0, hi = starts.length - 1
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1
    if (starts[mid] <= index) lo = mid
    else hi = mid - 1
  }
  return { line: lo + 1, column: index - starts[lo] + 1 }
}

function lineAt(text: string, starts: number[], line: number): string {
  const start = starts[line - 1]
  const end = line < starts.length ? starts[line] - 1 : text.length
  return text.slice(start, end).replace(/\r$/, '')
}

function cut(s: string, max = 140): string {
  const t = s.trim()
  return t.length > max ? t.slice(0, max - 1) + '…' : t
}

/**
 * Finds quantum-vulnerable (and already post-quantum) cryptography in one file's text.
 * `file` is only used to pick rules by file type and to label findings.
 */
export function scanText(text: string, file: string, kind: FileKind | null = fileKind(file), includeSafe = true): Finding[] {
  if (!kind) return []
  const starts = lineStarts(text)
  const findings: Finding[] = []
  const seen = new Set<string>()

  const add = (index: number, rule: string, hit: Hit, snippetOverride?: string): void => {
    if (hit.category === 'post-quantum' && !includeSafe) return
    const { line, column } = position(starts, index)
    const src = lineAt(text, starts, line)
    if (IGNORE_MARK.test(src) || (line > 1 && IGNORE_LINE.test(lineAt(text, starts, line - 1)))) return
    // One finding per line and algorithm; post-quantum mentions only once per file
    const k = hit.category === 'post-quantum' ? `pq:${hit.algorithm}` : `${line}:${hit.algorithm}:${hit.category}`
    if (seen.has(k)) return
    seen.add(k)
    findings.push({
      file, line, column, rule,
      algorithm: hit.algorithm,
      category: hit.category,
      priority: hit.priority ?? PRIORITY[hit.category],
      message: hit.message,
      fix: hit.fix ?? '',
      snippet: cut(snippetOverride ?? src),
    })
  }

  // Keys and certificates, in any text file
  for (const m of text.matchAll(PEM_BLOCK)) {
    const hit = pemHit(m[1], m[0], m[2])
    if (hit) add(m.index!, 'pem', hit, `-----BEGIN ${m[1]}-----`)
  }
  for (const m of text.matchAll(SSH_PUBLIC_KEY)) {
    add(m.index!, 'ssh-public-key', sshKeyHit(m[1]), `${m[1]} AAAA…`)
  }
  if (kind === 'keys' || kind === 'text') return findings

  for (const rule of RULES) {
    if (rule.langs !== 'all' && !rule.langs.includes(kind)) continue
    rule.pattern.lastIndex = 0
    for (const m of text.matchAll(rule.pattern)) {
      if (rule.lineFilter) {
        const { line } = position(starts, m.index!)
        if (!rule.lineFilter.test(lineAt(text, starts, line))) continue
      }
      const result = rule.hit(m as RegExpExecArray)
      if (!result) continue
      for (const hit of Array.isArray(result) ? result : [result]) add(m.index! + (hit.offset ?? 0), rule.id, hit)
    }
  }
  return findings
}

/** Scans a directory (or one file) and returns every finding, most urgent first. */
export function scan(target: string, options: ScanOptions = {}): ScanResult {
  const root = path.resolve(target)
  const maxSize = options.maxFileSize ?? 1024 * 1024
  const files = listFiles(root, options.ignoreDirs, options.useGitignore ?? true)
  const base = files.length === 1 && files[0] === root ? path.dirname(root) : root
  const findings: Finding[] = []
  let scanned = 0
  for (const file of files) {
    const text = readText(file, maxSize)
    if (text === null) continue
    scanned++
    const rel = path.relative(base, file).split(path.sep).join('/')
    findings.push(...scanText(text, rel, fileKind(file), options.includeSafe ?? true))
  }
  return { root, filesScanned: scanned, findings: sortFindings(findings) }
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) =>
    ORDER[a.priority] - ORDER[b.priority] || a.file.localeCompare(b.file) || a.line - b.line)
}
