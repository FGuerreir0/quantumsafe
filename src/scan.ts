import path from 'node:path'
import { PRIORITY } from './advice'
import fs from 'node:fs'
import { fileKind, isOwnFile, isOwnOutput, listFiles, readText, type FileKind } from './files'
import { compileExclude, type ExcludeMatcher } from './glob'
import { isInside } from './paths'
import { pemHit, sshKeyHit } from './keys'
import { PEM_BLOCK, RULES, SSH_PUBLIC_KEY, type Hit } from './rules'
import type { Finding, Priority, RuleSetting, ScanOptions, ScanResult } from './types'

const IGNORE_MARK = /quantumsafe-ignore/
/** A line that is only a comment carrying the ignore mark: it applies to the next line */
const IGNORE_LINE = /^\s*(\/\/|#|\/\*|\*|--|;|<!--|rem\b).*quantumsafe-ignore/i

/**
 * Whether a line holds nothing but a comment. "#" opens a preprocessor line in C, a private
 * field in JavaScript and an attribute in Rust and PHP, so it only counts where it comments.
 */
function isCommentLine(src: string, kind: FileKind): boolean {
  const s = src.trim()
  // A block comment that closes and is followed by code is not a comment line
  if (/^(\/\*|\*(?=\s|\/|$))/.test(s)) return !/\*\/\s*[^\s*/]/.test(s)
  if (/^(\/\/|--\s|<!--)/.test(s)) return true
  if (s.startsWith(';')) return kind === 'config'
  if (/^rem\s/i.test(s)) return kind === 'shell'
  if (s.startsWith('#')) return HASH_COMMENTS.has(kind) && !s.startsWith('#[') && !s.startsWith('#!')
  return false
}

const HASH_COMMENTS: ReadonlySet<FileKind> = new Set<FileKind>(['py', 'rb', 'shell', 'config', 'tf', 'php', 'manifest'])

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

/**
 * A PEM header and what can follow it as its body on one source line: base64, escaped or real
 * spaces, quotes and concatenation. Nothing follows the repetition, so it never backtracks.
 */
const PEM_ON_LINE = /(-----BEGIN [A-Z0-9 ]+-----)((?:(?:Proc-Type|DEK-Info): ?[A-Za-z0-9,-]{0,100}|[A-Za-z0-9+/=\\"'`., ])*)/g

/** Replaces the key in what PEM_ON_LINE matched with "…", keeping any code that comes after it. */
function redactPem(match: string, header: string, body: string, offset: number, line: string): string {
  let size = 0, end = 0, previous = 0, escapeEnd = -1, plus = false
  for (const m of body.matchAll(/\\[rn]|[A-Za-z0-9+/=]+/g)) {
    const run = m[0], start = m.index!, gap = body.slice(previous, start)
    previous = start + run.length
    if (run[0] === '\\') { escapeEnd = previous; continue }
    if (/^\++$/.test(run)) { plus = true; continue }
    const quoted = /["'`]/.test(body[start - 1] ?? '')
    const afterEscape = start === escapeEnd
    // An unquoted word joined on with + . or , is a variable, not part of the key
    const variable = !quoted && !afterEscape && (plus || /[.,]/.test(gap))
    plus = false
    // Key material: a long run, a wrapped line, or a short string that is only base64
    const fragment = quoted && /["'`]/.test(body[previous] ?? '') && !gap.includes(',')
    if (variable || !(run.length >= 16 || afterEscape || fragment)) continue
    size += run.length
    end = previous
  }
  // A few characters are a placeholder, not a key
  if (size < 16) return match
  if (line.startsWith('-----END', offset + match.length)) end = body.length
  return `${header}…${body.slice(end)}`
}

const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()

/**
 * A finding's snippet. Whitespace is collapsed before cutting, so reformatting a long line keeps
 * its baseline fingerprint. A key pasted on the line is left out: reports must not carry it, and
 * one that did would be reported again by the next scan.
 */
function cut(s: string, max = 140): string {
  const t = s
    .replace(/\s+/g, ' ').trim()
    .replace(PEM_ON_LINE, redactPem)
    .replace(/( AAAA)[0-9A-Za-z+/=]{20,}/g, '$1…')
  return t.length > max ? t.slice(0, max - 1) + '…' : t
}

/**
 * Finds quantum-vulnerable (and already post-quantum) cryptography in one file's text.
 * `file` is only used to pick rules by file type and to label findings. `rules` are the
 * config's rule settings: applied here, so that turning a rule off lets another rule that
 * matches the same line report it.
 */
export function scanText(text: string, file: string, kind: FileKind | null = fileKind(file), includeSafe = true, rules?: Record<string, RuleSetting>): Finding[] {
  if (!kind) return []
  const starts = lineStarts(text)
  const findings: Finding[] = []
  const seen = new Set<string>()

  // Kept for the last line asked about: a long line with many matches is read and tested once
  let last = { line: 0, src: '', skipped: false, comment: false }
  const at = (line: number) => {
    if (line !== last.line) {
      const src = lineAt(text, starts, line)
      const skipped = IGNORE_MARK.test(src) || (line > 1 && IGNORE_LINE.test(lineAt(text, starts, line - 1)))
      last = { line, src, skipped, comment: isCommentLine(src, kind) }
    }
    return last
  }

  const add = (index: number, rule: string, hit: Hit, snippetOverride?: string): void => {
    if (hit.category === 'post-quantum' && !includeSafe) return
    const { line, column } = position(starts, index)
    const { src, skipped, comment } = at(line)
    if (skipped) return
    // Keys count wherever they are pasted, comments included
    if (rule !== 'pem' && rule !== 'ssh-public-key' && comment) return
    // One finding per line and algorithm; post-quantum mentions only once per file
    const k = hit.category === 'post-quantum' ? `pq:${hit.algorithm}` : `${line}:${hit.algorithm}:${hit.category}`
    if (seen.has(k)) return
    seen.add(k)
    const priority = hit.priority ?? PRIORITY[hit.category]
    const setting = rules?.[rule]
    findings.push({
      file, line, column, rule,
      // Captured text can hold line breaks: one line each, so a report printed in CI can't start a
      // new line that the runner reads as a workflow command (::error::, ::stop-commands::, ...)
      algorithm: oneLine(hit.algorithm),
      category: hit.category,
      priority: setting && setting !== 'off' && priority !== 'info' ? setting : priority,
      message: oneLine(hit.message),
      fix: oneLine(hit.fix ?? ''),
      snippet: cut(snippetOverride ?? src),
    })
  }

  // Keys and certificates, in any text file
  if (rules?.pem !== 'off') {
    for (const m of text.matchAll(PEM_BLOCK)) {
      const hit = pemHit(m[1], m[2])
      if (hit) add(m.index!, 'pem', hit, `-----BEGIN ${m[1]}-----`)
    }
  }
  if (rules?.['ssh-public-key'] !== 'off') {
    for (const m of text.matchAll(SSH_PUBLIC_KEY)) {
      add(m.index!, 'ssh-public-key', sshKeyHit(m[1]), `${m[1]} AAAA…`)
    }
  }
  if (kind === 'keys' || kind === 'text') return findings

  for (const rule of RULES) {
    if (rules?.[rule.id] === 'off' || (rule.langs !== 'all' && !rule.langs.includes(kind))) continue
    rule.pattern.lastIndex = 0
    let filtered = 0, passes = false
    for (const m of text.matchAll(rule.pattern)) {
      if (rule.lineFilter) {
        const { line } = position(starts, m.index!)
        if (line !== filtered) { filtered = line; passes = rule.lineFilter.test(at(line).src) }
        if (!passes) continue
      }
      const result = rule.hit(m as RegExpExecArray)
      if (!result) continue
      for (const hit of Array.isArray(result) ? result : [result]) add(m.index! + (hit.offset ?? 0), rule.id, hit)
    }
  }
  return findings
}

/** Applies the config's rule settings: drops findings of rules set to "off", moves the others. */
export function applyRules(findings: Finding[], rules: Record<string, RuleSetting> | undefined): Finding[] {
  if (!rules || Object.keys(rules).length === 0) return findings
  const out: Finding[] = []
  for (const f of findings) {
    const setting = rules[f.rule]
    if (setting === 'off') continue
    out.push(setting && f.priority !== 'info' ? { ...f, priority: setting } : f)
  }
  return out
}

/** The folder findings' paths are relative to: the scanned folder, or a scanned file's folder. */
export function findingsBase(root: string): string {
  try { return fs.statSync(root).isFile() ? path.dirname(root) : root } catch { return root }
}

/** One matcher for `exclude` and `extraExclude`, or undefined when there are no patterns. */
function excludeMatcher(root: string, options: ScanOptions): ExcludeMatcher | undefined {
  const groups = [{ patterns: options.exclude ?? [], base: options.excludeBase ?? findingsBase(root) }, ...(options.extraExclude ?? [])]
  const matchers = groups.filter(g => g.patterns.length).map((g): ExcludeMatcher => {
    const match = compileExclude(g.patterns, g.base)
    // Name patterns apply to the path from the group's folder, as in the hook, so scanning a
    // folder or one file in it agree. Outside that folder, to the path from the scanned one
    return (abs, rel) => match(abs, isInside(g.base, abs) ? path.relative(g.base, abs) : rel)
  })
  return matchers.length ? (abs, rel) => matchers.some(m => m(abs, rel)) : undefined
}

/** Whether the file or folder to scan is itself excluded, so that nothing in it is read. */
export function isTargetExcluded(target: string, options: ScanOptions): boolean {
  const root = path.resolve(target)
  const rel = findingsBase(root) === root ? '' : path.basename(root)
  return excludeMatcher(root, options)?.(root, rel) ?? false
}

/** Scans a directory (or one file) and returns every finding, most urgent first. */
export function scan(target: string, options: ScanOptions = {}): ScanResult {
  const root = path.resolve(target)
  const maxSize = options.maxFileSize ?? 1024 * 1024
  const base = findingsBase(root)
  const exclude = excludeMatcher(root, options)
  const skip = new Set((options.skipFiles ?? []).map(f => path.resolve(f)))
  const files = listFiles(root, options.ignoreDirs, options.useGitignore ?? true, exclude)
  const findings: Finding[] = []
  let scanned = 0
  for (const file of files) {
    const text = readText(file, maxSize)
    if (text === null) continue
    // quantumsafe's own files list findings, so only keys and certificates are looked for in them
    const own = skip.has(file) || isOwnFile(file) || (/\.json$/i.test(file) && isOwnOutput(text))
    const rel = path.relative(base, file).split(path.sep).join('/')
    const found = scanText(text, rel, own ? 'keys' : fileKind(file), options.includeSafe ?? true, options.rules)
    if (!own || found.length) scanned++
    findings.push(...found)
  }
  return { root, filesScanned: scanned, findings: sortFindings(findings) }
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) =>
    ORDER[a.priority] - ORDER[b.priority] || a.file.localeCompare(b.file) || a.line - b.line)
}
