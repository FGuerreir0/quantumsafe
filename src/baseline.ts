// Baselines: record the findings a project already has, then report only new ones.
//
// A finding is matched by a fingerprint of its file, rule, algorithm and source line (with
// whitespace collapsed), not its line number, so code added above it doesn't make it new.
// Paths in the baseline are relative to the baseline file's folder, so it works whichever
// folder is scanned. Already post-quantum findings are never part of a baseline.

import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { isInside } from './paths'
import { findingsBase } from './scan'
import type { Finding, ScanResult } from './types'

export const BASELINE_FILE = 'quantumsafe-baseline.json'

export interface BaselineEntry {
  fingerprint: string
  /** For people reading the file; matching uses the fingerprint */
  file: string
  line: number
  rule: string
  message: string
}

export interface Baseline {
  tool: 'quantumsafe'
  schemaVersion: 1
  /** The quantumsafe version that wrote it */
  version: string
  findings: BaselineEntry[]
}

export class BaselineError extends Error {}

const toPosix = (p: string) => p.split(path.sep).join('/')

/** A stable id for a finding, given its path relative to some folder. */
export function fingerprint(f: Finding, file: string = f.file): string {
  const code = f.snippet.replace(/\s+/g, ' ').trim()
  return createHash('sha256').update([toPosix(file), f.rule, f.algorithm, f.category, code].join('\0')).digest('hex').slice(0, 16)
}

/** A finding's path relative to the baseline file's folder. */
function pathFromBaseline(result: ScanResult, f: Finding, baselineFile: string): string {
  const abs = path.resolve(findingsBase(result.root), f.file)
  return toPosix(path.relative(path.dirname(path.resolve(baselineFile)), abs))
}

/** The baseline for a scan, as the JSON to write to `baselineFile`. */
export function createBaseline(result: ScanResult, baselineFile: string, version: string): string {
  const baseline: Baseline = {
    tool: 'quantumsafe',
    schemaVersion: 1,
    version,
    findings: result.findings
      .filter(f => f.priority !== 'info')
      .map(f => {
        const file = pathFromBaseline(result, f, baselineFile)
        return { fingerprint: fingerprint(f, file), file, line: f.line, rule: f.rule, message: f.message }
      }),
  }
  return JSON.stringify(baseline, null, 2) + '\n'
}

export function readBaseline(file: string): Baseline {
  let raw: unknown
  try {
    raw = JSON.parse(fs.readFileSync(file, 'utf8'))
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new BaselineError(`baseline ${file} not found. Create it with: quantumsafe --write-baseline ${file}`)
    }
    throw new BaselineError(`baseline ${file}: ${(e as Error).message}`)
  }
  const b = raw as Partial<Baseline>
  if (!b || b.tool !== 'quantumsafe' || !Array.isArray(b.findings)) {
    throw new BaselineError(`${file} is not a quantumsafe baseline`)
  }
  if (b.schemaVersion !== 1) {
    throw new BaselineError(`${file} has baseline schema ${String(b.schemaVersion)}; this quantumsafe reads schema 1. Update quantumsafe or rewrite the baseline`)
  }
  return b as Baseline
}

/**
 * Leaves out the findings the baseline already has. A fingerprint listed twice hides two
 * findings, so a third copy of the same line still shows. Unmatched entries count as fixed
 * only when their file is under the scanned path: the others were not looked at.
 */
export function applyBaseline(result: ScanResult, baseline: Baseline, baselineFile: string): ScanResult {
  const left = new Map<string, number>()
  for (const e of baseline.findings) left.set(e.fingerprint, (left.get(e.fingerprint) ?? 0) + 1)
  let hidden = 0
  const findings = result.findings.filter(f => {
    if (f.priority === 'info') return true
    const fp = fingerprint(f, pathFromBaseline(result, f, baselineFile))
    const n = left.get(fp) ?? 0
    if (n === 0) return true
    left.set(fp, n - 1)
    hidden++
    return false
  })
  const dir = path.dirname(path.resolve(baselineFile))
  let fixed = 0
  for (const e of baseline.findings) {
    const n = left.get(e.fingerprint) ?? 0
    if (n === 0) continue
    left.set(e.fingerprint, n - 1)
    if (isInside(result.root, path.resolve(dir, e.file))) fixed++
  }
  return { ...result, findings, baseline: { file: baselineFile, hidden, fixed } }
}
