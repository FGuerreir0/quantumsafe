// Precision and speed benchmark against real public repositories (bench/repos.json).
//
// Clones each repo at its pinned tag into a cache outside this repo, scans it, and writes
// bench/results.md (counts and timings) and bench/samples.json (findings to judge by hand).

import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { fileKind, listFiles, readText } from '../src/files'
import { scan, scanText } from '../src/index'
import type { Finding } from '../src/index'

interface Repo { name: string; tag: string; ecosystem: string }
interface Result {
  repo: Repo
  filesScanned: number
  ms: number
  findings: Finding[]
  slowest: { file: string; ms: number }[]
}

const SAMPLES_PER_RULE = 8
const SLOW_REPO_MS = 5000

const here = path.dirname(fileURLToPath(import.meta.url))
const cache = process.env.QUANTUMSAFE_BENCH_DIR || path.join(os.tmpdir(), 'quantumsafe-bench')
const repos: Repo[] = JSON.parse(fs.readFileSync(path.join(here, 'repos.json'), 'utf8'))

/** The repo's clone in the cache, made on first use. */
function checkout(repo: Repo): string {
  const dir = path.join(cache, `${repo.name}@${repo.tag}`.replace(/[\\/]/g, '__'))
  if (fs.existsSync(dir)) return dir
  const partial = `${dir}.partial`
  fs.rmSync(partial, { recursive: true, force: true })
  execFileSync('git', [
    '-c', 'core.autocrlf=false', '-c', 'core.longpaths=true', '-c', 'advice.detachedHead=false',
    'clone', '--quiet', '--depth', '1', '--branch', repo.tag, `https://github.com/${repo.name}.git`, partial,
  ], { stdio: 'inherit' })
  fs.renameSync(partial, dir)
  return dir
}

/** Times each file on its own, to find what makes a slow repo slow. */
function slowestFiles(dir: string): Result['slowest'] {
  const times: Result['slowest'] = []
  for (const file of listFiles(dir, [], false)) {
    const start = performance.now()
    const text = readText(file, 1024 * 1024)
    if (text === null) continue
    const rel = path.relative(dir, file).split(path.sep).join('/')
    scanText(text, rel, fileKind(file))
    times.push({ file: rel, ms: Math.round(performance.now() - start) })
  }
  return times.sort((a, b) => b.ms - a.ms).slice(0, 5)
}

function countBy(findings: Finding[], key: (f: Finding) => string): [string, number][] {
  const n = new Map<string, number>()
  for (const f of findings) n.set(key(f), (n.get(key(f)) ?? 0) + 1)
  return [...n].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
}

const PRIORITIES = ['high', 'medium', 'low', 'info'] as const

function table(head: string[], rows: (string | number)[][]): string {
  return [head, head.map(() => '---'), ...rows].map(r => `| ${r.join(' | ')} |`).join('\n')
}

function priorityCounts(findings: Finding[]): number[] {
  return PRIORITIES.map(p => findings.filter(f => f.priority === p).length)
}

function report(results: Result[]): string {
  const all = results.flatMap(r => r.findings)
  const files = results.reduce((n, r) => n + r.filesScanned, 0)
  const ms = results.reduce((n, r) => n + r.ms, 0)
  const out = [
    '# Benchmark results',
    '',
    'Written by `npm run bench`; do not edit by hand.',
    '',
    '## Totals',
    '',
    table(['Repo', 'Ref', 'Files', 'ms', ...PRIORITIES, 'Findings'], [
      ...results.map(r => [r.repo.name, r.repo.tag, r.filesScanned, r.ms, ...priorityCounts(r.findings), r.findings.length]),
      ['**Total**', '', files, ms, ...priorityCounts(all), all.length],
    ]),
    '',
    '## Findings per rule',
    '',
    table(['Rule', 'Findings', 'Repos'], countBy(all, f => f.rule).map(([rule, n]) =>
      [rule, n, results.filter(r => r.findings.some(f => f.rule === rule)).length])),
  ]
  for (const r of results) {
    out.push('', `## ${r.repo.name} (${r.repo.tag})`, '',
      `${r.repo.ecosystem}. ${r.filesScanned} files in ${r.ms} ms.`, '',
      r.findings.length ? table(['Rule', 'Findings'], countBy(r.findings, f => f.rule)) : 'No findings.')
    if (r.slowest.length) out.push('', 'Slowest files:', '', table(['File', 'ms'], r.slowest.map(s => [s.file, s.ms])))
  }
  return out.join('\n') + '\n'
}

/** Up to 8 findings per rule, taking turns between repos and spreading over each repo's files. */
function samples(results: Result[]) {
  const rules = [...new Set(results.flatMap(r => r.findings.map(f => f.rule)))].sort()
  return Object.fromEntries(rules.map(rule => {
    const pools = results.map(r => {
      const found = r.findings.filter(f => f.rule === rule)
        .sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)
      const step = Math.max(1, found.length / SAMPLES_PER_RULE)
      return Array.from({ length: Math.min(found.length, SAMPLES_PER_RULE) }, (_, i) => found[Math.floor(i * step)])
        .map(f => ({ repo: r.repo.name, file: f.file, line: f.line, algorithm: f.algorithm, snippet: f.snippet }))
    })
    const picked: (typeof pools)[number] = []
    for (let i = 0; i < SAMPLES_PER_RULE; i++) {
      for (const pool of pools) if (pool[i] && picked.length < SAMPLES_PER_RULE) picked.push(pool[i])
    }
    return [rule, picked]
  }))
}

fs.mkdirSync(cache, { recursive: true })
const results: Result[] = []
for (const repo of repos) {
  let dir: string
  try {
    dir = checkout(repo)
  } catch (e) {
    console.error(`${repo.name}: clone failed, skipped (${(e as Error).message})`)
    process.exitCode = 1
    continue
  }
  const start = performance.now()
  const { filesScanned, findings } = scan(dir, { useGitignore: false })
  const ms = Math.round(performance.now() - start)
  const result: Result = { repo, filesScanned, ms, findings, slowest: ms > SLOW_REPO_MS ? slowestFiles(dir) : [] }
  results.push(result)

  console.log(`\n${repo.name}@${repo.tag}: ${filesScanned} files, ${ms} ms`)
  console.log(`  priority: ${PRIORITIES.map((p, i) => `${p} ${priorityCounts(findings)[i]}`).join(', ')}`)
  console.log(`  rules: ${countBy(findings, f => f.rule).map(([r, n]) => `${r} ${n}`).join(', ') || 'none'}`)
  for (const s of result.slowest) console.log(`  slow: ${s.file} ${s.ms} ms`)
}

fs.writeFileSync(path.join(here, 'results.md'), report(results))
fs.writeFileSync(path.join(here, 'samples.json'), JSON.stringify(samples(results), null, 2) + '\n')
console.log(`\nWrote bench/results.md and bench/samples.json (clones in ${cache})`)
