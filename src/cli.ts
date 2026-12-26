import { randomBytes } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { applyBaseline, BaselineError, createBaseline, readBaseline } from './baseline'
import { ConfigError, findConfig, loadConfig, scanOptionsFrom, type LoadedConfig } from './config'
import { formatCbom } from './cbom'
import { runHook } from './hook'
import { runMcpServer } from './mcp'
import { isTargetExcluded, scan } from './scan'
import { counts, formatJson, formatSarif, formatText } from './report'
import type { Priority, ScanOptions } from './types'

declare const __VERSION__: string
const VERSION = typeof __VERSION__ === 'string' ? __VERSION__ : 'dev'

const HELP = `quantumsafe ${VERSION}
Finds the cryptography that quantum computers will break, and tells you what to move to.

Usage
  quantumsafe [path] [options]
  quantumsafe mcp        Run the MCP server (stdio)
  quantumsafe hook       Claude Code hook (reads the hook payload on stdin)

Options
  --json                   Print the findings as JSON
  --sarif                  Print SARIF 2.1.0 (GitHub code scanning)
  --cbom                   Print a CycloneDX 1.6 CBOM: every algorithm found, post-quantum
                           ones included; the baseline and --no-safe do not apply
  --fail-on <level>        Exit with 1 when a finding is at this level or above:
                           high (default), medium, low, never
  --no-safe                Leave out code that is already post-quantum
  --exclude <patterns>     Comma-separated files or folders to skip: vendor, *_test.go,
                           src/generated (with a slash: relative to where you run it)
  --ignore <dirs>          Comma-separated folder names to skip (same as --exclude with names)
  --all                    Also scan files that .gitignore excludes
  --baseline <file>        Report only findings that are not in this baseline
  --write-baseline <file>  Record the current findings as the baseline, and exit 0
  --no-baseline            Ignore the baseline set in quantumsafe.json
  --config <file>          Use this config instead of the nearest quantumsafe.json
  --no-config              Don't read any quantumsafe.json
  -h, --help               Show this help
  -v, --version            Show the version

Add the comment "quantumsafe-ignore" on a line, or the line above it, to skip it.

quantumsafe.json (looked for in the scanned folder and above it, up to the repository root)
  {
    "exclude": ["vendor", "**/testdata", "*_test.go"],
    "rules": { "aes-128": "off", "jwt-alg": "low" },
    "failOn": "medium",
    "baseline": "quantumsafe-baseline.json"
  }
Options given on the command line win over the config.

Priorities
  high    key exchange and encryption: data recorded today can be decrypted later
  medium  signatures and keys: plan the move, starting with long-lived keys
  low     AES-128 and 3DES, weakened by Grover's algorithm`

/**
 * Error text can quote quantumsafe.json or a baseline from the scanned repository: kept on one
 * line, so it can't start a line that a CI runner reads as a command (::error::, ::stop-commands::).
 */
const oneLine = (s: string): string => s.replace(/[\r\n]+/g, ' ')

function fail(message: string): never {
  process.stderr.write(`quantumsafe: ${oneLine(message)}\nRun quantumsafe --help for usage.\n`)
  process.exit(2)
}

function list(v: string | undefined, option: string): string[] {
  if (!v || v.startsWith('-')) fail(`${option} needs a comma-separated list`)
  return v.split(',').map(s => s.trim()).filter(Boolean)
}

function value(v: string | undefined, option: string): string {
  if (!v || v.startsWith('-')) fail(`${option} needs a file name`)
  return v
}

function main(argv: string[]): number {
  let target = '.'
  let format: 'text' | 'json' | 'sarif' | 'cbom' = 'text'
  let failOn: Priority | 'never' | undefined
  let includeSafe: boolean | undefined
  let useGitignore = true
  let configPath: string | undefined
  let useConfig = true
  let baselinePath: string | undefined
  let useBaseline = true
  let writeBaseline: string | undefined
  const ignoreDirs: string[] = []
  const exclude: string[] = []

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '-h' || a === '--help') { process.stdout.write(HELP + '\n'); return 0 }
    if (a === '-v' || a === '--version') { process.stdout.write(VERSION + '\n'); return 0 }
    if (a === '--json') format = 'json'
    else if (a === '--sarif') format = 'sarif'
    else if (a === '--cbom') format = 'cbom'
    else if (a === '--no-safe') includeSafe = false
    else if (a === '--all') useGitignore = false
    else if (a === '--fail-on') {
      const v = argv[++i]
      if (!['high', 'medium', 'low', 'never'].includes(v)) fail(`--fail-on takes high, medium, low or never, not "${v ?? ''}"`)
      failOn = v as Priority | 'never'
    } else if (a === '--ignore') ignoreDirs.push(...list(argv[++i], '--ignore'))
    else if (a === '--exclude') exclude.push(...list(argv[++i], '--exclude'))
    else if (a === '--baseline') baselinePath = value(argv[++i], '--baseline')
    else if (a === '--write-baseline') writeBaseline = value(argv[++i], '--write-baseline')
    else if (a === '--no-baseline') useBaseline = false
    else if (a === '--config') configPath = value(argv[++i], '--config')
    else if (a === '--no-config') useConfig = false
    else if (a.startsWith('-')) fail(`unknown option ${a}`)
    else target = a
  }

  if (!fs.existsSync(target)) fail(`no such file or directory: ${target}`)

  let loaded: LoadedConfig | null = null
  if (useConfig) {
    const file = configPath ?? findConfig(target)
    if (file) {
      try { loaded = loadConfig(file) } catch (e) { if (e instanceof ConfigError) fail(e.message); throw e }
    }
  }
  const fromConfig = scanOptionsFrom(loaded)
  const configBaseline = loaded?.config.baseline ? path.resolve(loaded.dir, loaded.config.baseline) : undefined
  const baseline = baselinePath ?? (useBaseline ? configBaseline : undefined)
  const skipFiles = [...(fromConfig.skipFiles ?? []), ...[baseline, writeBaseline].filter((f): f is string => !!f).map(f => path.resolve(f))]

  // Config patterns are anchored at the config's folder, --exclude ones where it is run
  const options: ScanOptions = {
    ...fromConfig,
    ignoreDirs,
    useGitignore,
    extraExclude: [{ patterns: exclude, base: process.cwd() }],
    // A CBOM is an inventory: it always lists what is already post-quantum
    includeSafe: format === 'cbom' ? true : includeSafe ?? fromConfig.includeSafe,
    skipFiles,
  }
  // On stderr, so --json, --sarif and --cbom output stay valid
  if (isTargetExcluded(target, options)) {
    // Writing an empty baseline here would silently replace a good one
    if (writeBaseline) fail(`${target} is excluded by quantumsafe.json (or --exclude); not writing an empty baseline to ${writeBaseline}`)
    process.stderr.write(`quantumsafe: ${target} is excluded by quantumsafe.json (or --exclude); nothing was scanned\n`)
  }
  let result = scan(target, options)

  if (writeBaseline) {
    fs.mkdirSync(path.dirname(path.resolve(writeBaseline)), { recursive: true })
    fs.writeFileSync(writeBaseline, createBaseline(result, writeBaseline, VERSION))
    const n = result.findings.filter(f => f.priority !== 'info').length
    process.stdout.write(`quantumsafe: wrote ${n} finding${n === 1 ? '' : 's'} to the baseline ${writeBaseline}\n`)
    return 0
  }

  // ...and everything found, so the baseline doesn't apply to it
  if (baseline && format !== 'cbom') {
    const shown = baselinePath ?? path.relative(process.cwd(), baseline) ?? baseline
    try {
      result = applyBaseline(result, readBaseline(baseline), shown)
    } catch (e) {
      if (e instanceof BaselineError) fail(e.message)
      throw e
    }
  }

  const color = format === 'text' && process.stdout.isTTY && !process.env.NO_COLOR
  const output = format === 'json' ? formatJson(result, VERSION) : format === 'sarif' ? formatSarif(result, VERSION) : format === 'cbom' ? formatCbom(result, VERSION) : formatText(result, color)
  // In GitHub Actions the runner reads any line starting with :: as a command. Snippets and file
  // names come from the scanned repository, so text output is fenced off with stop-commands.
  // JSON, SARIF and CBOM escape line breaks and never start a line with ::
  if (format === 'text' && process.env.GITHUB_ACTIONS === 'true') {
    const token = randomBytes(16).toString('hex')
    process.stdout.write(`::stop-commands::${token}\n${output}\n::${token}::\n`)
  } else {
    process.stdout.write(output + '\n')
  }

  const level = failOn ?? loaded?.config.failOn ?? 'high'
  if (level === 'never') return 0
  const c = counts(result.findings)
  const levels: Priority[] = level === 'high' ? ['high'] : level === 'medium' ? ['high', 'medium'] : ['high', 'medium', 'low']
  return levels.some(l => c[l] > 0) ? 1 : 0
}

const args = process.argv.slice(2)
if (args[0] === 'hook') {
  runHook().then(code => { process.exitCode = code })
} else if (args[0] === 'mcp') {
  runMcpServer(VERSION).then(() => { process.exitCode = 0 })
} else {
  // An unexpected error must not exit 1, which means "findings"
  try {
    process.exitCode = main(args)
  } catch (e) {
    process.stderr.write(`quantumsafe: ${oneLine((e as Error).message)}\n`)
    process.exitCode = 2
  }
}
