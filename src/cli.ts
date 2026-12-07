import fs from 'node:fs'
import { runHook } from './hook'
import { runMcpServer } from './mcp'
import { scan } from './scan'
import { counts, formatJson, formatSarif, formatText } from './report'
import type { Priority } from './types'

declare const __VERSION__: string
const VERSION = typeof __VERSION__ === 'string' ? __VERSION__ : 'dev'

const HELP = `quantumsafe ${VERSION}
Finds the cryptography that quantum computers will break, and tells you what to move to.

Usage
  quantumsafe [path] [options]
  quantumsafe mcp        Run the MCP server (stdio)
  quantumsafe hook       Claude Code hook (reads the hook payload on stdin)

Options
  --json                 Print the findings as JSON
  --sarif                Print SARIF 2.1.0 (GitHub code scanning)
  --fail-on <level>      Exit with 1 when a finding is at this level or above:
                         high (default), medium, low, never
  --no-safe              Leave out code that is already post-quantum
  --ignore <dirs>        Comma-separated directory names to skip, on top of the defaults
  --all                  Also scan files that .gitignore excludes
  -h, --help             Show this help
  -v, --version          Show the version

Add the comment "quantumsafe-ignore" on a line, or the line above it, to skip it.

Priorities
  high    key exchange and encryption: data recorded today can be decrypted later
  medium  signatures and keys: plan the move, starting with long-lived keys
  low     AES-128 and 3DES, weakened by Grover's algorithm`

function fail(message: string): never {
  process.stderr.write(`quantumsafe: ${message}\nRun quantumsafe --help for usage.\n`)
  process.exit(2)
}

function main(argv: string[]): number {
  let target = '.'
  let format: 'text' | 'json' | 'sarif' = 'text'
  let failOn: Priority | 'never' = 'high'
  let includeSafe = true
  let useGitignore = true
  const ignoreDirs: string[] = []

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '-h' || a === '--help') { process.stdout.write(HELP + '\n'); return 0 }
    if (a === '-v' || a === '--version') { process.stdout.write(VERSION + '\n'); return 0 }
    if (a === '--json') format = 'json'
    else if (a === '--sarif') format = 'sarif'
    else if (a === '--no-safe') includeSafe = false
    else if (a === '--all') useGitignore = false
    else if (a === '--fail-on') {
      const v = argv[++i]
      if (!['high', 'medium', 'low', 'never'].includes(v)) fail(`--fail-on takes high, medium, low or never, not "${v ?? ''}"`)
      failOn = v as Priority | 'never'
    } else if (a === '--ignore') {
      const v = argv[++i]
      if (!v) fail('--ignore needs a comma-separated list of directory names')
      ignoreDirs.push(...v.split(',').map(s => s.trim()).filter(Boolean))
    } else if (a.startsWith('-')) fail(`unknown option ${a}`)
    else target = a
  }

  if (!fs.existsSync(target)) fail(`no such file or directory: ${target}`)

  const result = scan(target, { ignoreDirs, includeSafe, useGitignore })
  const color = format === 'text' && process.stdout.isTTY && !process.env.NO_COLOR
  const output = format === 'json' ? formatJson(result) : format === 'sarif' ? formatSarif(result, VERSION) : formatText(result, color)
  process.stdout.write(output + '\n')

  if (failOn === 'never') return 0
  const c = counts(result.findings)
  const levels: Priority[] = failOn === 'high' ? ['high'] : failOn === 'medium' ? ['high', 'medium'] : ['high', 'medium', 'low']
  return levels.some(l => c[l] > 0) ? 1 : 0
}

const args = process.argv.slice(2)
if (args[0] === 'hook') {
  runHook().then(code => { process.exitCode = code })
} else if (args[0] === 'mcp') {
  runMcpServer(VERSION).then(() => { process.exitCode = 0 })
} else {
  process.exitCode = main(args)
}
