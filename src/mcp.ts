// A minimal MCP (Model Context Protocol) server over stdio, written against the JSON-RPC
// wire format instead of the SDK so the package keeps zero runtime dependencies.

import { createInterface } from 'node:readline'
import path from 'node:path'
import { applyBaseline, readBaseline } from './baseline'
import { findConfig, loadConfig, scanOptionsFrom } from './config'
import { fileKind } from './files'
import { formatGuide, guideFor, GUIDE } from './guide'
import { counts } from './report'
import { isTargetExcluded, scan, scanText } from './scan'
import type { Finding } from './types'

const KNOWN_PROTOCOL_VERSIONS = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25']
const LATEST_PROTOCOL_VERSION = '2025-06-18'
const MAX_LISTED = 50

interface JsonRpcRequest {
  jsonrpc?: string
  id?: string | number | null
  method?: string
  params?: Record<string, unknown>
}

interface ToolDefinition {
  name: string
  description: string
  inputSchema: Record<string, unknown>
  handler: (args: Record<string, unknown>) => string
}

function listFindings(findings: Finding[], withLocation: boolean): string[] {
  const lines: string[] = []
  const fixes = new Set<string>()
  for (const f of findings.slice(0, MAX_LISTED)) {
    const where = withLocation ? `${f.file}:${f.line}  ` : `line ${f.line}  `
    lines.push(`[${f.priority.toUpperCase()}] ${where}${f.message}`)
    if (f.fix && !fixes.has(f.fix)) { fixes.add(f.fix); lines.push(`    → ${f.fix}`) }
  }
  if (findings.length > MAX_LISTED) lines.push(`… and ${findings.length - MAX_LISTED} more.`)
  return lines
}

function buildTools(): ToolDefinition[] {
  return [
    {
      name: 'check_code',
      description:
        'Check a piece of code for cryptography that quantum computers will break (RSA, ECDSA, ECDH, Ed25519, X25519, DH) ' +
        'and get the post-quantum replacement (ML-KEM, ML-DSA, hybrid TLS). Call it before writing or proposing code that ' +
        'generates keys, signs, encrypts with a public key, sets up key exchange, or configures TLS or SSH.',
      inputSchema: {
        type: 'object',
        properties: {
          code: { type: 'string', description: 'The source code or config to check' },
          filename: { type: 'string', description: 'A file name with the right extension, e.g. "server.ts", "main.go", "sshd_config". Decides which rules apply.' },
        },
        required: ['code', 'filename'],
      },
      handler: (args) => {
        const code = String(args.code ?? '')
        const filename = String(args.filename ?? '')
        if (!fileKind(filename)) return `quantumsafe doesn't know the file type of "${filename}". Use a name with a source or config extension (.ts, .py, .go, .java, .cs, .rs, .php, .rb, .sh, .conf, .pem…).`
        const findings = scanText(code, path.basename(filename))
        const bad = findings.filter(f => f.priority !== 'info')
        const safe = findings.filter(f => f.priority === 'info')
        if (bad.length === 0) {
          return safe.length
            ? `OK: no quantum-vulnerable cryptography. Already post-quantum: ${[...new Set(safe.map(f => f.algorithm))].join(', ')}.`
            : 'OK: no quantum-vulnerable cryptography found in this code.'
        }
        return [
          `Found ${bad.length} use(s) of quantum-vulnerable cryptography:`, '',
          ...listFindings(bad, false), '',
          'Prefer the post-quantum alternative. If the classical algorithm is required for interoperability, keep it, ' +
          'add a "quantumsafe-ignore" comment explaining why, and tell the user.',
        ].join('\n')
      },
    },
    {
      name: 'scan_project',
      description:
        'Scan a project folder for quantum-vulnerable cryptography, ranked by urgency: key exchange and encryption first ' +
        '(data recorded today can be decrypted later), then signatures and keys, then AES-128. Follows .gitignore and the ' +
        'project\'s quantumsafe.json (exclude, rules, baseline).',
      inputSchema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Folder or file to scan. Defaults to the current working directory.' },
        },
      },
      handler: (args) => {
        const target = typeof args.path === 'string' && args.path ? args.path : process.cwd()
        const found = findConfig(target)
        const loaded = found ? loadConfig(found) : null
        const options = scanOptionsFrom(loaded)
        if (isTargetExcluded(target, options)) return `${target} is excluded by quantumsafe.json; nothing was scanned.`
        let result = scan(target, options)
        if (loaded?.config.baseline) {
          const file = path.resolve(loaded.dir, loaded.config.baseline)
          result = applyBaseline(result, readBaseline(file), file)
        }
        const c = counts(result.findings)
        const bad = result.findings.filter(f => f.priority !== 'info')
        const head = `Scanned ${result.filesScanned} files in ${result.root}: ${c.high} high, ${c.medium} medium, ${c.low} low` +
          (c.info ? `, ${c.info} already post-quantum.` : '.') +
          (result.baseline ? ` ${result.baseline.hidden} known findings hidden by the baseline.` : '')
        if (bad.length === 0) return `${head}\nNo quantum-vulnerable cryptography found.`
        return [head, '', ...listFindings(bad, true)].join('\n')
      },
    },
    {
      name: 'migration_guide',
      description:
        'Where post-quantum algorithms are available for a language or platform: which library or API gives ML-KEM ' +
        'and ML-DSA, and how to enable hybrid post-quantum TLS or SSH.',
      inputSchema: {
        type: 'object',
        properties: {
          language: { type: 'string', description: `One of: ${Object.keys(GUIDE).join(', ')} (aliases like ts, node, golang, c#, nginx, openssh work too)` },
        },
        required: ['language'],
      },
      handler: (args) => {
        const g = guideFor(String(args.language ?? ''))
        if (!g) return `No guide for "${String(args.language ?? '')}". Available: ${Object.keys(GUIDE).join(', ')}.`
        return formatGuide(g.name, g.entry)
      },
    },
  ]
}

export async function runMcpServer(version: string): Promise<void> {
  const tools = buildTools()
  const byName = new Map(tools.map(t => [t.name, t]))

  // stdout is the protocol channel: nothing else may be written there
  const send = (msg: unknown): void => { process.stdout.write(JSON.stringify(msg) + '\n') }
  const respond = (id: string | number | null, result: unknown): void => send({ jsonrpc: '2.0', id, result })
  const fail = (id: string | number | null, code: number, message: string): void => send({ jsonrpc: '2.0', id, error: { code, message } })

  function handle(req: JsonRpcRequest): void {
    const { method, params = {} } = req
    const id = req.id ?? null
    const isNotification = req.id === undefined || req.id === null

    switch (method) {
      case 'initialize': {
        const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : null
        respond(id, {
          protocolVersion: requested && KNOWN_PROTOCOL_VERSIONS.includes(requested) ? requested : LATEST_PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: 'quantumsafe', version },
        })
        return
      }
      case 'notifications/initialized':
      case 'notifications/cancelled':
        return
      case 'ping':
        respond(id, {})
        return
      case 'tools/list':
        respond(id, { tools: tools.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })) })
        return
      case 'tools/call': {
        const name = typeof params.name === 'string' ? params.name : ''
        const tool = byName.get(name)
        if (!tool) { fail(id, -32602, `Unknown tool: ${name}`); return }
        try {
          respond(id, { content: [{ type: 'text', text: tool.handler((params.arguments ?? {}) as Record<string, unknown>) }] })
        } catch (err) {
          respond(id, { content: [{ type: 'text', text: `quantumsafe failed: ${(err as Error).message}` }], isError: true })
        }
        return
      }
      default:
        if (!isNotification) fail(id, -32601, `Method not found: ${method}`)
    }
  }

  const rl = createInterface({ input: process.stdin })
  rl.on('line', (line) => {
    const trimmed = line.trim()
    if (!trimmed) return
    let req: JsonRpcRequest
    try { req = JSON.parse(trimmed) as JsonRpcRequest } catch { fail(null, -32700, 'Parse error'); return }
    try { handle(req) } catch (err) { fail(req.id ?? null, -32603, (err as Error).message) }
  })
  await new Promise<void>((resolve) => { rl.on('close', () => resolve()) })
}
