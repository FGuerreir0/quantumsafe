import { randomUUID } from 'node:crypto'
import path from 'node:path'
import type { Category, Finding, Priority, ScanResult } from './types'

const ORDER: Record<Priority, number> = { high: 0, medium: 1, low: 2, info: 3 }

const FUNCTIONS: Record<string, string[]> = {
  'key-agree': ['keygen'],
  pke: ['encrypt', 'decrypt'],
  signature: ['sign', 'verify'],
  'block-cipher': ['encrypt', 'decrypt'],
  kem: ['encapsulate', 'decapsulate'],
}

function primitive(category: Exclude<Category, 'key-material'>, algorithm: string): string {
  if (category === 'key-exchange') return 'key-agree'
  if (category === 'encryption') return 'pke'
  if (category === 'signature') return 'signature'
  if (category === 'symmetric') return 'block-cipher'
  if (/kem|kyber|sntrup/i.test(algorithm)) return 'kem'
  return /dsa|dilithium|slh|sphincs|falcon/i.test(algorithm) ? 'signature' : 'other'
}

/** NIST security category: 0 for what a quantum computer breaks or weakens, undefined when the name doesn't say. */
function quantumLevel(category: Category, algorithm: string): number | undefined {
  if (category !== 'post-quantum') return 0
  if (/768|65/.test(algorithm)) return 3
  if (/1024|87/.test(algorithm)) return 5
  if (/512|44/.test(algorithm)) return 1
  return undefined
}

function cryptoProperties(category: Category, algorithm: string) {
  if (category === 'key-material') return { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'key' } }
  const p = primitive(category, algorithm)
  return {
    assetType: 'algorithm',
    algorithmProperties: {
      primitive: p,
      cryptoFunctions: FUNCTIONS[p],
      executionEnvironment: 'software-plain-ram',
      certificationLevel: ['none'],
      nistQuantumSecurityLevel: quantumLevel(category, algorithm),
    },
  }
}

/** CycloneDX 1.6 CBOM: the inventory of the cryptography found, post-quantum included. */
export function formatCbom(result: ScanResult, version: string): string {
  const groups = new Map<string, Finding[]>()
  for (const f of result.findings) {
    const key = JSON.stringify([f.algorithm, f.category])
    const group = groups.get(key)
    if (group) group.push(f)
    else groups.set(key, [f])
  }
  // Within a group the most urgent finding comes first: it gives the priority and the fix
  const sorted = [...groups.values()]
    .map(g => g.sort((a, b) => ORDER[a.priority] - ORDER[b.priority] || a.file.localeCompare(b.file) || a.line - b.line || a.column - b.column))
    .sort(([a], [b]) => ORDER[a.priority] - ORDER[b.priority] || a.algorithm.localeCompare(b.algorithm) || a.category.localeCompare(b.category))

  const refs = new Set<string>()
  const components = sorted.map(group => {
    const { algorithm, category, priority } = group[0]
    const slug = `crypto/${category}/${algorithm.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`
    // Spellings such as "ML-KEM-768" and "ml-kem-768" share a slug, and a bom-ref must be unique
    let ref = slug
    for (let n = 2; refs.has(ref); n++) ref = `${slug}-${n}`
    refs.add(ref)
    const fix = group.find(f => f.fix)?.fix
    return {
      type: 'cryptographic-asset',
      name: algorithm,
      'bom-ref': ref,
      cryptoProperties: cryptoProperties(category, algorithm),
      evidence: {
        occurrences: group.map(f => ({ location: f.file, line: f.line, offset: f.column, additionalContext: f.message })),
      },
      properties: [
        { name: 'quantumsafe:priority', value: priority },
        { name: 'quantumsafe:rules', value: [...new Set(group.map(f => f.rule))].sort().join(',') },
        ...(fix ? [{ name: 'quantumsafe:fix', value: fix }] : []),
      ],
    }
  })

  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: { components: [{ type: 'application', name: 'quantumsafe', version }] },
      component: { type: 'application', name: path.basename(path.resolve(result.root)), 'bom-ref': 'scanned-project' },
    },
    components,
    dependencies: [{ ref: 'scanned-project', dependsOn: components.map(c => c['bom-ref']) }],
  }
  return JSON.stringify(bom, null, 2)
}
