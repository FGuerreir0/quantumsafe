import { formatCbom, scanText } from '../src/index'
import type { Finding, ScanResult } from '../src/index'

let passed = 0
let failed = 0

function assert(condition: boolean, label: string, detail?: unknown): void {
  if (condition) {
    console.log(`  ✓ ${label}`)
    passed++
  } else {
    console.error(`  ✗ ${label}`)
    if (detail !== undefined) console.error('    ', JSON.stringify(detail, null, 2).split('\n').join('\n     '))
    failed++
  }
}

function section(name: string): void {
  console.log(`\n${name}`)
}

const finding = (algorithm: string, category: Finding['category'], priority: Finding['priority'], over: Partial<Finding> = {}): Finding => ({
  file: 'src/a.ts', line: 1, column: 1, rule: 'test-rule', algorithm, category, priority,
  message: `${algorithm} found`, fix: 'move on', snippet: '', ...over,
})

const cbom = (findings: Finding[]) => {
  const result: ScanResult = { root: '/tmp/my-project', filesScanned: 1, findings }
  return JSON.parse(formatCbom(result, '1.2.3'))
}

export function runCbomTests(): { passed: number; failed: number } {
  passed = 0
  failed = 0

  section('CBOM')
  {
    const bom = cbom([
      finding('RSA', 'signature', 'medium', { line: 3, column: 7, rule: 'b-rule' }),
      finding('RSA', 'signature', 'high', { file: 'src/b.ts', rule: 'a-rule', fix: 'urgent fix' }),
      finding('RSA', 'encryption', 'high'),
      finding('ECDH', 'key-exchange', 'high'),
      finding('AES-128', 'symmetric', 'low'),
      finding('RSA-2048', 'key-material', 'medium', { fix: '' }),
      finding('ML-KEM-768', 'post-quantum', 'info'),
      finding('ML-DSA-87', 'post-quantum', 'info'),
      finding('ml-dsa-87', 'post-quantum', 'info'),
      finding('SLH-DSA', 'post-quantum', 'info'),
    ])
    const get = (ref: string) => bom.components.find((c: any) => c['bom-ref'] === ref)
    const prop = (c: any, name: string) => c.properties.find((p: any) => p.name === name)?.value
    const algo = (ref: string) => get(ref).cryptoProperties.algorithmProperties

    assert(bom.bomFormat === 'CycloneDX' && bom.specVersion === '1.6' && bom.version === 1, 'CycloneDX 1.6 header')
    assert(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(bom.serialNumber), 'serialNumber is a UUID URN', bom.serialNumber)
    assert(bom.metadata.component.name === 'my-project' && bom.metadata.tools.components[0].version === '1.2.3', 'metadata names the project and the tool', bom.metadata)
    assert(bom.components.length === 9, 'one component per algorithm and category', bom.components.map((c: any) => c['bom-ref']))
    assert(bom.components.every((c: any) => c.type === 'cryptographic-asset'), 'components are cryptographic assets')

    const rsa = get('crypto/signature/rsa')
    assert(rsa.evidence.occurrences.length === 2, 'every occurrence of the pair is listed', rsa.evidence)
    assert(rsa.evidence.occurrences.some((o: any) => o.location === 'src/a.ts' && o.line === 3 && o.offset === 7 && o.additionalContext === 'RSA found'), 'occurrence has location, line, offset and message', rsa.evidence)
    assert(prop(rsa, 'quantumsafe:priority') === 'high', 'priority is the most urgent of the pair', rsa.properties)
    assert(prop(rsa, 'quantumsafe:rules') === 'a-rule,b-rule', 'rules are the distinct ids', rsa.properties)
    assert(prop(rsa, 'quantumsafe:fix') === 'urgent fix', 'fix comes from the most urgent finding')
    assert(prop(get('crypto/key-material/rsa-2048'), 'quantumsafe:fix') === undefined, 'no fix property when there is no fix')

    const material = get('crypto/key-material/rsa-2048').cryptoProperties
    assert(material.assetType === 'related-crypto-material' && material.relatedCryptoMaterialProperties.type === 'key', 'key material is a key', material)
    for (const [ref, primitive, functions] of [
      ['crypto/key-exchange/ecdh', 'key-agree', 'keygen'],
      ['crypto/encryption/rsa', 'pke', 'encrypt,decrypt'],
      ['crypto/signature/rsa', 'signature', 'sign,verify'],
      ['crypto/symmetric/aes-128', 'block-cipher', 'encrypt,decrypt'],
      ['crypto/post-quantum/ml-kem-768', 'kem', 'encapsulate,decapsulate'],
      ['crypto/post-quantum/ml-dsa-87', 'signature', 'sign,verify'],
    ]) {
      const a = algo(ref)
      assert(a.primitive === primitive && a.cryptoFunctions.join() === functions, `${ref} → ${primitive}`, a)
    }
    assert(algo('crypto/signature/rsa').nistQuantumSecurityLevel === 0, 'RSA has quantum security level 0')
    assert(algo('crypto/post-quantum/ml-kem-768').nistQuantumSecurityLevel === 3, 'ML-KEM-768 has level 3')
    assert(algo('crypto/post-quantum/ml-dsa-87').nistQuantumSecurityLevel === 5, 'ML-DSA-87 has level 5')
    assert(!('nistQuantumSecurityLevel' in algo('crypto/post-quantum/slh-dsa')), 'no level when the name has no parameter set')
    assert(!!get('crypto/post-quantum/ml-dsa-87-2'), 'spellings with the same slug get distinct bom-refs')

    const refs = bom.components.map((c: any) => c['bom-ref'])
    assert(bom.dependencies.length === 1 && bom.dependencies[0].ref === 'scanned-project' && bom.dependencies[0].dependsOn.join() === refs.join(), 'the project depends on every component', bom.dependencies)
    const priorities = bom.components.map((c: any) => prop(c, 'quantumsafe:priority'))
    assert(priorities.join() === 'high,high,high,medium,low,info,info,info,info', 'sorted by priority', priorities)
    assert(bom.components.slice(0, 3).map((c: any) => c.name).join() === 'ECDH,RSA,RSA', 'then by name')
  }
  {
    const bom = cbom(scanText(`const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })`, 'src/k.ts'))
    assert(bom.components.length > 0 && bom.components[0].evidence.occurrences[0].location === 'src/k.ts', 'scan findings become components', bom.components)
  }
  {
    const bom = cbom([])
    assert(Array.isArray(bom.components) && bom.components.length === 0 && bom.dependencies[0].dependsOn.length === 0, 'empty result → no components', bom)
  }

  return { passed, failed }
}
