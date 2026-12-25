import { scan, scanText, classify, formatSarif, formatText } from '../src/index'
import type { Finding } from '../src/index'
import { generateKeyPairSync } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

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

const has = (fs: Finding[], pred: (f: Finding) => boolean) => fs.some(pred)
const scanOne = (file: string, code: string) => scanText(code, file)

// ── classify ──────────────────────────────────────────────────────────────────
section('classify')
assert(classify('rsa')?.algorithm === 'RSA', 'rsa → RSA')
assert(classify('RSA-OAEP')?.category === 'encryption', 'RSA-OAEP → encryption')
assert(classify('SHA256withECDSA')?.algorithm === 'ECDSA', 'SHA256withECDSA → ECDSA')
assert(classify('X25519')?.category === 'key-exchange', 'X25519 → key exchange')
assert(classify('rsa:4096')?.algorithm === 'RSA-4096', 'rsa:4096 → RSA-4096')
assert(classify('ML-KEM-768')?.category === 'post-quantum', 'ML-KEM-768 → post-quantum')
assert(classify('Kyber768')?.category === 'post-quantum', 'Kyber768 → post-quantum')
assert(classify('AES') === null, 'AES → not public-key')

// ── JavaScript / TypeScript ───────────────────────────────────────────────────
section('JavaScript / TypeScript')
{
  const f = scanOne('src/crypto.ts', [
    `import { generateKeyPairSync, publicEncrypt, createECDH } from 'node:crypto'`,
    `const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })`,
    `const secret = publicEncrypt(pub, data)`,
    `const ecdh = createECDH('prime256v1')`,
    `await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])`,
    `const token = jwt.sign(payload, key, { algorithm: 'RS256' })`,
    `const label = 'RS256'`,
    `const c = createCipheriv('aes-128-gcm', k, iv)`,
    `const d = createCipheriv('aes-256-gcm', k, iv)`,
  ].join('\n'))
  assert(has(f, x => x.rule === 'js-keygen' && x.algorithm === 'RSA' && x.line === 2), 'generateKeyPairSync("rsa") found on line 2', f)
  assert(has(f, x => x.category === 'encryption' && x.priority === 'high' && x.line === 3), 'publicEncrypt is high-priority encryption')
  assert(has(f, x => x.algorithm === 'ECDH' && x.priority === 'high'), 'createECDH is high-priority key exchange')
  assert(has(f, x => x.rule === 'js-webcrypto' && x.algorithm === 'ECDSA'), 'Web Crypto ECDSA found')
  assert(has(f, x => x.rule === 'jwt-alg' && x.line === 6), 'JWT RS256 on a jwt.sign line found')
  assert(!has(f, x => x.rule === 'jwt-alg' && x.line === 7), 'a bare "RS256" string with no token context is ignored')
  assert(has(f, x => x.algorithm === 'AES-128' && x.priority === 'low'), 'aes-128-gcm is low priority')
  assert(!has(f, x => x.line === 9), 'aes-256-gcm is fine')
}
{
  const f = scanOne('server.js', [
    `https.createServer({ ecdhCurve: 'X25519:P-256' })`,
    `https.createServer({ ecdhCurve: 'X25519MLKEM768:X25519' })`,
    `import nacl from 'tweetnacl'`,
    `import { ml_kem768 } from '@noble/post-quantum/ml-kem'`,
    `const keys = forge.pki.rsa.generateKeyPair({ bits: 2048 })`,
    `const ct = keys.publicKey.encrypt(data, 'RSA-OAEP')`,
  ].join('\n'))
  assert(has(f, x => x.line === 5 && x.algorithm === 'RSA'), 'node-forge RSA key generation')
  assert(has(f, x => x.line === 6 && x.category === 'encryption'), 'node-forge RSA-OAEP encryption')
  assert(has(f, x => x.rule === 'js-tls-groups' && x.line === 1 && x.priority === 'high'), 'TLS groups without a hybrid are high')
  assert(has(f, x => x.line === 2 && x.priority === 'info'), 'X25519MLKEM768 is recognised as post-quantum')
  assert(!has(f, x => x.line === 2 && x.priority !== 'info'), 'the X25519 inside X25519MLKEM768 is not flagged')
  assert(has(f, x => x.line === 3 && x.algorithm === 'X25519/Ed25519'), 'tweetnacl import found')
  assert(has(f, x => x.line === 4 && x.priority === 'info'), '@noble/post-quantum is post-quantum')
}

// ── Python ────────────────────────────────────────────────────────────────────
section('Python')
{
  const f = scanOne('app/keys.py', [
    `from cryptography.hazmat.primitives.asymmetric import rsa, padding, x25519`,
    `ct = pub.encrypt(msg, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))`,
    `from Crypto.PublicKey import ECC`,
    `import oqs`,
  ].join('\n'))
  assert(has(f, x => x.line === 1 && x.algorithm === 'RSA'), 'rsa imported from cryptography')
  assert(has(f, x => x.line === 1 && x.algorithm === 'X25519'), 'x25519 imported from cryptography')
  assert(!has(f, x => x.line === 1 && /padding/i.test(x.algorithm)), 'padding is not an algorithm')
  assert(has(f, x => x.line === 2 && x.category === 'encryption'), 'OAEP is RSA encryption')
  assert(has(f, x => x.line === 3 && x.algorithm === 'EC'), 'PyCryptodome ECC found')
  assert(has(f, x => x.line === 4 && x.priority === 'info'), 'liboqs is post-quantum')
}

// ── Go, Java, C#, Rust, PHP, Ruby ─────────────────────────────────────────────
section('Go, Java, C#, Rust, PHP, Ruby')
{
  const go = scanOne('main.go', `import (\n  "crypto/ecdsa"\n  "crypto/mlkem"\n)\nvar cfg = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}`)
  assert(has(go, x => x.algorithm === 'ECDSA' && x.line === 2), 'Go crypto/ecdsa')
  assert(has(go, x => x.algorithm === 'ML-KEM' && x.priority === 'info'), 'Go crypto/mlkem is post-quantum')
  assert(has(go, x => x.rule === 'go-tls-curves' && x.priority === 'high'), 'Go CurvePreferences without a hybrid')

  const java = scanOne('Crypto.java', [
    `KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");`,
    `Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");`,
    `Signature s = Signature.getInstance("SHA256withECDSA");`,
    `Cipher a = Cipher.getInstance("AES/GCM/NoPadding");`,
    `KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-DSA-65");`,
  ].join('\n'))
  assert(has(java, x => x.line === 1 && x.algorithm === 'RSA'), 'Java RSA key pair')
  assert(has(java, x => x.line === 2 && x.category === 'encryption'), 'Java RSA cipher is encryption')
  assert(has(java, x => x.line === 3 && x.algorithm === 'ECDSA'), 'Java SHA256withECDSA')
  assert(!has(java, x => x.line === 4), 'Java AES cipher is not flagged')
  assert(has(java, x => x.line === 5 && x.priority === 'info'), 'Java ML-DSA-65 is post-quantum')

  const cs = scanOne('Keys.cs', `using var rsa = RSA.Create(2048);\nusing var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);`)
  assert(has(cs, x => x.line === 1 && x.algorithm === 'RSA'), 'C# RSA.Create')
  assert(has(cs, x => x.line === 2 && x.priority === 'info'), 'C# MLKem is post-quantum')

  const rs = scanOne('main.rs', `use ed25519_dalek::SigningKey;\nuse ml_kem::MlKem768;`)
  assert(has(rs, x => x.algorithm === 'Ed25519'), 'Rust ed25519-dalek')
  assert(has(rs, x => x.priority === 'info'), 'Rust ml_kem is post-quantum')

  const php = scanOne('keys.php', `$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);\nopenssl_public_encrypt($d, $out, $pub);`)
  assert(has(php, x => x.line === 1 && x.algorithm === 'RSA'), 'PHP OPENSSL_KEYTYPE_RSA')
  assert(has(php, x => x.line === 2 && x.category === 'encryption'), 'PHP openssl_public_encrypt')

  const rb = scanOne('keys.rb', `key = OpenSSL::PKey::EC.generate('prime256v1')`)
  assert(has(rb, x => x.algorithm === 'EC'), 'Ruby OpenSSL::PKey::EC')
}

// ── Config and commands ───────────────────────────────────────────────────────
section('Config and commands')
{
  const sshd = scanText(`KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n`, 'sshd_config')
  assert(has(sshd, x => x.rule === 'ssh-kex' && x.priority === 'high'), 'SSH KexAlgorithms without a hybrid is high')
  const sshdPq = scanText(`KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n`, 'sshd_config')
  assert(!has(sshdPq, x => x.priority === 'high'), 'SSH KexAlgorithms with mlkem768x25519 is fine')

  const nginx = scanText(`server {\n  ssl_ecdh_curve X25519:prime256v1;\n}`, 'nginx.conf')
  assert(has(nginx, x => x.rule === 'tls-groups' && x.line === 2), 'nginx ssl_ecdh_curve without a hybrid')
  const other = scanText(`[users]\nGroups = admins,staff\n`, 'app.conf')
  assert(other.length === 0, 'an unrelated "Groups =" line is ignored', other)

  const sh = scanText(`ssh-keygen -t ed25519 -C deploy\nopenssl req -x509 -newkey rsa:4096 -keyout k.pem -out c.pem`, 'setup.sh')
  assert(has(sh, x => x.algorithm === 'Ed25519' && x.line === 1), 'ssh-keygen -t ed25519')
  assert(has(sh, x => x.algorithm === 'RSA-4096' && x.line === 2), 'openssl req -newkey rsa:4096')
}

// ── Keys ──────────────────────────────────────────────────────────────────────
section('Keys and certificates')
{
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const pem = rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const f = scanText(pem, 'certs/server.key')
  assert(has(f, x => x.algorithm === 'RSA-2048' && x.priority === 'high' && /private key/.test(x.message)), 'committed RSA-2048 private key is high, with its real size', f)

  const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  const pub = ec.publicKey.export({ type: 'spki', format: 'pem' }).toString()
  const fp = scanText(`const PUBLIC_KEY = \`${pub}\``, 'src/verify.ts')
  assert(has(fp, x => x.algorithm === 'EC P-256' && x.category === 'key-material'), 'EC P-256 public key embedded in code', fp)

  const ssh = scanText(`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl deploy@ci\n`, 'authorized_keys')
  assert(has(ssh, x => x.algorithm === 'Ed25519' && x.rule === 'ssh-public-key'), 'SSH Ed25519 public key in authorized_keys')

  const opensslOk = spawnSync('openssl', ['version'], { encoding: 'utf8' }).status === 0
  if (opensslOk) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qs-cert-'))
    const r = spawnSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-384', '-nodes', '-subj', '/CN=example.test',
      '-days', '30', '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem')], { encoding: 'utf8' })
    if (r.status === 0) {
      const fc = scanText(fs.readFileSync(path.join(dir, 'c.pem'), 'utf8'), 'c.pem')
      assert(has(fc, x => x.algorithm === 'EC P-384' && /example\.test/.test(x.message)), 'certificate: real algorithm and CN', fc)
    } else console.log('  - certificate test skipped (openssl req failed)')
    fs.rmSync(dir, { recursive: true, force: true })
  } else console.log('  - certificate test skipped (no openssl)')
}

// ── Ignoring ──────────────────────────────────────────────────────────────────
section('Ignoring')
{
  const f = scanOne('a.ts', `// quantumsafe-ignore\nconst e = createECDH('prime256v1')\nconst d = createECDH('prime256v1') // quantumsafe-ignore\nconst x = createECDH('prime256v1')`)
  assert(f.length === 1 && f[0].line === 4, 'quantumsafe-ignore on the line or the line above skips it', f)
  const noSafe = scanText(`const g = 'ML-KEM-768'`, 'a.ts', 'js', false)
  assert(noSafe.length === 0, 'includeSafe: false leaves out post-quantum mentions')
}

// ── Directory scan and CLI ────────────────────────────────────────────────────
section('Directory scan and CLI')
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'quantumsafe-'))
try {
  fs.mkdirSync(path.join(tmp, 'src'))
  fs.mkdirSync(path.join(tmp, 'node_modules', 'lib'), { recursive: true })
  fs.writeFileSync(path.join(tmp, 'src', 'a.ts'), `const ecdh = createECDH('prime256v1')\n`)
  fs.writeFileSync(path.join(tmp, 'src', 'b.ts'), `const ok = 'ML-KEM-768'\n`)
  fs.writeFileSync(path.join(tmp, 'node_modules', 'lib', 'index.js'), `publicEncrypt(k, d)\n`)
  fs.writeFileSync(path.join(tmp, 'package-lock.json'), `{"x": "aes-128-gcm"}\n`)

  const r = scan(tmp)
  assert(r.filesScanned === 2, 'node_modules and lockfiles are skipped', r)
  assert(r.findings[0].priority === 'high' && r.findings[0].file === 'src/a.ts', 'findings are sorted most urgent first, with relative paths')
  assert(formatText(r).includes('src/a.ts:1:14'), 'text report shows file:line:column')
  const grepLine = /^(.+):(\d+):(\d+): (.+)$/
  const inside = formatText(r, false, tmp).split('\n')
  assert(inside.includes('src/a.ts:1:14: ECDH key exchange (crypto.createECDH)') || inside.some(l => l.startsWith('src/a.ts:1:14: ')), 'text report has grep-style file:line:column: lines', inside)
  assert(inside.filter(l => grepLine.test(l)).length === r.findings.length, 'every finding is one unindented grep-style line', inside)
  assert(inside.every(l => l === '' || l.startsWith('#') || l.startsWith('    ') || grepLine.test(l)), 'other lines are # comments or indented', inside)
  const outside = formatText(r, false, path.resolve(import.meta.dirname, '..')).split('\n').find(l => grepLine.test(l))!
  assert(outside.startsWith(path.join(tmp, 'src', 'a.ts').split(path.sep).join('/') + ':1:14: '), 'files outside the working directory get absolute paths', outside)
  const single = formatText(scan(path.join(tmp, 'src', 'a.ts')), false, tmp)
  assert(single.includes('\nsrc/a.ts:1:14: '), 'a single scanned file is shown relative to the working directory', single)

  const sarif = JSON.parse(formatSarif(r, 'test'))
  assert(sarif.version === '2.1.0' && sarif.runs[0].results.length === 1 && sarif.runs[0].results[0].level === 'error', 'SARIF has one error and leaves out post-quantum mentions')

  const cli = (args: string[]) => spawnSync(process.execPath, ['--import', 'tsx', path.join('src', 'cli.ts'), ...args], { encoding: 'utf8', cwd: path.resolve(import.meta.dirname, '..') })
  const run1 = cli([tmp])
  assert(run1.status === 1, 'CLI exits 1 when a high finding exists', run1.stderr)
  const run2 = cli([tmp, '--fail-on', 'never', '--json'])
  assert(run2.status === 0 && JSON.parse(run2.stdout).summary.high === 1, 'CLI --json with --fail-on never exits 0', run2.stderr)
  const run3 = cli([tmp, '--bogus'])
  assert(run3.status === 2, 'CLI exits 2 on an unknown option')

  if (spawnSync('git', ['--version']).status === 0) {
    spawnSync('git', ['init', '-q'], { cwd: tmp })
    fs.mkdirSync(path.join(tmp, 'research'))
    fs.writeFileSync(path.join(tmp, 'research', 'x.ts'), `createECDH('prime256v1')\n`)
    fs.writeFileSync(path.join(tmp, '.gitignore'), 'research/\n')
    assert(!scan(tmp).findings.some(f => f.file.startsWith('research/')), 'inside git, .gitignore\'d files are skipped')
    assert(scan(tmp, { useGitignore: false }).findings.some(f => f.file.startsWith('research/')), 'useGitignore: false scans them')
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true })
}

// ── Claude Code hook ──────────────────────────────────────────────────────────
section('Claude Code hook')
{
  const root = path.resolve(import.meta.dirname, '..')
  const hook = (payload: unknown, env: Record<string, string> = {}) => spawnSync(process.execPath, ['--import', 'tsx', path.join('src', 'cli.ts'), 'hook'],
    { input: JSON.stringify(payload), encoding: 'utf8', cwd: root, env: { ...process.env, ...env } })

  const write = hook({ tool_name: 'Write', cwd: '/p', tool_input: { file_path: '/p/src/kx.ts', content: `const e = createECDH('prime256v1')\n` } })
  assert(write.status === 2 && /ECDH/.test(write.stderr) && /ML-KEM/.test(write.stderr), 'Write with ECDH: exit 2 and feedback naming ML-KEM', write.stderr)

  const edit = hook({ tool_name: 'Edit', tool_input: { file_path: '/p/a.ts', old_string: `createECDH('prime256v1')`, new_string: `createECDH('secp384r1')` } })
  assert(edit.status === 0, 'Edit that only changes existing ECDH code is not flagged again', edit.stderr)

  const pq = hook({ tool_name: 'Write', tool_input: { file_path: '/p/a.ts', content: `import { ml_kem768 } from '@noble/post-quantum/ml-kem'\n` } })
  assert(pq.status === 0 && pq.stderr === '', 'post-quantum code passes silently')

  const ignored = hook({ tool_name: 'Write', tool_input: { file_path: '/p/a.ts', content: `const e = createECDH('prime256v1') // quantumsafe-ignore: talks to legacy device\n` } })
  assert(ignored.status === 0, 'a quantumsafe-ignore comment silences the hook')

  const other = hook({ tool_name: 'Read', tool_input: { file_path: '/p/a.ts' } })
  assert(other.status === 0, 'other tools are ignored')

  const off = hook({ tool_name: 'Write', tool_input: { file_path: '/p/a.ts', content: `createECDH('x')` } }, { QUANTUMSAFE_HOOK: 'off' })
  assert(off.status === 0, 'QUANTUMSAFE_HOOK=off turns it off')

  const garbage = spawnSync(process.execPath, ['--import', 'tsx', path.join('src', 'cli.ts'), 'hook'], { input: 'not json', encoding: 'utf8', cwd: root })
  assert(garbage.status === 0, 'a broken payload fails open')
}

// ── MCP server ────────────────────────────────────────────────────────────────
section('MCP server')
{
  const root = path.resolve(import.meta.dirname, '..')
  const msgs = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'check_code', arguments: { code: `KeyPairGenerator.getInstance("RSA");`, filename: 'Keys.java' } } },
    { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'check_code', arguments: { code: `mlkem.GenerateKey768()`, filename: 'main.go' } } },
    { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'migration_guide', arguments: { language: 'c#' } } },
    { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'nope', arguments: {} } },
  ]
  const r = spawnSync(process.execPath, ['--import', 'tsx', path.join('src', 'cli.ts'), 'mcp'],
    { input: msgs.map(m => JSON.stringify(m)).join('\n') + '\n', encoding: 'utf8', cwd: root })
  const replies = r.stdout.trim().split('\n').map(l => JSON.parse(l))
  const byId = (id: number) => replies.find(x => x.id === id)
  assert(replies.length === 6, 'one reply per request, none for the notification', replies)
  assert(byId(1)?.result?.serverInfo?.name === 'quantumsafe', 'initialize returns serverInfo')
  assert(byId(2)?.result?.tools?.map((t: { name: string }) => t.name).join(',') === 'check_code,scan_project,migration_guide', 'tools/list has the three tools')
  assert(/RSA/.test(byId(3)?.result?.content?.[0]?.text ?? ''), 'check_code finds RSA in Java')
  assert(/^OK/.test(byId(4)?.result?.content?.[0]?.text ?? ''), 'check_code passes Go ML-KEM code')
  assert(/MLKem/.test(byId(5)?.result?.content?.[0]?.text ?? ''), 'migration_guide answers for the c# alias')
  assert(byId(6)?.error?.code === -32602, 'unknown tool is a JSON-RPC error')
}

console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
