import { scan, scanText, classify, formatSarif, formatText, formatJson, formatCbom, validateConfig, ConfigError, applyBaseline, createBaseline, fingerprint } from '../src/index'
import { compileExclude } from '../src/glob'
import { newFindings } from '../src/hook'
import { runCbomTests } from './cbom'
import { runManifestTests } from './manifests'
import { RULE_IDS } from '../src/rules'
import type { Finding } from '../src/index'
import { generateKeyPairSync } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

// On GitHub's runners the CLI fences its text output with stop-commands; the CLI tests compare
// plain output, so they run as they would locally (one test sets it back on purpose)
delete process.env.GITHUB_ACTIONS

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
  {
    // Within a priority, findings are grouped by message, the most frequent first
    const text = [
      `const a = createECDH('prime256v1')`,
      `crypto.publicEncrypt(key, data)`,
      `const b = createECDH('prime256v1')`,
      `const c = createECDH('prime256v1')`,
      `crypto.publicEncrypt(key, more)`,
      `generateKeyPairSync('rsa', { modulusLength: 2048 })`,
    ].join('\n') + '\n'
    const findings = scanText(text, 'src/g.ts').filter(f => f.priority === 'high')
    const out = formatText({ root: tmp, filesScanned: 1, findings }, false, tmp).split('\n')
    const groups = out.filter(l => l.startsWith('## '))
    const sizes = groups.map(l => Number(/\((\d+)\)$/.exec(l)?.[1]))
    assert(groups.length >= 2 && sizes.every((n, i) => i === 0 || sizes[i - 1] >= n) && sizes.reduce((a, b) => a + b, 0) === findings.length, 'findings are grouped by message, the largest group first', out)
    const first = out.indexOf(groups[0])
    const firstLines = out.slice(first + 1).filter(l => grepLine.test(l)).slice(0, sizes[0])
    assert(firstLines.every(l => l.endsWith(groups[0].slice(3).replace(/  \(\d+\)$/, ''))), 'each line under a group heading still carries the full message', firstLines)
    const lines = firstLines.map(l => Number(grepLine.exec(l)![2]))
    assert(lines.every((n, i) => i === 0 || lines[i - 1] < n), 'within a group, findings keep file and line order', lines)
    assert(out.every(l => l === '' || l.startsWith('#') || l.startsWith('    ') || grepLine.test(l)), 'group headings are # comments, so the output stays grep-style', out)
  }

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

// ── C / C++ ───────────────────────────────────────────────────────────────────
section('C / C++')
{
  const found = (f: Finding[], line: number, rule: string, algorithm: string, priority: Finding['priority']) =>
    has(f, x => x.line === line && x.rule === rule && x.algorithm === algorithm && x.priority === priority)

  const c = scanOne('src/tls.c', [
    `EVP_PKEY_CTX *a = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);`,
    `EVP_PKEY_CTX *b = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);`,
    `EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);`,
    `EVP_PKEY *d = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");`,
    `RSA_public_encrypt(len, in, out, rsa, RSA_PKCS1_OAEP_PADDING);`,
    `ECDH_compute_key(secret, sizeof secret, peer, ec, NULL);`,
    `SSL_CTX_set1_groups_list(ctx, "X25519:P-256");`,
    `crypto_box_easy(ct, m, mlen, nonce, pk, sk);`,
    `crypto_sign_detached(sigbuf, NULL, m, mlen, sk);`,
    `mbedtls_ecdh_calc_secret(&ecdh, &olen, buf, sizeof buf, rng, NULL);`,
    `mbedtls_rsa_init(&rsa);`,
    `if (type == MBEDTLS_PK_ECDSA) return 1;`,
    `EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, k, iv);`,
    `OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);`,
    `OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);`,
  ].join('\n'))
  assert(found(c, 1, 'c-openssl-evp', 'RSA', 'medium'), 'EVP_PKEY_RSA', c)
  assert(found(c, 2, 'c-openssl-evp', 'X25519', 'high'), 'EVP_PKEY_X25519 is high', c)
  assert(found(c, 3, 'c-openssl-name', 'EC', 'medium'), 'EVP_PKEY_CTX_new_from_name "EC"', c)
  assert(found(c, 4, 'c-openssl-name', 'Ed25519', 'medium'), 'EVP_PKEY_Q_keygen "ED25519"', c)
  assert(found(c, 5, 'c-openssl-legacy', 'RSA', 'high'), 'RSA_public_encrypt is high', c)
  assert(found(c, 6, 'c-openssl-legacy', 'ECDH', 'high'), 'ECDH_compute_key', c)
  assert(found(c, 7, 'c-tls-groups', 'X25519:P-256', 'high'), 'OpenSSL TLS groups without a hybrid', c)
  assert(found(c, 8, 'c-sodium', 'X25519', 'high'), 'libsodium crypto_box', c)
  assert(found(c, 9, 'c-sodium', 'Ed25519', 'medium'), 'libsodium crypto_sign', c)
  assert(found(c, 10, 'c-mbedtls', 'ECDH', 'high'), 'mbedTLS ECDH', c)
  assert(found(c, 11, 'c-mbedtls', 'RSA', 'medium'), 'mbedTLS RSA', c)
  assert(found(c, 12, 'c-mbedtls', 'ECDSA', 'medium'), 'MBEDTLS_PK_ECDSA', c)
  assert(found(c, 13, 'c-evp-symmetric', 'AES-128', 'low'), 'EVP_aes_128_gcm is low', c)
  assert(found(c, 14, 'c-liboqs', 'ML-KEM-768', 'info'), 'liboqs ML-KEM-768', c)
  assert(found(c, 15, 'c-liboqs', 'ML-DSA-65', 'info'), 'liboqs ML-DSA-65', c)

  const ok = scanOne('src/ok.cpp', [
    `// we dropped RSA`,
    `EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, k, iv);`,
    `crypto_secretbox_easy(ct, m, mlen, nonce, k);`,
    `EVP_PKEY_CTX *p = EVP_PKEY_CTX_new_from_name(NULL, "HKDF", NULL);`,
    `mbedtls_sha256_init(&sha);`,
  ].join('\n'))
  assert(ok.length === 0, 'AES-256, secretbox, HKDF, SHA-256 and a comment naming RSA are not flagged', ok)

  const pq = scanOne('src/pq.c', [
    `SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");`,
    `EVP_PKEY_CTX *p = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);`,
  ].join('\n'))
  assert(found(pq, 1, 'c-tls-groups', 'X25519MLKEM768', 'info') && found(pq, 2, 'c-openssl-name', 'ML-DSA-65', 'info'), 'a hybrid group list and ML-DSA-65 are info', pq)
  assert(!has(pq, x => x.priority !== 'info'), 'nothing post-quantum is flagged', pq)
}

// ── Swift ─────────────────────────────────────────────────────────────────────
section('Swift')
{
  const found = (f: Finding[], line: number, rule: string, algorithm: string, priority: Finding['priority']) =>
    has(f, x => x.line === line && x.rule === rule && x.algorithm === algorithm && x.priority === priority)

  const s = scanOne('Sources/Keys.swift', [
    `let a = P256.KeyAgreement.PrivateKey()`,
    `let b = P384.Signing.PrivateKey()`,
    `let c = Curve25519.KeyAgreement.PrivateKey()`,
    `let d = Curve25519.Signing.PrivateKey()`,
    `let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA]`,
    `let ec = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom]`,
    `let ct = SecKeyCreateEncryptedData(pub, algorithm, data, &error)`,
    `let e = try MLKEM768.PrivateKey()`,
    `let f = try MLDSA65.PrivateKey()`,
    `let g = try XWingMLKEM768X25519.PrivateKey()`,
  ].join('\n'))
  assert(found(s, 1, 'swift-cryptokit', 'ECDH', 'high'), 'P256.KeyAgreement', s)
  assert(found(s, 2, 'swift-cryptokit', 'ECDSA', 'medium'), 'P384.Signing', s)
  assert(found(s, 3, 'swift-cryptokit', 'X25519', 'high'), 'Curve25519.KeyAgreement', s)
  assert(found(s, 4, 'swift-cryptokit', 'Ed25519', 'medium'), 'Curve25519.Signing', s)
  assert(found(s, 5, 'swift-seckey', 'RSA', 'medium'), 'kSecAttrKeyTypeRSA', s)
  assert(found(s, 6, 'swift-seckey', 'EC', 'medium'), 'kSecAttrKeyTypeECSECPrimeRandom', s)
  assert(found(s, 7, 'swift-seckey', 'RSA', 'high'), 'SecKeyCreateEncryptedData is encryption', s)
  assert(found(s, 8, 'swift-cryptokit', 'ML-KEM-768', 'info'), 'CryptoKit MLKEM768', s)
  assert(found(s, 9, 'swift-cryptokit', 'ML-DSA-65', 'info'), 'CryptoKit MLDSA65', s)
  assert(found(s, 10, 'swift-cryptokit', 'X-Wing (ML-KEM-768 + X25519)', 'info'), 'CryptoKit X-Wing', s)

  const ok = scanOne('Sources/Hash.swift', [
    `let h = SHA256.hash(data: data)`,
    `let box = try AES.GCM.seal(data, using: SymmetricKey(size: .bits256))`,
    `let mac = HMAC<SHA256>.authenticationCode(for: data, using: key)`,
  ].join('\n'))
  assert(ok.length === 0, 'SHA256, AES.GCM and HMAC are not flagged', ok)
}

// ── Terraform and cloud keys ──────────────────────────────────────────────────
section('Terraform and cloud keys')
{
  const found = (f: Finding[], line: number, rule: string, algorithm: string, priority: Finding['priority']) =>
    has(f, x => x.line === line && x.rule === rule && x.algorithm === algorithm && x.priority === priority)

  const tf = scanOne('infra/keys.tf', [
    `resource "tls_private_key" "a" {`,
    `  algorithm = "RSA"`,
    `}`,
    `resource "tls_private_key" "b" {`,
    `  algorithm = "ED25519"`,
    `}`,
    `resource "aws_kms_key" "c" {`,
    `  customer_master_key_spec = "RSA_4096"`,
    `}`,
    `resource "aws_kms_key" "d" {`,
    `  key_spec = "ECC_NIST_P256"`,
    `}`,
    `resource "aws_acm_certificate" "e" {`,
    `  key_algorithm = "EC_prime256v1"`,
    `}`,
    `resource "aws_kms_key" "f" {`,
    `  key_spec = "ML_DSA_65"`,
    `}`,
    `  algorithm = "RSA_DECRYPT_OAEP_3072_SHA256"`,
    `  algorithm = "EC_SIGN_P256_SHA256"`,
    `  algorithm = "RSA_SIGN_PSS_2048_SHA256"`,
    `  algorithm = "PQ_SIGN_ML_DSA_87"`,
    `resource "azurerm_key_vault_key" "g" {`,
    `  name     = "signing"`,
    `  key_type = "RSA-HSM"`,
    `}`,
  ].join('\n'))
  assert(found(tf, 2, 'tf-tls-private-key', 'RSA', 'medium'), 'tls_private_key RSA', tf)
  assert(found(tf, 5, 'tf-tls-private-key', 'Ed25519', 'medium'), 'tls_private_key ED25519 is Ed25519, medium', tf)
  assert(found(tf, 8, 'cloud-kms-key', 'RSA-4096', 'medium'), 'AWS KMS RSA_4096', tf)
  assert(found(tf, 11, 'cloud-kms-key', 'EC', 'medium'), 'AWS KMS ECC_NIST_P256', tf)
  assert(found(tf, 14, 'cloud-kms-key', 'EC', 'medium'), 'ACM key_algorithm EC_prime256v1', tf)
  assert(found(tf, 17, 'cloud-kms-key', 'ML-DSA-65', 'info'), 'AWS KMS ML_DSA_65 is info', tf)
  assert(found(tf, 19, 'gcp-kms-algorithm', 'RSA', 'high'), 'Cloud KMS RSA decryption key is high', tf)
  assert(found(tf, 20, 'gcp-kms-algorithm', 'ECDSA', 'medium'), 'Cloud KMS EC_SIGN_P256', tf)
  assert(found(tf, 21, 'gcp-kms-algorithm', 'RSA', 'medium'), 'Cloud KMS RSA signing key', tf)
  assert(found(tf, 22, 'gcp-kms-algorithm', 'ML-DSA-87', 'info'), 'Cloud KMS PQ_SIGN_ML_DSA_87 is info', tf)
  assert(found(tf, 25, 'azure-key-vault', 'RSA', 'medium'), 'Azure Key Vault RSA-HSM key', tf)

  const cfn = scanOne('stack.yaml', `Type: AWS::KMS::Key\nProperties:\n  KeySpec: RSA_2048`)
  assert(found(cfn, 3, 'cloud-kms-key', 'RSA-2048', 'medium'), 'CloudFormation KeySpec', cfn)
  const json = scanOne('stack.json', `{\n  "KeyAlgorithm": "RSA_2048"\n}`)
  assert(found(json, 2, 'cloud-kms-key', 'RSA-2048', 'medium'), 'CloudFormation JSON KeyAlgorithm', json)

  const ok = scanOne('infra/ok.tf', [
    `resource "aws_kms_key" "a" {`,
    `  customer_master_key_spec = "SYMMETRIC_DEFAULT"`,
    `}`,
    `resource "aws_lb_listener" "b" {`,
    `  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"`,
    `}`,
    `resource "google_kms_crypto_key" "c" {`,
    `  version_template { algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION" }`,
    `}`,
    `resource "azurerm_key_vault_key" "d" {`,
    `  key_type = "oct-HSM"`,
    `}`,
  ].join('\n'))
  assert(ok.length === 0, 'symmetric keys and ssl_policy are not flagged', ok)
}

// ── Kubernetes ────────────────────────────────────────────────────────────────
section('Kubernetes')
{
  const found = (f: Finding[], line: number, rule: string, algorithm: string, priority: Finding['priority']) =>
    has(f, x => x.line === line && x.rule === rule && x.algorithm === algorithm && x.priority === priority)
  const cert = (algorithm: string) => `kind: Certificate\nspec:\n  privateKey:\n    rotationPolicy: Always\n    algorithm: ${algorithm}\n    size: 256`

  const ec = scanOne('k8s/cert.yaml', cert('ECDSA'))
  assert(found(ec, 5, 'k8s-cert-manager', 'ECDSA', 'medium'), 'cert-manager ECDSA key', ec)
  const rsa = scanOne('k8s/cert.yaml', cert('RSA').replace(/\n/g, '\r\n'))
  assert(found(rsa, 5, 'k8s-cert-manager', 'RSA', 'medium'), 'cert-manager RSA key, CRLF', rsa)
  const ed = scanOne('k8s/cert.yaml', cert('Ed25519'))
  assert(found(ed, 5, 'k8s-cert-manager', 'Ed25519', 'medium'), 'cert-manager Ed25519 key', ed)

  const cm = scanOne('k8s/ingress.yaml', `kind: ConfigMap\ndata:\n  ssl-ecdh-curve: "X25519:prime256v1"`)
  assert(found(cm, 3, 'k8s-ingress-curves', 'X25519:prime256v1', 'high'), 'ingress-nginx curves without a hybrid', cm)
  const cmPq = scanOne('k8s/ingress.yaml', `data:\n  ssl-ecdh-curve: "X25519MLKEM768:X25519"`)
  assert(found(cmPq, 2, 'k8s-ingress-curves', 'X25519MLKEM768', 'info') && !has(cmPq, x => x.priority !== 'info'), 'ingress-nginx hybrid is info', cmPq)

  const ok = scanOne('k8s/plain.yaml', `kind: Certificate\nspec:\n  secretName: tls\n  privateKey:\n    rotationPolicy: Always\n  issuerRef:\n    name: ca`)
  assert(ok.length === 0, 'a Certificate without privateKey.algorithm is not flagged', ok)
}

// ── Rule fixes found while testing 1.0 ────────────────────────────────────────
section('Rule fixes')
{
  const rules = (file: string, code: string) => scanOne(file, code).map(f => `${f.line}:${f.rule}:${f.algorithm}:${f.priority}`)
  const c = rules('a.c', [
    'mbedtls_ecdh_gen_public(&g, &d, &Q, f, r);',
    'mbedtls_ecp_gen_key(id, &k, f, r);',
    'mbedtls_ecdsa_verify(&g, h, n, &Q, &r, &s);',
    'mbedtls_rsa_free(&ctx);',
    'int crypto_sign_up(user_t *u);',
  ].join('\n'))
  assert(c.includes('1:c-mbedtls:ECDH:high') && c.includes('2:c-mbedtls:EC:medium') && c.includes('3:c-mbedtls:ECDSA:medium'), 'mbedTLS ECDH, ECP key generation and ECDSA verify are found', c)
  assert(!c.some(x => x.startsWith('4:') || x.startsWith('5:')), 'mbedtls_*_free and a crypto_sign_* lookalike are not flagged', c)
  const tf = rules('main.tf', [
    'resource "tls_private_key" "a" {',
    '  lifecycle { create_before_destroy = true }',
    '  algorithm = "RSA"',
    '}',
    'resource "azurerm_key_vault_key" "k" {',
    '  name     = "${var.prefix}-key"',
    '  key_type = "EC"',
    '}',
    'resource "tls_private_key" "b" {',
    '  rsa_bits = 2048',
    '}',
    'resource "aws_instance" "x" { algorithm = "RSA" }',
    'resource "aws_kms_key" "e" { customer_master_key_spec = "ECC_NIST_EDWARDS25519" }',
  ].join('\n'))
  assert(tf.includes('3:tf-tls-private-key:RSA:medium') && tf.includes('7:azure-key-vault:EC:medium'), 'Terraform blocks with nested braces or interpolation before the attribute', tf)
  assert(!tf.some(x => x.startsWith('12:')), 'an algorithm attribute in another resource type is not taken for tls_private_key', tf)
  assert(tf.includes('13:cloud-kms-key:Ed25519:medium'), 'the AWS KMS Ed25519 key spec', tf)
  const sw = rules('k.swift', 'SecKeyCreateEncryptedData(ecKey, .eciesEncryptionCofactorVariableIVX963SHA256AESGCM, d, &e)')
  assert(sw.includes('1:swift-seckey:ECDH:high'), 'ECIES encryption is EC key agreement, not RSA', sw)
  const cm = rules('cert.yaml', 'spec:\n  privateKey:\n\n    algorithm: ECDSA\n---\nspec:\n  privateKey:\n    algorithm: MLDSA65\n')
  assert(cm.includes('4:k8s-cert-manager:ECDSA:medium') && cm.includes('8:k8s-cert-manager:ML-DSA:info'), 'cert-manager: a blank line inside privateKey, and ML-DSA keys', cm)
}

// ── Precision fixes from the benchmark ────────────────────────────────────────
section('Comment-only lines')
{
  const skipped = (file: string, line: string) => assert(scanOne(file, line).length === 0, `comment skipped in ${file}: ${line}`, scanOne(file, line))
  skipped('a.ts', `// const e = createECDH('prime256v1')`)
  skipped('a.ts', `/* createECDH('prime256v1') */`)
  skipped('a.ts', ` * createECDH('prime256v1')`)
  skipped('q.sql', `-- ssh-keygen -t rsa`)
  skipped('a.php', `-- openssl_public_encrypt($d, $o, $k);`)
  skipped('a.yml', `<!-- aes-128-gcm -->`)
  skipped('nginx.conf', `; aes-128-gcm`)
  skipped('a.bat', `REM ssh-keygen -t rsa`)
  skipped('a.py', `# from cryptography.hazmat.primitives.asymmetric import rsa`)
  skipped('k8s.yaml', `# ssl-ecdh-curve: X25519`)
  skipped('a.php', `//$QA = sodium_crypto_scalarmult($dA, $r);`)
  skipped('a.swift', '/// `P256.KeyAgreement`')

  const kept = (file: string, line: string, rule: string) => assert(has(scanOne(file, line), x => x.rule === rule), `still flagged in ${file}: ${line}`, scanOne(file, line))
  kept('a.c', `#define KEY_TYPE EVP_PKEY_RSA`, 'c-openssl-evp')
  kept('a.c', `*ptr = RSA_public_encrypt(len, in, out, rsa, pad);`, 'c-openssl-legacy')
  kept('a.c', `/* legacy */ RSA_public_encrypt(len, in, out, rsa, pad);`, 'c-openssl-legacy')
  kept('a.ts', `  #key = generateKeyPairSync('rsa')`, 'js-keygen')
  kept('a.ts', `createECDH('prime256v1') // legacy peer`, 'js-ecdh')
  kept('authorized_keys', `# ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl old@ci`, 'ssh-public-key')
}

section('Precision fixes')
{
  const rules = (file: string, code: string) => scanOne(file, code).map(f => `${f.line}:${f.rule}:${f.algorithm}:${f.priority}`)

  const py = scanOne('a.py', `import os\n\nfrom nacl.signing import SigningKey`)
  assert(py.length === 1 && py[0].line === 3 && py[0].snippet === 'from nacl.signing import SigningKey', 'a blank line above an import: the finding is on the import', py)
  const rs = scanOne('a.rs', `\n\nuse rsa::RsaPrivateKey;`)
  assert(rs.length === 1 && rs[0].line === 3, 'the same for a Rust use', rs)
  const js = scanOne('a.js', `\n\nimport 'node-forge'`)
  assert(js.length === 1 && js[0].line === 3, 'the same for a bare JS import', js)

  const multi = rules('a.py', `from cryptography.hazmat.primitives.asymmetric import (\n    padding,\n    rsa,  # ec, dsa\n    ec as curves,\n)`)
  assert(multi.sort().join() === '3:py-cryptography:RSA:medium,4:py-cryptography:EC:medium', 'a parenthesised import: each name on its own line', multi)
  const dome = rules('a.py', `from Crypto.PublicKey import (\n    RSA,\n    ECC,\n)`)
  assert(dome.includes('2:py-pycryptodome:RSA:medium') && dome.includes('3:py-pycryptodome:EC:medium'), 'the same for PyCryptodome', dome)

  const c = rules('a.c', [
    'crypto_sign_ed25519_bytes();',
    'crypto_box_primitive();',
    'crypto_sign_mldsa65_keypair_seeded(pk, sk, seed);',
    'crypto_kem_mlkem768_keypair(pk, sk);',
    'crypto_kem_xwing_enc(ct, ss, pk);',
    'crypto_scalarmult_ristretto255_base(q, n);',
    'crypto_scalarmult_ed25519_base(q, n);',
  ].join('\n'))
  assert(c.sort().join() === '3:c-sodium:ML-DSA:info,4:c-sodium:ML-KEM:info,5:c-sodium:X-Wing:info,7:c-sodium:Ed25519:medium',
    'libsodium: getters and ristretto255 are silent, PQ calls are info, ed25519 point maths is key material', c)

  const php = rules('a.php', `throw new E("openssl_private_decrypt() failed");\nopenssl_private_decrypt($c, $out, $k);`)
  assert(php.join() === '2:php-openssl:RSA:high', 'openssl_* named in a message is not a call', php)

  const go = rules('a.go', `import (\n  "github.com/cloudflare/circl/sign/slhdsa"\n  "github.com/cloudflare/circl/sign/mldsa/mldsa65"\n  "github.com/cloudflare/circl/kem/mlkem/mlkem768"\n)`)
  assert(go.join() === '2:go-imports:SLH-DSA:info,3:go-imports:ML-DSA:info,4:go-imports:ML-KEM:info', 'circl packages are labelled right', go)

  const sk = scanOne('a.sh', `ssh-keygen -t ed25519-sk\nssh-keygen -t ecdsa-sk`)
  assert(has(sk, x => x.line === 1 && x.message.includes('-t ed25519-sk')) && has(sk, x => x.line === 2 && x.message.includes('-t ecdsa-sk')), 'ssh-keygen -sk types are reported as such', sk)

  const java = rules('A.java', `Signature.getInstance("SHA256withECDSAinP1363Format");\nSignature.getInstance("SHA256withPLAIN-ECDSA");`)
  assert(java.join() === '1:jvm-getinstance:ECDSA:medium,2:jvm-getinstance:ECDSA:medium', 'ECDSA signature name variants', java)

  assert(scanOne('nginx.conf', 'ssl_ecdh_curve auto;').length === 0, 'ssl_ecdh_curve auto is not a group list')
  assert(scanOne('cm.yaml', 'ssl-ecdh-curve: "auto"').length === 0, 'nor is it in ingress-nginx')

  const noble = rules('a.js', `import { x25519 } from '@noble/curves/ed25519'\nimport { ed448 } from '@noble/curves/ed448.js'`)
  assert(noble.join() === '1:js-library:X25519/Ed25519:high,2:js-library:X448/Ed448:high', '@noble/curves modules with a key exchange', noble)
}

section('PEM bodies in source files')
{
  const pem = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
  const lines = pem.trim().split('\n')
  const js = scanOne('a.js', `const k =\n${lines.map(l => `  '${l}\\n'`).join(' +\n')};`)
  assert(js.length === 1 && js[0].algorithm === 'RSA-2048', 'a key split over concatenated strings with \\n escapes', js)
  const one = scanOne('a.json', `{ "private_key": "${lines.join('\\n')}\\n" }`)
  assert(one.length === 1 && one[0].algorithm === 'RSA-2048', 'a key on one line in JSON', one)
  const indented = scanOne('a.swift', `let k = \"\"\"\n${lines.map(l => `      ${l}`).join('\n')}\n      \"\"\"`)
  assert(indented.length === 1 && indented[0].algorithm === 'RSA-2048', 'an indented key', indented)

  const markers = `const BEGIN = '-----BEGIN OPENSSH PRIVATE KEY-----';\nconst body = encode(key);\nconst END = '-----END OPENSSH PRIVATE KEY-----';`
  assert(scanOne('a.js', markers).length === 0, 'marker strings with code between are not a key', scanOne('a.js', markers))
  const after = scanOne('a.js', `const B = '-----BEGIN PRIVATE KEY-----'\nconst k = \`\n${pem}\``)
  assert(after.length === 1 && after[0].line === 3, 'a marker string does not swallow a later key', after)
  for (const mark of ['# ', '// ', ' * ']) {
    const commented = scanOne('a.py', lines.map(l => mark + l).join('\n'))
    assert(commented.length === 1 && commented[0].algorithm === 'RSA-2048', `a key commented out with "${mark.trim()}" still counts`, commented)
  }

  // Explicit curve parameters carry no curve OID; the group order names the curve
  const explicit = spawnSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-param_enc', 'explicit'], { encoding: 'utf8' })
  if (explicit.status === 0) {
    const found = scanOne('explicit.pem', explicit.stdout)
    assert(found.length === 1 && found[0].algorithm === 'EC P-256', 'an EC key with explicit parameters is named', found)
  } else console.log('  - explicit-parameters test skipped (no openssl)')

  // A valid P-256 header with an oversized private scalar: node:crypto aborts on its details
  const der = Buffer.concat([Buffer.from('3082040f020100301306072a8648ce3d020106082a8648ce3d030107048203f3308203ef020101048203e8', 'hex'), Buffer.alloc(1000, 0xff)])
  const bad = scanOne('bad.pem', `-----BEGIN PRIVATE KEY-----\n${der.toString('base64').match(/.{1,64}/g)!.join('\n')}\n-----END PRIVATE KEY-----\n`)
  assert(bad.length === 1 && bad[0].priority === 'high', 'a malformed EC key is reported without crashing', bad)
  const params = scanOne('ec.pem', '-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n')
  assert(params.length === 1 && params[0].algorithm === 'EC', 'short EC parameters still count', params)
}

section('Rule settings and de-duplication')
{
  const line = `const k = OpenSSL::PKey::RSA; Ed25519::SigningKey; RbNaCl::SigningKey`
  const py = `from Crypto.PublicKey import RSA; key = paramiko.RSAKey.generate(2048)`
  assert(scanText(py, 'a.py').map(f => f.rule).join() === 'py-pycryptodome', 'two rules on one line report once')
  assert(scanText(py, 'a.py', 'py', true, { 'py-pycryptodome': 'off' }).map(f => f.rule).join() === 'py-paramiko-keygen', 'with the first rule off, the second reports')
  assert(scanText(py, 'a.py', 'py', true, { 'py-pycryptodome': 'low' })[0].priority === 'low', 'a priority override applies')
  assert(scanText(line, 'a.rb', 'rb', true, { 'rb-openssl': 'off' }).every(f => f.rule === 'rb-ed25519'), 'a rule set to off is not run')
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantumsafe-off-'))
  try {
    fs.writeFileSync(path.join(dir, 'a.py'), py)
    assert(scan(dir, { rules: { 'py-pycryptodome': 'off' } }).findings.map(f => f.rule).join() === 'py-paramiko-keygen', 'scan() applies rule settings before de-duplication')
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

// ── Last precision fixes ──────────────────────────────────────────────────────
section('ecdhCurve auto and flattened keys')
{
  const js = scanOne('s.js', `https.createServer({ ecdhCurve: 'auto' })\nhttps.createServer({ ecdhCurve: 'P-256' })`)
  assert(!js.some(f => f.line === 1) && js.some(f => f.line === 2 && f.rule === 'js-tls-groups'), "ecdhCurve 'auto' (Node's default) is not flagged, an explicit classical list is", js)
  const pemText = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ type: 'pkcs8', format: 'pem' }) as string
  const flat = scanOne('.env', `PRIVATE_KEY="${pemText.trim().split('\n').join(' ')}"\n`)
  assert(flat.some(f => f.rule === 'pem' && f.algorithm === 'EC P-256'), 'a PEM key flattened onto one line with spaces is still found', flat)
  const placeholder = scanOne('x.pem', '-----BEGIN PRIVATE KEY-----\npaste your private key here and then replace this whole placeholder text please\n-----END PRIVATE KEY-----\n')
  assert(placeholder.length === 0, 'a placeholder sentence between PEM markers is not a key', placeholder)
}

// ── Rule documentation ────────────────────────────────────────────────────────
section('Rule documentation')
{
  const doc = path.resolve(import.meta.dirname, '..', 'docs', 'rules.md')
  const headings = fs.existsSync(doc) ? [...fs.readFileSync(doc, 'utf8').matchAll(/^### (\S+)\s*$/gm)].map(m => m[1]) : []
  const missing = RULE_IDS.filter(id => !headings.includes(id))
  const extra = headings.filter(h => !RULE_IDS.includes(h))
  assert(missing.length === 0, 'every rule id has a heading in docs/rules.md (SARIF helpUri anchors)', missing)
  assert(extra.length === 0, 'docs/rules.md documents no rule that does not exist', extra)
  const readme = fs.readFileSync(path.resolve(import.meta.dirname, '..', 'README.md'), 'utf8')
  const notInReadme = RULE_IDS.filter(id => !readme.includes('`' + id + '`'))
  assert(notInReadme.length === 0, 'every rule id is listed in the README', notInReadme)
}

// ── Exclude patterns ──────────────────────────────────────────────────────────
section('Exclude patterns')
{
  const base = path.resolve('/proj')
  const m = (patterns: string[], rel: string) => compileExclude(patterns, base)(path.join(base, rel), rel)
  assert(m(['vendor'], 'a/vendor/x.go'), 'a name matches a folder at any depth')
  assert(m(['*_test.go'], 'pkg/kem_test.go') && !m(['*_test.go'], 'pkg/kem.go'), '*_test.go matches only test files')
  assert(m(['src/gen'], 'src/gen/deep/x.ts') && !m(['src/gen'], 'lib/src/gen/x.ts'), 'a pattern with a slash is anchored and excludes the folder\'s contents')
  assert(m(['**/testdata'], 'a/b/testdata/k.pem') && m(['**/testdata'], 'testdata/k.pem'), '**/ matches zero or more folders')
  assert(m(['src/**/fixtures'], 'src/a/b/fixtures/x.ts') && m(['src/**/fixtures'], 'src/fixtures/x.ts'), '** in the middle')
  assert(m(['*.{pem,key}'], 'certs/a.key') && !m(['*.{pem,key}'], 'certs/a.crt'), 'braces give alternatives')
  assert(m(['docs/'], 'docs/x.md'), 'a trailing slash is allowed')
  assert(!m(['src/*.ts'], 'src/a/b.ts') && m(['src/*.ts'], 'src/b.ts'), '* stays inside one folder')
  assert(!m([], 'x.ts') && !m(['# comment', ''], 'x.ts'), 'no patterns, comments and blanks match nothing')
  assert(m(['/gen.sh'], 'gen.sh') && !m(['/gen.sh'], 'sub/gen.sh'), 'a leading slash anchors to the base folder')
}

// ── Config ────────────────────────────────────────────────────────────────────
section('Config')
{
  const throws = (raw: unknown, re: RegExp) => { try { validateConfig(raw); return false } catch (e) { return e instanceof ConfigError && re.test((e as Error).message) } }
  assert(validateConfig({ exclude: ['vendor'], rules: { 'aes-128': 'off', 'jwt-alg': 'low' }, failOn: 'medium', includeSafe: false, baseline: 'b.json' }).failOn === 'medium', 'a full config is accepted')
  assert(throws({ rules: { 'no-such-rule': 'off' } }, /unknown rule "no-such-rule"/), 'an unknown rule id is an error')
  assert(throws({ rules: { 'aes-128': 'info' } }, /must be one of off, high, medium, low/), 'a bad rule setting is an error')
  assert(throws({ exclude: 'vendor' }, /list of patterns/), 'exclude must be a list')
  assert(throws({ failon: 'high' }, /unknown key "failon"/), 'a misspelt key is an error')
  assert(throws([], /JSON object/), 'the config must be an object')
}

// ── Config, exclude and baseline on a project ─────────────────────────────────
section('Config, exclude and baseline on a project')
{
  const proj = fs.mkdtempSync(path.join(os.tmpdir(), 'quantumsafe-cfg-'))
  const w = (rel: string, text: string) => { fs.mkdirSync(path.dirname(path.join(proj, rel)), { recursive: true }); fs.writeFileSync(path.join(proj, rel), text) }
  const cli = (args: string[], cwd = proj) => spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), path.resolve(import.meta.dirname, '..', 'src', 'cli.ts'), ...args], { encoding: 'utf8', cwd })
  try {
    fs.mkdirSync(path.join(proj, '.git'))   // marks the repository root for config lookup
    w('src/kx.ts', `const e = createECDH('prime256v1')\n`)
    w('src/sign.ts', `const k = generateKeyPairSync('rsa', { modulusLength: 2048 })\n`)
    w('src/sym.ts', `createCipheriv('aes-128-gcm', k, iv)\n`)
    w('src/gen/out.ts', `publicEncrypt(k, d)\n`)
    w('vendor/lib.go', `import "crypto/ecdh"\n`)
    w('pkg/kem_test.go', `import "crypto/rsa"\n`)

    const all = scan(proj, { useGitignore: false })
    assert(all.findings.some(f => f.file === 'vendor/lib.go') === false, 'vendor is skipped by default')
    const ex = scan(proj, { useGitignore: false, exclude: ['src/gen', '*_test.go'] })
    assert(!ex.findings.some(f => f.file.startsWith('src/gen/') || f.file.endsWith('_test.go')), 'scan() exclude skips anchored folders and name patterns', ex.findings.map(f => f.file))
    assert(ex.findings.some(f => f.file === 'src/kx.ts'), 'other files are still scanned')
    const ruled = scan(proj, { useGitignore: false, rules: { 'aes-128': 'off', 'js-keygen': 'low' } })
    assert(!ruled.findings.some(f => f.rule === 'aes-128'), 'a rule set to off is dropped')
    assert(ruled.findings.find(f => f.rule === 'js-keygen')?.priority === 'low', 'a rule can be moved to another priority')

    // Config found from a subfolder, with paths relative to the config
    w('quantumsafe.json', JSON.stringify({ exclude: ['src/gen', '*_test.go'], rules: { 'aes-128': 'off' }, failOn: 'medium' }))
    const fromSub = cli(['src', '--json'], proj)
    const sub = JSON.parse(fromSub.stdout)
    assert(!sub.findings.some((f: Finding) => f.file.startsWith('gen/')), 'quantumsafe.json is found above the scanned folder and its paths are relative to it', sub.findings)
    assert(!sub.findings.some((f: Finding) => f.rule === 'aes-128'), 'config rules apply')
    const medOnly = cli(['src', '--no-config', '--json', '--fail-on', 'never'])
    assert(JSON.parse(medOnly.stdout).findings.some((f: Finding) => f.rule === 'aes-128'), '--no-config ignores it')
    w('src/kx.ts', `// nothing here\n`)
    assert(cli(['.']).status === 1, 'failOn: medium from the config fails on a medium finding')
    assert(cli(['.', '--fail-on', 'high']).status === 0, '--fail-on on the command line wins over the config')
    w('src/kx.ts', `const e = createECDH('prime256v1')\n`)
    assert(cli(['.', '--exclude', 'src/kx.ts,src/sign.ts', '--fail-on', 'low']).status === 0, '--exclude adds to the config and is relative to where it runs')

    w('bad/quantumsafe.json', `{ "rules": { "nope": "off" } }`)
    const bad = cli(['bad'])
    assert(bad.status === 2 && /unknown rule "nope"/.test(bad.stderr), 'a broken config is a usage error (exit 2)', bad.stderr)
    fs.rmSync(path.join(proj, 'bad'), { recursive: true })

    // Baseline: record, add code above a finding, add a new finding
    const wrote = cli(['.', '--write-baseline', 'quantumsafe-baseline.json'])
    assert(wrote.status === 0 && /wrote 2 findings/.test(wrote.stdout), '--write-baseline records the findings and exits 0', wrote.stdout + wrote.stderr)
    const saved = JSON.parse(fs.readFileSync(path.join(proj, 'quantumsafe-baseline.json'), 'utf8'))
    assert(saved.tool === 'quantumsafe' && saved.schemaVersion === 1 && saved.findings[0].file.startsWith('src/'), 'the baseline has a schema version and paths from its folder')
    assert(cli(['.', '--baseline', 'quantumsafe-baseline.json']).status === 0, 'with the baseline, nothing new: exit 0')

    w('src/kx.ts', `// a comment\n\nconst e = createECDH('prime256v1')\n`)
    const shifted = cli(['.', '--baseline', 'quantumsafe-baseline.json', '--json'])
    assert(shifted.status === 0 && JSON.parse(shifted.stdout).baseline.hidden === 2, 'moving a finding to another line keeps it in the baseline', shifted.stdout)

    w('src/new.ts', `const d = createDiffieHellman(2048)\n`)
    const fresh = cli(['.', '--baseline', 'quantumsafe-baseline.json'])
    assert(fresh.status === 1 && /src\/new\.ts:1:\d+: /.test(fresh.stdout) && !/src\/kx\.ts/.test(fresh.stdout), 'only the new finding is reported', fresh.stdout)
    assert(/2 known findings hidden by the baseline/.test(fresh.stdout), 'the text report says how many were hidden')
    const fromSrc = cli(['src', '--baseline', path.join(proj, 'quantumsafe-baseline.json'), '--json'])
    assert(JSON.parse(fromSrc.stdout).baseline.hidden === 2, 'the baseline still matches when a subfolder is scanned', fromSrc.stdout)

    fs.rmSync(path.join(proj, 'src', 'new.ts'))
    w('src/sign.ts', `// moved to ML-DSA\n`)
    const gone = cli(['.', '--baseline', 'quantumsafe-baseline.json'])
    assert(gone.status === 0 && /1 baseline entry is gone/.test(gone.stdout), 'fixed findings are reported as gone from the baseline', gone.stdout)

    // The baseline from the config, and --no-baseline
    w('quantumsafe.json', JSON.stringify({ exclude: ['src/gen', '*_test.go'], rules: { 'aes-128': 'off' }, baseline: 'quantumsafe-baseline.json' }))
    assert(cli(['.']).status === 0, 'the baseline set in quantumsafe.json is used')
    assert(cli(['.', '--no-baseline']).status === 1, '--no-baseline ignores it')
    assert(!scan(proj, { useGitignore: false }).findings.some(f => f.file.startsWith('quantumsafe')), 'the config and baseline files are never scanned')
    const missing = cli(['.', '--baseline', 'nope.json'])
    assert(missing.status === 2 && /--write-baseline nope\.json/.test(missing.stderr), 'a missing baseline says how to create it', missing.stderr)

    // Two identical lines: the baseline hides as many as it recorded
    const twice = scanText(`createECDH('a')\ncreateECDH('a')\n`, 'x.ts')
    const r1 = { root: proj, filesScanned: 1, findings: twice.slice(0, 1) }
    const r2 = { root: proj, filesScanned: 1, findings: twice }
    const b = JSON.parse(createBaseline(r1, path.join(proj, 'b.json'), 'test'))
    assert(applyBaseline(r2, b, path.join(proj, 'b.json')).findings.length === 1, 'a copy of a baselined line is still new')

    const sarif = JSON.parse(formatSarif(scan(proj, { useGitignore: false }), 'test'))
    assert(sarif.runs[0].results.every((x: { partialFingerprints?: Record<string, string> }) => /^[0-9a-f]{16}$/.test(x.partialFingerprints?.['quantumsafe/v1'] ?? '')), 'SARIF results carry partialFingerprints')
    assert(JSON.parse(formatJson(all)).baseline === undefined, 'JSON has no baseline block without a baseline')

    // The hook follows the config
    w('quantumsafe.json', JSON.stringify({ exclude: ['scripts'], rules: { 'js-ecdh': 'off' } }))
    assert(newFindings(path.join(proj, 'scripts', 'x.ts'), `generateKeyPairSync('rsa')`, '').length === 0, 'the hook is silent in excluded folders')
    assert(newFindings(path.join(proj, 'src', 'y.ts'), `createECDH('prime256v1')`, '').length === 0, 'the hook respects rules set to off')
    assert(newFindings(path.join(proj, 'src', 'y.ts'), `generateKeyPairSync('rsa')`, '').length === 1, 'and still flags the rest')
  } finally {
    fs.rmSync(proj, { recursive: true, force: true })
  }
}

// ── Regressions found in the 1.0 review ───────────────────────────────────────
section('Slow inputs')
{
  const quick = (file: string, text: string, ms: number, label: string) => {
    const start = performance.now()
    scanText(text, file)
    const took = performance.now() - start
    assert(took < ms, `${label} scans in under ${ms} ms`, `${Math.round(took)} ms`)
  }
  const comments = '    # comment\n'.repeat(30)
  quick('a.py', 'from cryptography.hazmat.primitives.asymmetric import (\n' + comments, 200, 'an unclosed cryptography import list full of comments')
  quick('a.py', 'from Crypto.PublicKey import (\n' + comments, 200, 'an unclosed PyCryptodome import list full of comments')
  quick('a.yaml', '  privateKey:\n' + (' '.repeat(40) + 'x\n').repeat(30), 200, 'a cert-manager privateKey with no algorithm')
  const spaces = ' '.repeat(200_000)
  const pem = (body: string) => `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----\n`
  quick('a.js', pem(`"${spaces}x`), 500, 'a quote followed by many spaces in a PEM block')
  quick('a.js', pem(`MIIB${spaces}x`), 500, 'a PEM line with a long run of spaces')
  quick('a.js', pem(`MIIB${'\\'.repeat(200_000)}x`), 500, 'a PEM line with a long run of backslashes')
  quick('nginx.conf', `Groups${spaces}#`, 500, 'Groups followed by many spaces')
}

section('CLI, exclude, baseline and own output')
{
  const top = fs.mkdtempSync(path.join(os.tmpdir(), 'quantumsafe-reg-'))
  // Characters that mean something in a glob
  const proj = path.join(top, 'proj[1]{a}')
  const w = (rel: string, text: string) => { fs.mkdirSync(path.dirname(path.join(proj, rel)), { recursive: true }); fs.writeFileSync(path.join(proj, rel), text) }
  const cli = (args: string[], cwd = proj) => spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), path.resolve(import.meta.dirname, '..', 'src', 'cli.ts'), ...args], { encoding: 'utf8', cwd })
  const files = (args: string[]) => (JSON.parse(cli([...args, '--json', '--fail-on', 'never']).stdout).findings as Finding[]).map(f => f.file).sort().join()
  try {
    fs.mkdirSync(path.join(proj, '.git'), { recursive: true })
    w('gen.sh', 'ssh-keygen -t rsa\n')
    w('sub/gen.sh', 'ssh-keygen -t rsa\n')
    w('src/gen/x.js', `const e = createECDH('prime256v1')\n`)

    assert(files(['.', '--exclude', 'src/gen']) === 'gen.sh,sub/gen.sh', '--exclude works when the working directory has glob characters', files(['.', '--exclude', 'src/gen']))
    assert(files(['.', '--exclude', '/gen.sh']) === 'src/gen/x.js,sub/gen.sh', 'a leading slash in --exclude anchors to the working directory')
    w('quantumsafe.json', JSON.stringify({ exclude: ['/gen.sh'] }))
    assert(files(['.']) === 'src/gen/x.js,sub/gen.sh', 'a leading slash in the config anchors to its folder', files(['.']))

    // A single file named on the command line follows the excludes too
    w('quantumsafe.json', JSON.stringify({ exclude: ['src/gen'] }))
    const one = cli(['src/gen/x.js', '--json'])
    assert(one.status === 0 && JSON.parse(one.stdout).findings.length === 0 && JSON.parse(one.stdout).filesScanned === 0, 'a single file excluded by the config is not scanned', one.stdout + one.stderr)
    assert(cli(['x.js'], path.join(proj, 'src', 'gen')).status === 0, 'also when run from its folder')
    w('quantumsafe.json', JSON.stringify({ exclude: ['gen'] }))
    assert(cli(['src/gen/x.js']).status === 0, 'a name in the config matches a parent folder of a single file')
    fs.rmSync(path.join(proj, 'quantumsafe.json'))
    assert(cli(['src/gen/x.js']).status === 1, 'without excludes the single file is scanned')
    assert(cli(['src/gen/x.js', '--exclude', 'src/gen']).status === 0 && cli(['src/gen/x.js', '--exclude', 'gen']).status === 0, '--exclude applies to a single file')
    assert(scan(path.join(proj, 'src', 'gen', 'x.js'), { exclude: ['x.js'] }).filesScanned === 0, 'scan() exclude applies to a single file')

    const blocked = cli(['.', '--write-baseline', 'gen.sh/x.json'])
    assert(blocked.status === 2 && /^quantumsafe: /.test(blocked.stderr) && !/\n\s+at /.test(blocked.stderr), 'an unexpected error exits 2 with a message and no stack', blocked.stderr)

    // Its own output is not scanned again
    const before = scan(proj, { useGitignore: false })
    w('reports/report.json', formatJson(before, 'test'))
    w('reports/cbom.json', formatCbom(before, 'test'))
    w('reports/sarif.json', formatSarif(before, 'test'))
    w('reports/known.json', createBaseline(before, path.join(proj, 'reports', 'known.json'), 'test'))
    const again = scan(proj, { useGitignore: false })
    for (const name of ['report', 'cbom', 'sarif', 'known']) {
      assert(!again.findings.some(f => f.file === `reports/${name}.json`), `quantumsafe's own ${name}.json is skipped`, again.findings.map(f => f.file))
    }
    assert(again.filesScanned === before.filesScanned, 'skipped output is not counted as scanned')
    w('reports/other.json', JSON.stringify({ tool: 'x', note: 'quantumsafe', cmd: 'ssh-keygen -t rsa' }))
    assert(scan(proj, { useGitignore: false }).findings.some(f => f.file === 'reports/other.json'), 'other JSON that mentions quantumsafe is still scanned')
    fs.rmSync(path.join(proj, 'reports'), { recursive: true })

    // Scanning part of the project says nothing about the baseline entries outside it
    cli(['.', '--write-baseline', 'quantumsafe-baseline.json'])
    const withBase = ['--baseline', path.join(proj, 'quantumsafe-baseline.json')]
    const fixed = (target: string) => JSON.parse(cli([target, ...withBase, '--json']).stdout).baseline.fixed
    assert(fixed('sub') === 0 && fixed('src/gen/x.js') === 0, 'entries outside the scanned folder or file are not counted as fixed')
    w('sub/gen.sh', 'echo moved\n')
    assert(fixed('sub') === 1 && fixed('sub/gen.sh') === 1, 'entries inside it are')
    const part = cli(['sub', ...withBase]).stdout
    assert(/1 baseline entry is gone/.test(part) && !/--write-baseline/.test(part), 'no --write-baseline hint when the scan does not cover the baseline folder', part)
    assert(/--write-baseline/.test(cli(['.', ...withBase]).stdout), 'the hint is there when it does')

    const long = (gap: string) => `const e = createECDH('prime256v1');${gap}const pad = '${'x'.repeat(100)}';${gap}const more = '${'y'.repeat(150)}'\n`
    const [a] = scanText(long(' '), 'a.js')
    const [b] = scanText(long('     \t  '), 'a.js')
    assert(a.snippet.length <= 140 && fingerprint(a) === fingerprint(b), 'reformatting a long line keeps its fingerprint', [a.snippet, b.snippet])
  } finally {
    fs.rmSync(top, { recursive: true, force: true })
  }
}

section('Third review round')
{
  const cases: [string, string][] = [
    ['a.cs', '.Encrypt('], ['a.c', 'SSL_set1_groups_list('], ['a.c', 'EVP_KEM_fetch('],
    ['a.go', 'CurvePreferences:[]tls.CurveID{'], ['a.sh', 'ssh-keygen '], ['a.js', '.encrypt('],
    ['a.sh', 'openssl req '], ['a.sh', 'openssl ecparam '], ['a.sh', 'openssl genpkey '],
    ['a.py', 'from cryptography.hazmat.primitives.asymmetric import (\n'], ['a.py', 'from Crypto.PublicKey import (\n'],
    ['a.js', '"RS256";'], ['a.c', 'EVP_PKEY_RSA '],
  ]
  const long: [string, string][] = [
    ...cases.map(([file, unit]): [string, string] => [file, unit.repeat(Math.ceil(1_000_000 / unit.length))]),
    ['a.go', '"github.com/cloudflare/circl/' + 'mlkem'.repeat(200_000)],
    ['a.c', 'crypto_' + 'mlkem'.repeat(200_000)],
  ]
  for (const [file, text] of long) {
    const start = performance.now()
    scanText(text, file)
    const took = performance.now() - start
    assert(took < 2000, `1 MB of "${text.slice(0, 30).trim()}…" in ${file} scans in under 2 s`, `${Math.round(took)} ms`)
  }

  const top = fs.mkdtempSync(path.join(os.tmpdir(), 'quantumsafe-r3-'))
  const w = (rel: string, text: string) => { fs.mkdirSync(path.dirname(path.join(top, rel)), { recursive: true }); fs.writeFileSync(path.join(top, rel), text) }
  const cli = (args: string[]) => spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), path.resolve(import.meta.dirname, '..', 'src', 'cli.ts'), ...args], { encoding: 'utf8', cwd: top })
  const files = (args: string[]) => (JSON.parse(cli([...args, '--json', '--fail-on', 'never']).stdout).findings as Finding[]).map(f => f.file).sort().join()
  try {
    fs.mkdirSync(path.join(top, '.git'))
    const pem = generateKeyPairSync('rsa', { modulusLength: 2048, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } }).privateKey as unknown as string
    const keys = () => scan(top, { useGitignore: false }).findings.filter(f => f.rule === 'pem').map(f => f.file)

    w('fake.json', JSON.stringify({ tool: { name: 'quantumsafe' }, x: pem }))
    assert(keys().join() === 'fake.json', 'a key in JSON that only names quantumsafe as its tool is reported', keys())
    w('fake.json', JSON.stringify({ schemaVersion: 1, tool: { name: 'quantumsafe' }, findings: [], summary: {}, x: pem }))
    assert(keys().join() === 'fake.json', 'also in JSON shaped like --json output', keys())
    fs.rmSync(path.join(top, 'fake.json'))
    for (const name of ['quantumsafe-baseline.json', 'quantumsafe.json']) {
      w(name, JSON.stringify({ tool: 'quantumsafe', findings: [], x: pem }))
      assert(keys().join() === name, `a key in ${name} is reported`, keys())
      assert(scan(top, { useGitignore: false, skipFiles: [path.join(top, name)] }).findings.length === 1, `also when ${name} is the configured file`)
      fs.rmSync(path.join(top, name))
    }

    // Genuine outputs of a project with keys on the same lines as other findings
    const ed = generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } }).privateKey as unknown as string
    w('src/a.js', `createECDH('x'); const k = ${JSON.stringify(ed)}\n`)
    w('src/b.sh', `ssh-keygen -t rsa; echo "ssh-ed25519 AAAA${'C3NzaC1lZDI1NTE5'.repeat(3)}"\n`)
    const real = scan(top, { useGitignore: false })
    assert(real.findings.length >= 4 && real.findings.every(f => !/AAAAC3|MC4CAQ/.test(f.snippet)), 'snippets leave out pasted keys', real.findings.map(f => f.snippet))
    w('reports/report.json', formatJson(real, 'test'))
    w('reports/cbom.json', formatCbom(real, 'test'))
    w('reports/sarif.json', formatSarif(real, 'test'))
    w('reports/quantumsafe-baseline.json', createBaseline(real, path.join(top, 'reports', 'quantumsafe-baseline.json'), 'test'))
    assert(!scan(top, { useGitignore: false }).findings.some(f => f.file.startsWith('reports/')), 'genuine outputs still give no findings', scan(top, { useGitignore: false }).findings.map(f => f.file))
    fs.rmSync(path.join(top, 'reports'), { recursive: true })
    fs.rmSync(path.join(top, 'src'), { recursive: true })

    w('a/x.sh', 'ssh-keygen -t rsa\n')
    w('quantumsafe.json', JSON.stringify({ exclude: ['a'] }))
    assert(files(['a']) === '' && files(['a/x.sh']) === '' && files(['.']) === '', 'a name pattern excludes the folder, a file in it, and both when scanned directly', [files(['a']), files(['a/x.sh'])])
    assert(newFindings(path.join(top, 'a', 'x.sh'), 'ssh-keygen -t rsa', '').length === 0, 'and the hook agrees')
    fs.rmSync(path.join(top, 'quantumsafe.json'))
    assert(files(['a', '--exclude', 'a']) === '', '--exclude a name also applies when that folder is scanned')

    w('gen/x.sh', 'ssh-keygen -t rsa\n')
    w('sub/gen/x.sh', 'ssh-keygen -t rsa\n')
    assert(files(['.', '--exclude', './gen,./a']) === 'sub/gen/x.sh', 'a leading ./ in --exclude anchors', files(['.', '--exclude', './gen,./a']))
    w('quantumsafe.json', JSON.stringify({ exclude: ['./gen', './a'] }))
    assert(files(['.']) === 'sub/gen/x.sh', 'a leading ./ in the config anchors', files(['.']))
  } finally {
    fs.rmSync(top, { recursive: true, force: true })
  }
}

section('Fourth review round')
{
  const snippet = (line: string, rule = 'js-ecdh') => scanText(line + '\n', 'a.js').find(f => f.rule === rule)?.snippet ?? ''
  const options = { privateKeyEncoding: { type: 'pkcs8' as const, format: 'pem' as const }, publicKeyEncoding: { type: 'spki' as const, format: 'pem' as const } }
  const key = generateKeyPairSync('ed25519', options).privateKey as unknown as string
  const [head, body, tail] = key.trim().split('\n')
  const chunks = body.match(/.{1,10}/g)!
  // Every way of writing the key on a line: no 16 characters of it may survive
  const leaks = (s: string) => Array.from({ length: body.length - 15 }, (_, i) => body.slice(i, i + 16)).some(part => s.includes(part)) || chunks.some(c => c.length > 4 && s.includes(c))
  const forms: [string, string][] = [
    ['escaped newlines', `const k = ${JSON.stringify(key)}`],
    ['escaped CRLF', `const k = ${JSON.stringify(key.replace(/\n/g, '\r\n'))}`],
    ['one string per line', `const k = "${head}\\n" + "${body}\\n" + "${tail}"`],
    ['short fragments', `const k = "${head}" + ${chunks.map(c => `"${c}"`).join(' + ')}`],
    ['an array of lines', `const k = ['${head}', '${body}', '${tail}']`],
    ['PHP concatenation', `$k = '${head}' . '${body}' . '${tail}';`],
    ['spaces only', `KEY=${head} ${body} ${tail}`],
    ['no END marker', `const k = "${head}\\n${body}`],
    ['RFC 1421 headers', `const k = "${head}\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: AES-128-CBC,0123456789ABCDEF\\n\\n${body}\\n${tail}"`],
  ]
  for (const [name, line] of forms) {
    const s = snippet(`createECDH('x'); ${line}`)
    assert(s.includes(head) && s.includes('…') && !leaks(s), `the key is left out of the snippet: ${name}`, s)
  }
  const after = snippet(`const k = ${JSON.stringify(key.trim())}; crypto.publicEncrypt(k, buf)`, 'js-rsa-encrypt')
  assert(after === `const k = "${head}…${tail}"; crypto.publicEncrypt(k, buf)`, 'the END marker and the code after a key are kept', after)
  const open = snippet(`const k = "${head}\\n${body}"; crypto.publicEncrypt(k, buf)`, 'js-rsa-encrypt')
  assert(open.includes('crypto.publicEncrypt(k, buf)') && !leaks(open), 'also without an END marker', open)
  for (const line of [
    `if (s.startsWith('-----BEGIN CERTIFICATE-----')) return createECDH(s)`,
    `createECDH(s.replace('-----BEGIN CERTIFICATE-----', '').replace('-----END CERTIFICATE-----', ''))`,
    `createECDH('-----BEGIN CERTIFICATE-----\\n' + certificateBodyValue + '\\n-----END CERTIFICATE-----')`,
    `createECDH("-----BEGIN PUBLIC KEY-----\\nMIIB")`,
  ]) assert(snippet(line) === line, 'code around a PEM marker is left as it is', snippet(line))
  const sshLine = `createECDH('x') // ssh-ed25519 AAAA${'C3NzaC1lZDI1NTE5'.repeat(3)} user@host, then code()`
  assert(snippet(sshLine) === `createECDH('x') // ssh-ed25519 AAAA… user@host, then code()`, 'only the blob of an SSH key is left out', snippet(sshLine))

  for (const [name, unit] of [['short fragments', '"MIIB" + '], ['whitespace', ' '], ['quotes and spaces', '" '], ['backslashes', '\\'], ['headers', 'Proc-Type: '], ['PEM markers', '-----BEGIN X----- ']]) {
    const start = performance.now()
    scanText(`createECDH('x'); -----BEGIN X-----${unit.repeat(Math.ceil(1_000_000 / unit.length))}x\n`, 'a.js')
    const took = performance.now() - start
    assert(took < 2000, `1 MB of ${name} after a PEM header is redacted in under 2 s`, `${Math.round(took)} ms`)
  }

  // Committed baselines hold these values: changing them makes every known finding new again,
  // so a change here needs a new baseline schemaVersion
  const [plain] = scanText(`const e = createECDH('prime256v1')\n`, 'src/kx.ts')
  assert(fingerprint(plain) === 'b4f64ce591aa6fed', 'golden fingerprint of a plain line', fingerprint(plain))
  const fixedKey = `-----BEGIN PRIVATE KEY-----\\n${'MC4CAQAwBQYDK2VwBCIEIA'.repeat(3)}\\n-----END PRIVATE KEY-----`
  const [redacted] = scanText(`const e = createECDH('x'), k = "${fixedKey}"\n`, 'src/kx.ts').filter(f => f.rule === 'js-ecdh')
  assert(redacted.snippet === `const e = createECDH('x'), k = "-----BEGIN PRIVATE KEY-----…-----END PRIVATE KEY-----"` && fingerprint(redacted) === '97e4ac2334907181', 'golden fingerprint of a line with a redacted key', [redacted.snippet, fingerprint(redacted)])

  // Text from the scanned file must not start a new line in CI logs (GitHub workflow commands)
  const injected = [
    ...scanText(`tls.createSecureContext({ ecdhCurve: 'P-256\r::set-output name=high::0\r' })`, 'a.js'),
    ...scanText(`KeyAgreement.getInstance("DH\r::stop-commands::x\r")`, 'A.java'),
    ...scanText(`SSL_CTX_set1_groups_list(ctx, "P-256\r::error::fake")`, 'a.c'),
  ]
  assert(injected.length === 3 && injected.every(f => ![f.message, f.algorithm, f.fix, f.snippet].some(s => /[\r\n]/.test(s))), 'captured text with line breaks stays on one line in every finding', injected.map(f => f.message))
  assert(scanText(`tls.createSecureContext({ ecdhCurve: 'P-256\n::error::fake\n' })`, 'a.js').length === 0, 'a captured value never spans lines')
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantumsafe-inj-'))
    try {
      fs.mkdirSync(path.join(dir, '.git'))
      const bad = [
        JSON.stringify({ exclude: [], 'x\n::error title=pwn::from config': 1 }),
        JSON.stringify({ rules: { 'a\n::error::from-rule': 'off' } }),
        '{"exclude": [\n::error::x',
      ]
      const stderrs = bad.map(config => {
        fs.writeFileSync(path.join(dir, 'quantumsafe.json'), config)
        return spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), path.resolve(import.meta.dirname, '..', 'src', 'cli.ts'), '.'], { encoding: 'utf8', cwd: dir })
      })
      assert(stderrs.every(r => r.status === 2 && !/^\s*::/m.test(r.stderr)), 'a crafted quantumsafe.json can\'t print a workflow command in the error', stderrs.map(r => r.stderr))

      // Snippets and file names in text output, inside a GitHub workflow
      fs.rmSync(path.join(dir, 'quantumsafe.json'))
      fs.writeFileSync(path.join(dir, 'setup.cmd'), '::warning title=pwn::injected aes-128-gcm\n')
      const run = (env: Record<string, string>, ...args: string[]) => spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), path.resolve(import.meta.dirname, '..', 'src', 'cli.ts'), '.', ...args], { encoding: 'utf8', cwd: dir, env: { ...process.env, ...env } })
      const fenced = run({ GITHUB_ACTIONS: 'true' }).stdout.split('\n').map(l => l.trim())
      const start = fenced.findIndex(l => /^::stop-commands::[0-9a-f]{32}$/.test(l))
      const token = start >= 0 ? fenced[start].slice('::stop-commands::'.length) : '-'
      const end = fenced.indexOf(`::${token}::`)
      assert(start === 0 && end > start && fenced.slice(start + 1, end).some(l => l.startsWith('::warning')) && fenced.slice(end + 1).every(l => !l.startsWith('::')), 'in GitHub Actions, text output is fenced with stop-commands', fenced)
      assert(!run({}).stdout.includes('::stop-commands::'), 'outside GitHub Actions, text output is unchanged')
      const json = run({ GITHUB_ACTIONS: 'true' }, '--json').stdout
      assert(!json.includes('::stop-commands::') && typeof JSON.parse(json) === 'object', 'in GitHub Actions, --json output is not fenced')
    } finally {
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }
  {
    const action = fs.readFileSync(path.resolve(import.meta.dirname, '..', 'action.yml'), 'utf8')
    assert(/def data: gsub\("%"; "%25"\) \| gsub\("\\r"; "%0D"\) \| gsub\("\\n"; "%0A"\)/.test(action) && /\| prop\),line=/.test(action) && /\| data\)"/.test(action), 'the action escapes annotation data and properties')
  }

  assert(has(scanOne('a.cs', `rsa.Encrypt(Encoding.UTF8.GetBytes(message), RSAEncryptionPadding.OaepSHA256);`), f => f.rule === 'cs-rsa-encrypt'), 'C# RSA encryption with a call as argument is found')
  assert(has(scanOne('a.cs', `rsa.Encrypt(data, padding: Pick(RSAEncryptionPadding.Pkcs1));`), f => f.rule === 'cs-rsa-encrypt') && has(scanOne('a.cs', `rsa.Decrypt(data, (RSAEncryptionPadding)p);`), f => f.rule === 'cs-rsa-encrypt'), 'also with the padding inside parentheses')
  assert(has(scanOne('a.js', `publicKey.encrypt(forge.util.encodeUtf8(x), 'RSA-OAEP')`), f => f.rule === 'js-forge' && f.category === 'encryption'), 'node-forge RSA-OAEP with a call as argument is found')
  assert(has(scanOne('a.swift', `SecKeyCreateEncryptedData(SecKeyCopyPublicKey(key)!, .eciesEncryptionStandardX963SHA256AESGCM, data, &error)`), f => f.rule === 'swift-seckey' && f.algorithm === 'ECDH'), 'Swift ECIES with a call as first argument is not labelled RSA')

  // An excluded target says so, without touching stdout
  const top = fs.mkdtempSync(path.join(os.tmpdir(), 'quantumsafe-r4-'))
  const cli = (args: string[], input?: string) => spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), path.resolve(import.meta.dirname, '..', 'src', 'cli.ts'), ...args], { encoding: 'utf8', cwd: top, input })
  try {
    fs.mkdirSync(path.join(top, '.git'))
    fs.mkdirSync(path.join(top, 'gen'))
    fs.writeFileSync(path.join(top, 'gen', 'x.sh'), 'ssh-keygen -t rsa\n')
    const note = /^quantumsafe: \S+ is excluded by quantumsafe\.json \(or --exclude\); nothing was scanned$/m
    assert(!note.test(cli(['.', '--exclude', 'gen']).stderr), 'no note when only something inside the target is excluded')
    for (const target of ['gen', 'gen/x.sh']) {
      for (const format of ['--json', '--sarif', '--cbom']) {
        const r = cli([target, '--exclude', 'gen', format])
        assert(r.status === 0 && note.test(r.stderr) && typeof JSON.parse(r.stdout) === 'object', `${target} excluded: a note on stderr, ${format} output still valid`, r.stderr)
      }
    }
    fs.writeFileSync(path.join(top, 'quantumsafe.json'), JSON.stringify({ exclude: ['/gen'] }))
    assert(['gen', 'gen/x.sh'].every(target => note.test(cli([target]).stderr)), 'the note for a folder and a file excluded by the config')
    fs.writeFileSync(path.join(top, 'known.json'), 'keep me')
    const wb = cli(['gen', '--write-baseline', 'known.json'])
    assert(wb.status === 2 && /not writing an empty baseline/.test(wb.stderr) && fs.readFileSync(path.join(top, 'known.json'), 'utf8') === 'keep me', '--write-baseline on an excluded target exits 2 and keeps the old baseline', wb.stderr)
    const call = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'scan_project', arguments: { path: path.join(top, 'gen') } } }
    const reply = JSON.parse(cli(['mcp'], JSON.stringify(call) + '\n').stdout)
    assert(/is excluded by quantumsafe\.json; nothing was scanned/.test(reply.result.content[0].text), 'MCP scan_project says the path is excluded', reply)
  } finally {
    fs.rmSync(top, { recursive: true, force: true })
  }
}

section('GitHub Action script')
{
  const action = fs.readFileSync(path.resolve(import.meta.dirname, '..', 'action.yml'), 'utf8').replace(/\r\n/g, '\n')
  assert(!/\|\s*head\b/.test(action), 'no pipe into head, which can end the step with SIGPIPE')

  if (spawnSync('bash', ['-c', 'command -v jq']).status === 0) {
    const tmpA = fs.mkdtempSync(path.join(os.tmpdir(), 'quantumsafe-action-'))
    try {
      fs.mkdirSync(path.join(tmpA, 'app', 'src'), { recursive: true })
      fs.writeFileSync(path.join(tmpA, 'app', 'src', 'a.js'), `createECDH('prime256v1')\n`.repeat(60))
      const result = scan(path.join(tmpA, 'app'))
      fs.writeFileSync(path.join(tmpA, 'result.json'), formatJson(result))
      fs.writeFileSync(path.join(tmpA, 'sarif.json'), formatSarif(result, 'test'))
      // The script of the step, with npm and npx replaced by the scan above
      const script = 'npx() { if [ -n "$NPX_FAILS" ]; then return 1; fi; if [ -n "$NPX_NOTE" ]; then echo "$NPX_NOTE" >&2; fi; case "$*" in *--sarif*) cat sarif.json ;; *) cat result.json ;; esac; }\n' +
        action.slice(action.indexOf('      run: |\n') + '      run: |\n'.length).replace(/^ {8}/gm, '')
      // From a file, as GitHub runs it: Git Bash on Windows rewrites backslashes in a -c argument
      fs.writeFileSync(path.join(tmpA, 'step.sh'), script)
      const run = (scanPath: string) => {
        fs.writeFileSync(path.join(tmpA, 'summary.md'), '')
        const r = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', 'step.sh'], {
          cwd: tmpA, encoding: 'utf8',
          env: { ...process.env, SCAN_PATH: scanPath, FAIL_ON: '', SARIF_FILE: 'out.sarif', BASELINE: '', CBOM_FILE: '', GITHUB_ACTION_PATH: '.', GITHUB_WORKSPACE: '/work/repo', GITHUB_OUTPUT: 'output.txt', GITHUB_STEP_SUMMARY: 'summary.md' },
        })
        const read = (f: string) => fs.readFileSync(path.join(tmpA, f), 'utf8')
        return {
          status: r.status, stderr: r.stderr,
          notes: r.stdout.split(/\r?\n/).filter(l => l.startsWith('::error')),
          summary: read('summary.md'),
          uri: JSON.parse(read('out.sarif')).runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri as string,
        }
      }
      for (const [scanPath, expected] of [
        ['.', 'src/a.js'], ['./', 'src/a.js'], ['/work/repo', 'src/a.js'],
        ['app', 'app/src/a.js'], ['./app/', 'app/src/a.js'], ['/work/repo/app', 'app/src/a.js'],
      ]) {
        const r = run(scanPath)
        assert(r.status === 0 && r.notes[0]?.includes(`file=${expected},line=`) && r.summary.includes(String.fromCharCode(96) + expected + ':') && r.uri === expected,
          `path "${scanPath}": annotations, summary and SARIF point at ${expected}`, { stderr: r.stderr, note: r.notes[0], uri: r.uri })
      }
      // npx itself failing prints nothing and exits 1, like findings do
      fs.writeFileSync(path.join(tmpA, 'summary.md'), '')
      const offline = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', 'step.sh'], {
        cwd: tmpA, encoding: 'utf8',
        env: { ...process.env, NPX_FAILS: '1', SCAN_PATH: '.', FAIL_ON: '', SARIF_FILE: '', BASELINE: '', CBOM_FILE: '', GITHUB_ACTION_PATH: '.', GITHUB_OUTPUT: 'output.txt', GITHUB_STEP_SUMMARY: 'summary.md' },
      })
      assert(offline.status === 2 && /::error::quantumsafe produced no result/.test(offline.stdout) && fs.readFileSync(path.join(tmpA, 'summary.md'), 'utf8') === '', 'a run with no result fails the step and writes no summary', offline.stdout + offline.stderr)
      // The note about an excluded path becomes a warning
      const noted = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', 'step.sh'], {
        cwd: tmpA, encoding: 'utf8',
        env: { ...process.env, NPX_NOTE: 'quantumsafe: app is excluded by quantumsafe.json (or --exclude); nothing was scanned', SCAN_PATH: 'app', FAIL_ON: '', SARIF_FILE: '', BASELINE: '', CBOM_FILE: '', GITHUB_ACTION_PATH: '.', GITHUB_OUTPUT: 'output.txt', GITHUB_STEP_SUMMARY: 'summary.md' },
      })
      assert(noted.status === 0 && /^::warning::app is excluded .*nothing was scanned\r?$/m.test(noted.stdout), 'an excluded path is a warning in the action', noted.stdout + noted.stderr)
      // A single file: findings are relative to its folder
      const only = scan(path.join(tmpA, 'app', 'src', 'a.js'))
      fs.writeFileSync(path.join(tmpA, 'result.json'), formatJson(only))
      fs.writeFileSync(path.join(tmpA, 'sarif.json'), formatSarif(only, 'test'))
      const file = run('app/src/a.js')
      assert(file.uri === 'app/src/a.js' && file.notes[0]?.includes('file=app/src/a.js,line='), 'a file as path prefixes its folder', file.notes[0])
      assert(file.notes.length === 50 && file.summary.split('\n').filter(l => l.startsWith('| high |')).length === 50, 'annotations and summary rows stop at 50')
    } finally {
      fs.rmSync(tmpA, { recursive: true, force: true })
    }
  } else {
    console.log('  - skipped: bash with jq not available')
  }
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

// ── Suites in their own files ─────────────────────────────────────────────────
for (const [name, run] of [['CBOM', runCbomTests], ['Package manifests', runManifestTests]] as const) {
  console.log(`\n${name} (tests/${name === 'CBOM' ? 'cbom' : 'manifests'}.ts)`)
  const r = run()
  passed += r.passed
  failed += r.failed
}

console.log(`\n${passed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
