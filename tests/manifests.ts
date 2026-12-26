import { scanText } from '../src/index'
import { fileKind } from '../src/files'
import type { Finding } from '../src/index'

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

const deps = (file: string, lines: string[]) => scanText(lines.join('\n'), file).filter(f => f.rule === 'deps-crypto-library')

/** The library named in each finding's message, in line order */
const names = (fs: Finding[]) => [...fs].sort((a, b) => a.line - b.line).map(f => f.message.match(/dependency \(([^)]+)\)/)![1]).join(' ')

export function runManifestTests(): { passed: number; failed: number } {
  passed = 0
  failed = 0

  section('manifests: file kinds')
  for (const file of ['package.json', 'pyproject.toml', 'Pipfile', 'setup.cfg', 'go.mod', 'Cargo.toml', 'composer.json', 'Gemfile', 'requirements.txt', 'app/requirements-dev.txt']) {
    assert(fileKind(file) === 'manifest', `${file} is a manifest`, fileKind(file))
  }
  assert(fileKind('setup.py') === 'py', 'setup.py stays Python')
  assert(fileKind('notes.txt') === 'text', 'other .txt files stay text')
  for (const file of ['package-lock.json', 'Cargo.lock', 'Gemfile.lock', 'go.sum', 'composer.lock', 'Pipfile.lock']) {
    assert(fileKind(file) === null, `${file} is still skipped`)
  }

  section('manifests: package.json')
  {
    const f = deps('package.json', [
      `{`,
      `  "name": "node-rsa",`,
      `  "keywords": ["rsa", "elliptic"],`,
      `  "scripts": { "elliptic": "node bench.js rsa", "keys": "openssl genrsa -out k.pem" },`,
      `  "dependencies": {`,
      `    "node-rsa": "^1.1.1",`,
      `    "elliptic": "~6.5.4",`,
      `    "tweetnacl": "1.0.3",`,
      `    "@noble/curves": "workspace:*",`,
      `    "@noble/post-quantum": "latest"`,
      `  }`,
      `}`,
    ])
    assert(names(f) === 'node-rsa elliptic tweetnacl @noble/curves @noble/post-quantum', 'declared libraries, not the own name, keywords or scripts', f)
    assert(f.filter(x => x.category !== 'post-quantum').every(x => x.priority === 'low'), 'vulnerable dependencies are low priority')
    assert(f.some(x => x.line === 6 && x.algorithm === 'RSA' && x.category === 'key-material'), 'node-rsa is RSA key material', f)
    assert(f.some(x => x.algorithm === 'X25519/Ed25519' && x.category === 'key-exchange'), 'tweetnacl is key exchange')
    assert(f.some(x => x.priority === 'info' && x.line === 10), '@noble/post-quantum is info')
    assert(names(deps('package.json', [`{"dependencies":{"jsrsasign":"^11.0.0"}}`])) === 'jsrsasign', 'minified package.json')
    const all = scanText(`{ "scripts": { "keys": "openssl genrsa -out k.pem", "ssh": "ssh-keygen -t ed25519" } }`, 'package.json')
    assert(all.some(x => x.rule === 'cmd-openssl'), 'openssl genrsa in an npm script is still found', all)
    assert(all.some(x => x.rule === 'cmd-ssh-keygen'), 'ssh-keygen in an npm script is still found', all)
  }

  section('manifests: composer.json')
  {
    const f = deps('composer.json', [
      `{ "name": "paragonie/sodium_compat",`,
      `  "require": {`,
      `    "paragonie/sodium_compat": "^1.20",`,
      `    "simplito/elliptic-php": "dev-master",`,
      `    "phpseclib/phpseclib": "^3.0"`,
      `  } }`,
    ])
    assert(names(f) === 'paragonie/sodium_compat simplito/elliptic-php' && f.every(x => x.priority === 'low'), 'sodium_compat and elliptic-php, not phpseclib', f)
  }

  section('manifests: requirements.txt')
  {
    const f = deps('requirements.txt', [
      `# rsa is gone`,
      `-r base.txt`,
      `rsa==4.9`,
      `PyNaCl>=1.5  # boxes`,
      `ecdsa`,
      `ed25519[fast]; python_version > "3"`,
      `liboqs_python==0.10`,
      `kyber-py`,
      `pycryptodome==3.20`,
      `python-jose>=3`,
      `rsa-helpers==1.0`,
    ])
    assert(names(f) === 'rsa PyNaCl ecdsa ed25519 liboqs_python kyber-py', 'declared libraries only', f)
    assert(f.some(x => x.line === 3 && x.column === 1 && x.priority === 'low'), 'rsa is low priority on line 3', f)
    assert(f.some(x => x.line === 8 && x.priority === 'info' && x.algorithm === 'Kyber'), 'kyber-py is post-quantum')
    assert(deps('requirements-dev.txt', ['rsa>=4\r', 'ecdsa\r']).length === 2, 'CRLF line endings')
  }

  section('manifests: pyproject.toml, Pipfile, setup.cfg')
  {
    const f = deps('pyproject.toml', [
      `[project]`,
      `name = "ecdsa"`,
      `keywords = ["rsa"]`,
      `dependencies = [`,
      `  "rsa>=4.0",  # ] not the end`,
      `  "uvicorn[standard]",`,
      `  "pynacl",`,
      `  "pycryptodome",`,
      `]`,
      `classifiers = ["ed25519"]`,
      `[project.optional-dependencies]`,
      `pq = ["oqs", "dilithium-py>=1"]`,
      `[tool.poetry.dependencies]`,
      `ecdsa = "^0.18"`,
      `x25519 = { version = "*" }`,
    ])
    assert(names(f) === 'rsa pynacl oqs dilithium-py ecdsa x25519', 'PEP 621 and Poetry dependencies', f)
    const p = deps('Pipfile', [`[packages]`, `rsa = "*"`, `mlkem = "*"`, `requests = "*"`, `[scripts]`, `ecdsa = "python run.py"`])
    assert(names(p) === 'rsa mlkem', 'Pipfile packages, not scripts', p)
    const c = deps('setup.cfg', [`[metadata]`, `name = rsa`, `keywords =`, `    ecdsa`, `[options]`, `install_requires =`, `    rsa>=4`, `    pynacl`, `packages = find:`, `[options.extras_require]`, `pq = pqcrypto`])
    assert(names(c) === 'rsa pynacl pqcrypto', 'setup.cfg install_requires and extras', c)
  }

  section('manifests: go.mod')
  {
    const f = deps('go.mod', [
      `module example.com/ecdsa`,
      `require filippo.io/edwards25519 v1.1.0`,
      `require (`,
      `\tgithub.com/decred/dcrd/dcrec/secp256k1/v4 v4.3.0 // indirect`,
      `\tgithub.com/btcsuite/btcd/btcec/v2 v2.3.4`,
      `\tgithub.com/open-quantum-safe/liboqs-go v0.10.0`,
      `\tgithub.com/cloudflare/circl v1.5.0`,
      `)`,
      `exclude (`,
      `\tfilippo.io/edwards25519 v1.0.0`,
      `)`,
    ])
    assert(f.length === 4 && f.every(x => x.line <= 6), 'require lines and blocks only, circl skipped', f)
    assert(f.filter(x => x.priority === 'low').length === 3 && f.some(x => x.line === 6 && x.priority === 'info'), 'liboqs-go is info, the rest low', f)
  }

  section('manifests: Cargo.toml')
  {
    const f = deps('Cargo.toml', [
      `[package]`,
      `name = "rsa-tool"`,
      `[features]`,
      `ecdsa = []`,
      `[dependencies]`,
      `rsa = "0.9"`,
      `p256 = { version = "0.13", features = ["ecdsa"] }`,
      `ml-kem = "0.2"`,
      `pqcrypto-mlkem = "0.1"`,
      `[dev-dependencies]`,
      `x25519-dalek = "2"`,
      `[target.'cfg(unix)'.dependencies]`,
      `k256 = "0.13"`,
      `[dependencies.ed25519-dalek]`,
      `version = "2"`,
    ])
    assert(names(f) === 'rsa p256 ml-kem pqcrypto-mlkem x25519-dalek k256 ed25519-dalek', 'every dependencies table, nothing else', f)
    assert(f.filter(x => x.priority === 'info').length === 2, 'ml-kem and pqcrypto-* are post-quantum', f)
  }

  section('manifests: Gemfile')
  {
    const f = deps('Gemfile', [`source 'https://rubygems.org'`, `# gem 'x25519'`, `gem 'ed25519', '~> 1.3'`, `gem("rbnacl")`, `gem 'rails'`])
    assert(names(f) === 'ed25519 rbnacl' && f.every(x => x.priority === 'low'), 'ed25519 and rbnacl, not the comment', f)
  }

  section('manifests: large input')
  {
    const start = Date.now()
    deps('requirements.txt', ['a'.repeat(100000) + ' '.repeat(100000) + '?', ' '.repeat(100000) + 'x['.repeat(20000), '[' + ' '.repeat(100000), 'require' + ' '.repeat(100000)])
    assert(Date.now() - start < 2000, 'long lines scan quickly', Date.now() - start)
  }

  return { passed, failed }
}
