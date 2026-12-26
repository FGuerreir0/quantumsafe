// The patterns that find quantum-vulnerable cryptography, grouped by language.
//
// A rule is a global regex plus a function that turns a match into zero or more hits.
// Rules look for the places where an algorithm is chosen (key generation, an import, an
// algorithm name passed to an API, a config line), not every use of a key afterwards.

import { FIX, PRIORITY, fixFor } from './advice'
import type { Category, Priority } from './types'

export type Lang = 'js' | 'py' | 'go' | 'jvm' | 'cs' | 'rs' | 'php' | 'rb' | 'c' | 'swift' | 'tf' | 'shell' | 'config' | 'manifest'

export interface Hit {
  algorithm: string
  category: Category
  message: string
  fix?: string
  priority?: Priority
  /** Offset of the hit inside the match, when it isn't at the start */
  offset?: number
}

export interface Rule {
  id: string
  langs: Lang[] | 'all'
  pattern: RegExp
  /** Only keep a match if its line also matches this (cuts noise for short tokens) */
  lineFilter?: RegExp
  hit: (m: RegExpExecArray) => Hit | Hit[] | null
}

// ── Algorithm names ────────────────────────────────────────────────────────────

interface Algo { algorithm: string; category: Category }

const SAFE = /^(ml-?kem|ml-?dsa|slh-?dsa|mlkem|mldsa|slhdsa|x25519mlkem|secp\d+r1mlkem|mlkem\d+x25519)/i
const PRE_STANDARD = /^(kyber|dilithium|sphincs|falcon)/i

/** Turns an algorithm name, as an API or a config spells it, into a label and a category. */
export function classify(raw: string): Algo | null {
  const name = raw.trim()
  const n = name.toLowerCase()
  if (SAFE.test(n) || PRE_STANDARD.test(n) || /^sntrup761/.test(n)) return { algorithm: name, category: 'post-quantum' }
  if (n === 'rsa-oaep' || n.startsWith('rsa/')) return { algorithm: 'RSA', category: 'encryption' }
  if (n === 'rsa' || n === 'rsa-pss' || n === 'rsassa-pkcs1-v1_5' || n === 'rsassa-pss') {
    return { algorithm: 'RSA', category: n === 'rsa' ? 'key-material' : 'signature' }
  }
  if (/^rsa[:-]?(\d{3,5})$/.test(n)) return { algorithm: `RSA-${n.match(/(\d{3,5})/)![1]}`, category: 'key-material' }
  if (/with(rsa|rsaencryption)(\/pss|andmgf1)?$/.test(n) || /^rsa-sha/.test(n)) return { algorithm: 'RSA', category: 'signature' }
  if (/with(plain-)?ecdsa(inp1363format)?$/.test(n) || n === 'ecdsa' || n.startsWith('ecdsa-sha2') || n === 'ecdsa-sk') return { algorithm: 'ECDSA', category: 'signature' }
  if (/withdsa$/.test(n) || n === 'dsa' || n === 'ssh-dss') return { algorithm: 'DSA', category: 'signature' }
  if (n === 'ecdh' || n === 'ecdhe') return { algorithm: 'ECDH', category: 'key-exchange' }
  if (n === 'ec' || n === 'ecc') return { algorithm: 'EC', category: 'key-material' }
  if (n === 'ed25519' || n === 'ed25519-sk' || n === 'ssh-ed25519' || n === 'eddsa') return { algorithm: 'Ed25519', category: 'signature' }
  if (n === 'ed448') return { algorithm: 'Ed448', category: 'signature' }
  if (n === 'x25519') return { algorithm: 'X25519', category: 'key-exchange' }
  if (n === 'x448') return { algorithm: 'X448', category: 'key-exchange' }
  if (n === 'xdh') return { algorithm: 'X25519/X448', category: 'key-exchange' }
  if (n === 'dh' || n === 'diffiehellman' || n === 'dhe' || n === 'elgamal') return { algorithm: name.toUpperCase() === 'ELGAMAL' ? 'ElGamal' : 'DH', category: 'key-exchange' }
  return null
}

/** A hit for a classified algorithm, with the standard message and fix. */
function algoHit(a: Algo | null, what: string, offset?: number): Hit | null {
  if (!a) return null
  if (a.category === 'post-quantum') return safeHit(a.algorithm, what, offset)
  return { ...a, message: `${a.algorithm} ${what}`, fix: fixFor(a.category), offset }
}

function safeHit(algorithm: string, what: string, offset?: number): Hit {
  const pre = PRE_STANDARD.test(algorithm)
  return {
    algorithm, category: 'post-quantum', offset,
    message: `${algorithm} ${what}${pre ? ' (pre-standard)' : ''}`,
    fix: pre ? FIX.preStandard : FIX.safe,
  }
}

const kx = (algorithm: string, message: string, fix = FIX.keyExchange): Hit => ({ algorithm, category: 'key-exchange', message, fix })
const sig = (algorithm: string, message: string, fix = FIX.signature): Hit => ({ algorithm, category: 'signature', message, fix })
const enc = (algorithm: string, message: string): Hit => ({ algorithm, category: 'encryption', message, fix: FIX.encryption })
const key = (algorithm: string, message: string): Hit => ({ algorithm, category: 'key-material', message, fix: FIX.keyMaterial })

/**
 * Hits for a Python import list (the match's first group), one per vulnerable name. In a
 * parenthesised list over several lines, a name is reported on its own line.
 */
function importList(m: RegExpExecArray, names: Record<string, () => Hit>): Hit[] {
  const hits: Hit[] = []
  const start = m[0].length - m[1].length
  // Comments are blanked, not removed, so offsets stay true
  const list = m[1].replace(/#[^\n]*/g, c => ' '.repeat(c.length))
  for (const n of list.matchAll(/(\w+)(?:\s+as\s+\w+)?/g)) {
    if (!Object.hasOwn(names, n[1])) continue
    const later = list.slice(0, n.index).includes('\n')
    hits.push({ ...names[n[1]](), offset: later ? start + n.index! : undefined })
  }
  return hits
}

// ── Dependencies declared in package manifests ─────────────────────────────────

type Libs = Record<string, (name: string) => Hit>

/** A vulnerable library is inventory: the code that uses it is reported on its own, so it ranks low. */
const dep = (make: typeof key, algorithm: string) => (name: string): Hit =>
  ({ ...make(algorithm, `${algorithm} library declared as a dependency (${name})`), priority: 'low' })
const pqDep = (algorithm: string) => (name: string): Hit => safeHit(algorithm, `library declared as a dependency (${name})`)

/** package.json and composer.json: `"name": "version"` */
const JSON_LIBS: Libs = {
  'node-rsa': dep(key, 'RSA'), jsrsasign: dep(key, 'RSA'), 'node-forge': dep(key, 'RSA/EC'), sshpk: dep(key, 'RSA/EC'),
  elliptic: dep(sig, 'ECDSA'), eccrypto: dep(sig, 'ECDSA'), secp256k1: dep(sig, 'ECDSA'), '@noble/secp256k1': dep(sig, 'ECDSA'),
  '@noble/curves': dep(key, 'EC'), '@noble/ed25519': dep(sig, 'Ed25519'), ed25519: dep(sig, 'Ed25519'),
  tweetnacl: dep(kx, 'X25519/Ed25519'), 'paragonie/sodium_compat': dep(kx, 'X25519/Ed25519'), 'simplito/elliptic-php': dep(sig, 'ECDSA'),
  '@noble/post-quantum': pqDep('ML-KEM/ML-DSA'), mlkem: pqDep('ML-KEM'), 'crystals-kyber': pqDep('Kyber'), 'pqc-kyber': pqDep('Kyber'),
}

/** requirements.txt, Pipfile, pyproject.toml, setup.cfg. Names normalised: lower case, "-" for "_" and "." */
const PY_LIBS: Libs = {
  rsa: dep(key, 'RSA'), ecdsa: dep(sig, 'ECDSA'), ed25519: dep(sig, 'Ed25519'), x25519: dep(kx, 'X25519'), pynacl: dep(kx, 'X25519/Ed25519'),
  'liboqs-python': pqDep('liboqs/pqcrypto'), oqs: pqDep('liboqs/pqcrypto'), pqcrypto: pqDep('liboqs/pqcrypto'),
  'kyber-py': pqDep('Kyber'), 'dilithium-py': pqDep('Dilithium'), mlkem: pqDep('ML-KEM'),
}

/** Cargo.toml; `pqcrypto-*` is matched by prefix */
const RUST_LIBS: Libs = {
  rsa: dep(key, 'RSA'), p256: dep(sig, 'ECDSA'), p384: dep(sig, 'ECDSA'), p521: dep(sig, 'ECDSA'), k256: dep(sig, 'ECDSA'), ecdsa: dep(sig, 'ECDSA'),
  ed25519: dep(sig, 'Ed25519'), 'ed25519-dalek': dep(sig, 'Ed25519'), 'x25519-dalek': dep(kx, 'X25519'), 'curve25519-dalek': dep(key, 'Curve25519'),
  'ml-kem': pqDep('ML-KEM'), 'ml-dsa': pqDep('ML-DSA'), 'slh-dsa': pqDep('SLH-DSA'), pqcrypto: pqDep('liboqs/pqcrypto'), oqs: pqDep('liboqs/pqcrypto'),
}

/** go.mod, without the major-version suffix */
const GO_LIBS: Libs = {
  'filippo.io/edwards25519': dep(sig, 'Ed25519'),
  'github.com/decred/dcrd/dcrec/secp256k1': dep(sig, 'ECDSA'),
  'github.com/btcsuite/btcd/btcec': dep(sig, 'ECDSA'),
  'github.com/open-quantum-safe/liboqs-go': pqDep('liboqs/pqcrypto'),
}

const GEM_LIBS: Libs = { ed25519: dep(sig, 'Ed25519'), x25519: dep(kx, 'X25519'), rbnacl: dep(kx, 'X25519/Ed25519') }

const lookup = (libs: Libs, name: string): ((name: string) => Hit) | undefined => Object.hasOwn(libs, name) ? libs[name] : undefined
const pyLib = (name: string) => lookup(PY_LIBS, name.toLowerCase().replace(/[_.]/g, '-'))
/** A TOML table key can name a Python package or a Rust crate */
const tomlLib = (name: string) => pyLib(name) ?? (name.startsWith('pqcrypto-') ? RUST_LIBS.pqcrypto : lookup(RUST_LIBS, name))

/**
 * Reads a manifest line by line, keeping track of the TOML / INI section and of multi-line
 * lists, so that a library's name only counts where the syntax declares a dependency.
 */
function manifestDeps(text: string): Hit[] {
  const hits: Hit[] = []
  let section: string | null = null
  let goBlock = false   // go.mod `require (`
  let pyArray = false   // pyproject `dependencies = [`
  let cfgList = false   // setup.cfg `install_requires =`
  let offset = 0

  const found = (make: ((name: string) => Hit) | undefined, name: string, column: number): void => {
    if (make) hits.push({ ...make(name), offset: offset + column })
  }
  /** `name`, `name>=1.0`, `name[extra]; marker`… at the start of a line */
  const requirement = (line: string, from = 0): void => {
    const m = /^(\s*)([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\]\s*)?(?=[=<>!~;@#\\]|$)/.exec(line.slice(from))
    if (m) found(pyLib(m[2]), m[2], from + m[1].length)
  }
  /** Requirement strings in a pyproject list, up to its closing bracket */
  const arrayItems = (line: string): void => {
    for (const m of line.matchAll(/(["'])\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]"']*\]\s*)?(?=[=<>!~;@(]|\1)/g)) {
      found(pyLib(m[2]), m[2], m.index! + m[0].indexOf(m[2]))
    }
    pyArray = !line.replace(/"[^"]*"|'[^']*'|#.*/g, '').includes(']')
  }

  const readLine = (line: string): void => {
    if (pyArray) return arrayItems(line)
    if (goBlock && /^\s*\)/.test(line)) { goBlock = false; return }

    const header = /^\s*\[\[?([^\]]+)\]\]?\s*(?:#.*)?$/.exec(line)
    if (header) {
      section = header[1].trim()
      cfgList = false
      // [dependencies.rsa], [packages.rsa]
      const table = /(?:dependencies|packages)\.["']?([\w-]+)["']?$/.exec(section)
      if (table) found(tomlLib(table[1]), table[1], line.indexOf(table[1]))
      return
    }

    // JSON
    for (const m of line.matchAll(/"([^"\\]+)"\s*:\s*"([^"\\]*)"/g)) {
      // The value has to be a version, range or source: a script or a path is not
      if (/^(?:[\^~*<>=\d]|v\d|workspace:|npm:|git|file:|link:|https?:|latest$|dev-)/.test(m[2])) found(lookup(JSON_LIBS, m[1]), m[1], m.index! + 1)
    }

    // Gemfile
    const gem = /^\s*gem[\s(]\s*["']([\w-]+)["']/.exec(line)
    if (gem) return found(lookup(GEM_LIBS, gem[1]), gem[1], line.indexOf(gem[1]))

    // go.mod
    if (/^\s*require\s*\(/.test(line)) { goBlock = true; return }
    const go = /^(\s*(?:require\s+)?)([\w.~-]+\/[\w./~-]+)\s+v\d/.exec(line)
    if (go) {
      if (goBlock || go[1].includes('require')) found(lookup(GO_LIBS, go[2].replace(/\/v\d+$/, '')), go[2], go[1].length)
      return
    }

    // setup.cfg
    if (cfgList && /^\s/.test(line)) return requirement(line)
    cfgList = false
    const cfg = /^([\w.-]+)\s*=/.exec(line)
    if (cfg && (/^(install|setup|tests)_requires?$/.test(cfg[1]) || section === 'options.extras_require') && !/=\s*\[/.test(line)) {
      cfgList = true
      return requirement(line, cfg[0].length)
    }

    // pyproject.toml lists
    const list = /^\s*["']?([\w.-]+)["']?\s*=\s*\[/.exec(line)
    if (list && (/dependencies$/.test(list[1]) || section === 'project.optional-dependencies' || section === 'dependency-groups')) {
      return arrayItems(line.slice(0, list[0].length).replace(/[^[]/g, ' ') + line.slice(list[0].length))
    }

    // Cargo.toml, Pipfile and Poetry tables
    const entry = /^(\s*["']?)([\w.-]+)["']?\s*=\s*["'{]/.exec(line)
    if (entry) {
      if (section !== null && /(?:dependencies|packages)$/.test(section)) found(tomlLib(entry[2]), entry[2], entry[1].length)
      return
    }

    // requirements.txt, which has no sections
    if (section === null) requirement(line)
  }

  for (const line of text.split('\n')) {
    readLine(line.replace(/\r$/, ''))
    offset += line.length + 1
  }
  return hits
}

// ── Rules ──────────────────────────────────────────────────────────────────────

const CODE: Lang[] = ['js', 'py', 'go', 'jvm', 'cs', 'rs', 'php', 'rb', 'c', 'swift']

export const RULES: Rule[] = [
  // JavaScript / TypeScript ──────────────────────────────────────────────────
  {
    id: 'js-keygen', langs: ['js'],
    pattern: /\bgenerateKeyPair(?:Sync)?\s*\(\s*['"`]([\w-]+)['"`]/g,
    hit: m => algoHit(classify(m[1]), 'key pair generated with node:crypto'),
  },
  {
    id: 'js-rsa-encrypt', langs: ['js'],
    pattern: /\b(publicEncrypt|privateDecrypt)\s*\(/g,
    hit: m => enc('RSA', `RSA encryption (crypto.${m[1]})`),
  },
  {
    id: 'js-rsa-sign', langs: ['js'],
    pattern: /\bcreate(?:Sign|Verify)\s*\(\s*['"`](RSA-[\w-]+)['"`]/gi,
    hit: m => sig('RSA', `RSA signature (${m[1]})`),
  },
  {
    id: 'js-ecdh', langs: ['js'],
    pattern: /\bcreateECDH\s*\(/g,
    hit: () => kx('ECDH', 'ECDH key exchange (crypto.createECDH)'),
  },
  {
    id: 'js-dh', langs: ['js'],
    pattern: /\b(createDiffieHellman(?:Group)?|getDiffieHellman)\s*\(/g,
    hit: m => kx('DH', `Diffie-Hellman key exchange (crypto.${m[1]})`),
  },
  {
    id: 'js-webcrypto', langs: ['js'],
    pattern: /\bname\s*:\s*['"`](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519|Ed448|X448)['"`]/g,
    hit: m => algoHit(classify(m[1]), 'in Web Crypto'),
  },
  {
    id: 'js-library', langs: ['js'],
    pattern: /(?:\bfrom\s+|\brequire\s*\(\s*|\bimport\s*\(\s*|^[ \t]*import\s+)['"`](node-rsa|jsrsasign|elliptic|eccrypto|secp256k1|tweetnacl|node-forge|@noble\/secp256k1|@noble\/ed25519|@noble\/curves(?:\/[\w.-]+)?|@noble\/post-quantum(?:\/[\w.-]+)?|crystals-kyber|pqc-kyber|mlkem)['"`]/gm,
    hit: m => {
      const lib = m[1]
      if (lib === 'node-rsa' || lib === 'jsrsasign') return key('RSA', `RSA library imported (${lib})`)
      if (lib === 'node-forge') return key('RSA/EC', 'node-forge imported (RSA and EC keys)')
      if (lib === 'tweetnacl') return kx('X25519/Ed25519', 'tweetnacl imported (X25519 box, Ed25519 sign)')
      if (lib === '@noble/ed25519') return sig('Ed25519', `Ed25519 library imported (${lib})`)
      // These curve modules export the signature and the key exchange together
      if (lib.startsWith('@noble/curves/ed25519')) return kx('X25519/Ed25519', `${lib} imported (X25519 and Ed25519)`)
      if (lib.startsWith('@noble/curves/ed448')) return kx('X448/Ed448', `${lib} imported (X448 and Ed448)`)
      if (lib.startsWith('@noble/post-quantum') || lib === 'mlkem') return safeHit('ML-KEM/ML-DSA', `library imported (${lib})`)
      if (lib === 'crystals-kyber' || lib === 'pqc-kyber') return safeHit('Kyber', `library imported (${lib})`)
      if (lib === '@noble/curves') return key('EC', 'elliptic-curve library imported (@noble/curves)')
      return sig('ECDSA', `elliptic-curve library imported (${lib})`)
    },
  },
  {
    id: 'js-forge', langs: ['js'],
    pattern: /\bpki\.(rsa\.generateKeyPair|ed25519\.generateKeyPair)\s*\(|\.encrypt\s*\((?:[^()\n]|\([^()\n]{0,200}\)){0,500}(?:\([^()\n]{0,200})?['"`]RSA-OAEP['"`]/g,
    hit: m => m[1]?.startsWith('ed25519')
      ? sig('Ed25519', 'Ed25519 key pair generated with node-forge')
      : m[1] ? key('RSA', 'RSA key pair generated with node-forge') : enc('RSA', 'RSA-OAEP encryption with node-forge'),
  },
  {
    id: 'js-tls-groups', langs: ['js'],
    pattern: /\becdhCurve\s*:\s*['"`]([^'"`\n]+)['"`]/g,
    // 'auto' is Node's default: OpenSSL's own list, which has X25519MLKEM768 from OpenSSL 3.5
    hit: m => m[1].trim().toLowerCase() === 'auto' ? null : /mlkem/i.test(m[1])
      ? safeHit('X25519MLKEM768', 'TLS group configured')
      : kx(m[1], `TLS key exchange groups without a post-quantum hybrid (ecdhCurve: ${m[1]})`, FIX.tlsGroups),
  },

  // JWT / JOSE: short tokens, so only on lines that look like token code ────
  {
    id: 'jwt-alg', langs: CODE,
    pattern: /['"`]((?:RS|PS|ES)(?:256|384|512)K?|EdDSA)['"`]/g,
    lineFilter: /alg|jwt|jws|jose|jwk|sign|token|verify/i,
    hit: m => sig(m[1].startsWith('E') ? (m[1] === 'EdDSA' ? 'Ed25519' : 'ECDSA') : 'RSA', `JWT signing algorithm ${m[1]}`, FIX.jwt),
  },

  // Python ───────────────────────────────────────────────────────────────────
  {
    id: 'py-cryptography', langs: ['py'],
    pattern: /\bfrom\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+(\((?:#[^\n]*(?=\n|$)|[^)#]){0,2000}\)|[^\n#]+)/g,
    hit: m => importList(m, {
      rsa: () => key('RSA', 'RSA imported from cryptography'),
      ec: () => key('EC', 'elliptic curves imported from cryptography (ECDSA / ECDH)'),
      dsa: () => sig('DSA', 'DSA imported from cryptography'),
      dh: () => kx('DH', 'Diffie-Hellman imported from cryptography'),
      ed25519: () => sig('Ed25519', 'Ed25519 imported from cryptography'),
      ed448: () => sig('Ed448', 'Ed448 imported from cryptography'),
      x25519: () => kx('X25519', 'X25519 imported from cryptography'),
      x448: () => kx('X448', 'X448 imported from cryptography'),
    }),
  },
  {
    id: 'py-oaep', langs: ['py'],
    pattern: /\b(?:padding\.OAEP|PKCS1_OAEP)\b/g,
    hit: () => enc('RSA', 'RSA encryption (OAEP)'),
  },
  {
    id: 'py-pycryptodome', langs: ['py'],
    pattern: /\bfrom\s+Crypto(?:dome)?\.PublicKey\s+import\s+(\((?:#[^\n]*(?=\n|$)|[^)#]){0,2000}\)|[^\n#]+)/g,
    hit: m => importList(m, {
      RSA: () => key('RSA', 'RSA imported from PyCryptodome'),
      ECC: () => key('EC', 'ECC imported from PyCryptodome'),
      DSA: () => sig('DSA', 'DSA imported from PyCryptodome'),
      ElGamal: () => kx('ElGamal', 'ElGamal imported from PyCryptodome'),
    }),
  },
  {
    id: 'py-libraries', langs: ['py'],
    pattern: /^[ \t]*(?:import|from)\s+(rsa|ecdsa|nacl\.public|nacl\.signing|oqs|pqcrypto[\w.]*|kyber[\w.]*)\b/gm,
    hit: m => {
      const lib = m[1]
      if (lib === 'rsa') return key('RSA', 'python-rsa imported')
      if (lib === 'ecdsa') return sig('ECDSA', 'ecdsa library imported')
      if (lib === 'nacl.public') return kx('X25519', 'PyNaCl public-key boxes (X25519)')
      if (lib === 'nacl.signing') return sig('Ed25519', 'PyNaCl signing (Ed25519)')
      if (lib.startsWith('kyber')) return safeHit('Kyber', `library imported (${lib})`)
      return safeHit('liboqs/pqcrypto', `library imported (${lib})`)
    },
  },
  {
    id: 'py-paramiko-keygen', langs: ['py'],
    pattern: /\b(RSAKey|ECDSAKey|DSSKey|Ed25519Key)\.generate\s*\(/g,
    hit: m => algoHit(classify({ RSAKey: 'rsa', ECDSAKey: 'ecdsa', DSSKey: 'dsa', Ed25519Key: 'ed25519' }[m[1]]!), 'SSH key generated with paramiko'),
  },

  // Go ───────────────────────────────────────────────────────────────────────
  {
    id: 'go-imports', langs: ['go'],
    pattern: /"(crypto\/rsa|crypto\/ecdsa|crypto\/ecdh|crypto\/ed25519|crypto\/dsa|crypto\/elliptic|golang\.org\/x\/crypto\/curve25519|golang\.org\/x\/crypto\/ed25519|crypto\/mlkem|github\.com\/cloudflare\/circl\/[\w/]{0,200}(?:mlkem|mldsa|kyber|dilithium|slhdsa)[\w/]{0,200})"/g,
    hit: m => {
      const p = m[1]
      if (/mlkem|mldsa|slhdsa/.test(p)) return safeHit(p.includes('slhdsa') ? 'SLH-DSA' : p.includes('mldsa') ? 'ML-DSA' : 'ML-KEM', `package imported (${p})`)
      if (/kyber|dilithium/.test(p)) return safeHit(p.includes('kyber') ? 'Kyber' : 'Dilithium', `package imported (${p})`)
      const map: Record<string, Hit> = {
        'crypto/rsa': key('RSA', 'crypto/rsa imported'),
        'crypto/ecdsa': sig('ECDSA', 'crypto/ecdsa imported'),
        'crypto/ecdh': kx('ECDH', 'crypto/ecdh imported'),
        'crypto/ed25519': sig('Ed25519', 'crypto/ed25519 imported'),
        'golang.org/x/crypto/ed25519': sig('Ed25519', 'x/crypto/ed25519 imported'),
        'crypto/dsa': sig('DSA', 'crypto/dsa imported'),
        'crypto/elliptic': key('EC', 'crypto/elliptic imported'),
        'golang.org/x/crypto/curve25519': kx('X25519', 'x/crypto/curve25519 imported'),
      }
      return map[p] ?? null
    },
  },
  {
    id: 'go-tls-curves', langs: ['go'],
    pattern: /CurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{([^}]{0,2000})\}/g,
    hit: m => /MLKEM/i.test(m[1])
      ? safeHit('X25519MLKEM768', 'TLS curve preference')
      : kx('ECDHE', 'TLS CurvePreferences without X25519MLKEM768', FIX.tlsGroups),
  },

  // Java / Kotlin / Scala ────────────────────────────────────────────────────
  {
    id: 'jvm-getinstance', langs: ['jvm'],
    pattern: /\b(KeyPairGenerator|Signature|KeyAgreement|Cipher|KeyFactory|KEM)\.getInstance\s*\(\s*"([^"\n]+)"/g,
    hit: m => {
      const [, api, name] = m
      if (SAFE.test(name) || PRE_STANDARD.test(name)) return safeHit(name, `via ${api}.getInstance`)
      if (api === 'Cipher') return /^rsa/i.test(name) ? enc('RSA', `RSA encryption (Cipher "${name}")`) : null
      if (api === 'KeyAgreement') return algoHit(classify(name) ?? { algorithm: name, category: 'key-exchange' }, `key agreement (KeyAgreement "${name}")`)
      return algoHit(classify(name), `(${api} "${name}")`)
    },
  },
  {
    id: 'jvm-bouncycastle-pqc', langs: ['jvm'],
    pattern: /\bimport\s+org\.bouncycastle\.pqc\.[\w.*]+/g,
    hit: () => safeHit('Bouncy Castle PQC', 'imported'),
  },

  // C# ───────────────────────────────────────────────────────────────────────
  {
    id: 'cs-create', langs: ['cs'],
    pattern: /\b(RSA|ECDsa|ECDiffieHellman|DSA)(?:Cng|OpenSsl)?\.Create\s*\(|\bnew\s+(RSACryptoServiceProvider|DSACryptoServiceProvider|RSACng|ECDsaCng|ECDiffieHellmanCng|RSAOpenSsl|ECDsaOpenSsl)\s*\(/g,
    hit: m => {
      const t = (m[1] ?? m[2]).replace(/(CryptoServiceProvider|Cng|OpenSsl)$/, '')
      if (t === 'RSA') return key('RSA', `RSA key (${m[0].replace(/\s*\($/, '')})`)
      if (t === 'ECDsa') return sig('ECDSA', 'ECDSA key created')
      if (t === 'ECDiffieHellman') return kx('ECDH', 'ECDH key created')
      return sig('DSA', 'DSA key created')
    },
  },
  {
    id: 'cs-rsa-encrypt', langs: ['cs'],
    // One level of nested calls, or the padding inside one still open. The alternatives can't overlap
    pattern: /\.(Encrypt|Decrypt)\s*\((?:[^()\n]|\([^()\n]{0,200}\)){0,500}(?:\([^()\n]{0,200})?RSAEncryptionPadding/g,
    hit: () => enc('RSA', 'RSA encryption (RSAEncryptionPadding)'),
  },
  {
    id: 'cs-pqc', langs: ['cs'],
    pattern: /\b(MLKem|MLDsa|SlhDsa)\b/g,
    hit: m => safeHit(m[1].replace('MLKem', 'ML-KEM').replace('MLDsa', 'ML-DSA').replace('SlhDsa', 'SLH-DSA'), 'in .NET'),
  },

  // Rust ─────────────────────────────────────────────────────────────────────
  {
    id: 'rs-crates', langs: ['rs'],
    pattern: /^[ \t]*(?:pub\s+)?use\s+(rsa|p256|p384|p521|k256|ecdsa|ed25519_dalek|x25519_dalek|ed25519|curve25519_dalek|ml_kem|ml_dsa|slh_dsa|pqcrypto\w*|oqs|kyber\w*)\b/gm,
    hit: m => {
      const c = m[1]
      if (/^(ml_kem|ml_dsa|slh_dsa)$/.test(c)) return safeHit(c.replace(/_/g, '-').toUpperCase(), 'crate used')
      if (/^(pqcrypto|oqs|kyber)/.test(c)) return safeHit(c.startsWith('kyber') ? 'Kyber' : c, 'crate used')
      if (c === 'rsa') return key('RSA', 'rsa crate used')
      if (c === 'x25519_dalek') return kx('X25519', 'x25519-dalek used')
      if (c === 'ed25519_dalek' || c === 'ed25519') return sig('Ed25519', `${c} used`)
      if (c === 'curve25519_dalek') return key('Curve25519', 'curve25519-dalek used')
      return sig('ECDSA', `${c} crate used`)
    },
  },
  {
    id: 'rs-ring', langs: ['rs'],
    pattern: /\bring::(signature|agreement)::(\w+)/g,
    hit: m => {
      const [, mod, item] = m
      if (mod === 'agreement') return /X25519|ECDH/.test(item) ? kx(item.startsWith('X') ? 'X25519' : 'ECDH', `ring key agreement (${item})`) : null
      if (/^RSA/.test(item)) return sig('RSA', `ring RSA signature (${item})`)
      if (/^ECDSA/.test(item)) return sig('ECDSA', `ring ECDSA signature (${item})`)
      if (/^ED25519|Ed25519/.test(item)) return sig('Ed25519', `ring Ed25519 signature (${item})`)
      return null
    },
  },

  // PHP ──────────────────────────────────────────────────────────────────────
  {
    id: 'php-openssl', langs: ['php'],
    pattern: /\bOPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b|\bopenssl_(public_encrypt|private_decrypt)\s*\((?=\s*[$\w'"])/g,
    hit: m => m[2] ? enc('RSA', `RSA encryption (openssl_${m[2]})`) : algoHit(classify(m[1]), `key (OPENSSL_KEYTYPE_${m[1]})`),
  },
  {
    id: 'php-sodium', langs: ['php'],
    pattern: /\bsodium_crypto_(box|kx|scalarmult|sign)\w*\s*\(/g,
    hit: m => m[1] === 'sign' ? sig('Ed25519', 'libsodium signing (Ed25519)') : kx('X25519', `libsodium ${m[1]} (X25519)`),
  },

  // Ruby ─────────────────────────────────────────────────────────────────────
  {
    id: 'rb-openssl', langs: ['rb'],
    pattern: /\bOpenSSL::PKey::(RSA|EC|DSA|DH)\b/g,
    hit: m => algoHit(classify(m[1]), `key (OpenSSL::PKey::${m[1]})`),
  },
  {
    id: 'rb-ed25519', langs: ['rb'],
    pattern: /\b(Ed25519::SigningKey|RbNaCl::(?:SigningKey|Box|PrivateKey))\b/g,
    hit: m => m[1].includes('Box') || m[1].includes('PrivateKey') ? kx('X25519', `${m[1]} (X25519)`) : sig('Ed25519', `${m[1]} (Ed25519)`),
  },

  // C / C++ / Objective-C: OpenSSL, libsodium, mbedTLS ─────────────────────────
  {
    id: 'c-openssl-evp', langs: ['c'],
    pattern: /\bEVP_PKEY_(RSA_PSS|RSA|EC|DHX|DH|DSA|X25519|X448|ED25519|ED448)\b/g,
    hit: m => {
      const t = m[1]
      const name = t === 'RSA_PSS' ? 'RSA-PSS' : t === 'DHX' ? 'DH' : t === 'ED25519' ? 'Ed25519' : t === 'ED448' ? 'Ed448' : t
      return algoHit(classify(name), `key type in OpenSSL (EVP_PKEY_${t})`)
    },
  },
  {
    id: 'c-openssl-name', langs: ['c'],
    pattern: /\b(EVP_PKEY_CTX_new_from_name|EVP_PKEY_Q_keygen|EVP_PKEY_fromdata_init|EVP_KEM_fetch|EVP_SIGNATURE_fetch|EVP_KEYMGMT_fetch)\s*\([^;"]{0,300}?"([\w-]+)"/g,
    hit: m => algoHit(classify(m[2]), `in OpenSSL (${m[1]} "${m[2]}")`, m[0].lastIndexOf(m[2]) - 1),
  },
  {
    id: 'c-openssl-legacy', langs: ['c'],
    pattern: /\b(RSA_generate_key(?:_ex)?|RSA_public_encrypt|RSA_private_decrypt|RSA_sign|RSA_verify|EC_KEY_new_by_curve_name|EC_KEY_generate_key|ECDH_compute_key|ECDSA_(?:do_)?sign|DH_generate_key|DH_compute_key|DSA_generate_key|DSA_sign)\s*\(/g,
    hit: m => {
      const f = m[1]
      if (/^RSA_(public_encrypt|private_decrypt)$/.test(f)) return enc('RSA', `RSA encryption (${f})`)
      if (/^RSA_(sign|verify)$/.test(f)) return sig('RSA', `RSA signature (${f})`)
      if (f.startsWith('RSA_generate')) return key('RSA', `RSA key generated (${f})`)
      if (f === 'ECDH_compute_key') return kx('ECDH', 'ECDH key exchange (ECDH_compute_key)')
      if (f.startsWith('ECDSA')) return sig('ECDSA', `ECDSA signature (${f})`)
      if (f.startsWith('EC_KEY')) return key('EC', `EC key (${f})`)
      if (f.startsWith('DH_')) return kx('DH', `Diffie-Hellman key exchange (${f})`)
      return sig('DSA', `DSA (${f})`)
    },
  },
  {
    id: 'c-tls-groups', langs: ['c'],
    pattern: /\bSSL(?:_CTX)?_set1_(?:groups|curves)_list\s*\([^,]{1,300},\s*"([^"\n]+)"/g,
    hit: m => /mlkem/i.test(m[1])
      ? safeHit('X25519MLKEM768', 'TLS group configured')
      : kx(m[1], `TLS groups without a post-quantum hybrid (${m[1]})`, FIX.tlsGroups),
  },
  {
    id: 'c-sodium', langs: ['c'],
    pattern: /\bcrypto_(?:\w{0,100}?(mldsa|mlkem|xwing)\w{0,100}|(box|kx|scalarmult|sign)(?:_(?:keypair|seed_keypair|easy|open_easy|open|detached|open_detached|verify_detached|beforenm|easy_afternm|open_easy_afternm|seal|seal_open|client_session_keys|server_session_keys|base|init|update|final_create|final_verify|curve25519\w*|ed25519\w*|x25519\w*))?)\s*\(/g,
    hit: m => {
      const [call, pq, op] = m
      // Size and name getters (crypto_box_publickeybytes, crypto_sign_primitive) use no key
      if (/bytes|primitive/i.test(call)) return null
      if (pq) return safeHit(pq === 'mldsa' ? 'ML-DSA' : pq === 'mlkem' ? 'ML-KEM' : 'X-Wing', 'in libsodium-style crypto_* call')
      if (op === 'sign') return sig('Ed25519', 'libsodium signing (Ed25519)')
      // Point arithmetic on the Edwards curve, not an X25519 key exchange
      if (call.startsWith('crypto_scalarmult_ed25519')) return key('Ed25519', 'libsodium Ed25519 point multiplication')
      return kx('X25519', `libsodium crypto_${op} (X25519)`)
    },
  },
  {
    id: 'c-mbedtls', langs: ['c'],
    pattern: /\bmbedtls_(rsa|ecdh|ecdsa|dhm|ecp)_(?:init|setup|gen_\w+|genkey|make_\w+|calc_secret|compute_shared|read_public|write_signature\w*|read_signature\w*|sign\w*|verify\w*|pkcs1_\w+|import\w*)\s*\(|\bMBEDTLS_PK_(RSA|ECKEY|ECDSA)\b/g,
    hit: m => {
      const t = m[1] ?? m[2]
      if (t === 'rsa' || t === 'RSA') return key('RSA', 'RSA key in mbedTLS')
      if (t === 'ecdh') return kx('ECDH', 'ECDH key exchange in mbedTLS')
      if (t === 'dhm') return kx('DH', 'Diffie-Hellman key exchange in mbedTLS')
      if (t === 'ecp' || t === 'ECKEY') return key('EC', 'EC key in mbedTLS')
      return sig('ECDSA', 'ECDSA in mbedTLS')
    },
  },
  {
    id: 'c-liboqs', langs: ['c'],
    pattern: /\bOQS_(?:KEM|SIG)_alg_(ml_kem_\d+|ml_dsa_\d+|kyber_\d+|dilithium_\d|sphincs_\w+|falcon_\d+|slh_dsa_\w+)\b/g,
    hit: m => safeHit(m[1].replace(/^ml_kem_/, 'ML-KEM-').replace(/^ml_dsa_/, 'ML-DSA-').replace(/^kyber_/, 'Kyber').replace(/^dilithium_/, 'Dilithium'), 'in liboqs'),
  },
  {
    id: 'c-evp-symmetric', langs: ['c'],
    pattern: /\bEVP_(aes_128_\w+|des_ede3\w*)\s*\(/g,
    hit: m => m[1].startsWith('des')
      ? { algorithm: '3DES', category: 'symmetric', message: `Triple DES (EVP_${m[1]}), already weak today`, fix: FIX.symmetric }
      : { algorithm: 'AES-128', category: 'symmetric', message: `128-bit AES (EVP_${m[1]})`, fix: FIX.symmetric },
  },

  // Swift: CryptoKit and the Security framework ─────────────────────────────────
  {
    id: 'swift-cryptokit', langs: ['swift'],
    pattern: /\b(P256|P384|P521|Curve25519)\.(KeyAgreement|Signing)\b|\b(MLKEM768|MLKEM1024|XWingMLKEM768X25519|MLDSA65|MLDSA87)\b/g,
    hit: m => {
      if (m[3]) return safeHit(m[3].replace(/^MLKEM/, 'ML-KEM-').replace(/^MLDSA/, 'ML-DSA-').replace(/^XWingMLKEM768X25519$/, 'X-Wing (ML-KEM-768 + X25519)'), 'in CryptoKit')
      const curve = m[1] === 'Curve25519' ? (m[2] === 'Signing' ? 'Ed25519' : 'X25519') : m[2] === 'Signing' ? 'ECDSA' : 'ECDH'
      return m[2] === 'Signing' ? sig(curve, `${curve} signature (CryptoKit ${m[1]}.Signing)`) : kx(curve, `${curve} key agreement (CryptoKit ${m[1]}.KeyAgreement)`)
    },
  },
  {
    id: 'swift-seckey', langs: ['swift'],
    pattern: /\bkSecAttrKeyType(RSA|ECSECPrimeRandom|EC)\b|\bSecKeyCreateEncryptedData\s*\(((?:[^()\n]|\([^()\n]{0,200}\)){0,500})/g,
    hit: m => m[1] === undefined
      ? /ecies/i.test(m[2] ?? '')
        ? kx('ECDH', 'ECIES encryption (SecKeyCreateEncryptedData with an EC key)')
        : enc('RSA', 'RSA encryption (SecKeyCreateEncryptedData)')
      : m[1] === 'RSA' ? key('RSA', 'RSA key (kSecAttrKeyTypeRSA)') : key('EC', `EC key (kSecAttrKeyType${m[1]})`),
  },

  // Cloud keys and certificates: Terraform, CloudFormation, Kubernetes ─────────
  {
    id: 'tf-tls-private-key', langs: ['tf'],
    pattern: /\bresource\s+"tls_private_key"(?:(?!\bresource\s+")[\s\S]){0,4000}?\balgorithm\s*=\s*"(RSA|ECDSA|ED25519)"/g,
    hit: m => algoHit(classify(m[1] === 'ED25519' ? 'Ed25519' : m[1]), 'key generated (tls_private_key)', m[0].lastIndexOf(m[1]) - 1),
  },
  {
    id: 'cloud-kms-key', langs: ['tf', 'shell'],
    pattern: /\b(customer_master_key_spec|key_spec|KeySpec|key_algorithm|KeyAlgorithm)\b["']?\s*[:=]\s*["']?(RSA_\d{4}|ECC_NIST_P\d{3}|ECC_NIST_EDWARDS25519|ECC_SECG_P256K1|EC_prime256v1|EC_secp384r1|EC_secp521r1|ML_DSA_\d+)\b/g,
    hit: m => {
      const v = m[2]
      const at = m[0].lastIndexOf(v)
      if (v.startsWith('ML_DSA')) return safeHit(v.replace(/_/g, '-'), `cloud key (${m[1]})`, at)
      if (v === 'ECC_NIST_EDWARDS25519') return { ...sig('Ed25519', `Ed25519 cloud key (${m[1]} = ${v})`), offset: at }
      if (v.startsWith('RSA')) return { ...key(`RSA-${v.slice(4)}`, `RSA-${v.slice(4)} cloud key (${m[1]} = ${v})`), offset: at }
      return { ...key('EC', `EC cloud key (${m[1]} = ${v})`), offset: at }
    },
  },
  {
    id: 'gcp-kms-algorithm', langs: ['tf', 'shell'],
    pattern: /\b(RSA_(?:SIGN_PSS|SIGN_PKCS1|SIGN_RAW_PKCS1|DECRYPT_OAEP)_\d{4}\w*|EC_SIGN_(?:P256|P384|SECP256K1)_SHA\d+|EC_SIGN_ED25519|PQ_SIGN_ML_DSA_\d+|PQ_SIGN_SLH_DSA\w*|PQ_SIGN_HASH_SLH_DSA\w*)\b/g,
    hit: m => {
      const v = m[1]
      if (v.startsWith('PQ_')) return safeHit(v.includes('ML_DSA') ? `ML-DSA-${v.match(/\d+/)![0]}` : 'SLH-DSA', 'Cloud KMS key')
      if (v.startsWith('RSA_DECRYPT')) return enc('RSA', `RSA encryption key in Cloud KMS (${v})`)
      if (v.startsWith('RSA')) return sig('RSA', `RSA signing key in Cloud KMS (${v})`)
      return sig(v.includes('ED25519') ? 'Ed25519' : 'ECDSA', `signing key in Cloud KMS (${v})`)
    },
  },
  {
    id: 'azure-key-vault', langs: ['tf'],
    pattern: /\bresource\s+"azurerm_key_vault_key"(?:(?!\bresource\s+")[\s\S]){0,4000}?\bkey_type\s*=\s*"(RSA|RSA-HSM|EC|EC-HSM)"/g,
    hit: m => ({ ...key(m[1].startsWith('RSA') ? 'RSA' : 'EC', `${m[1]} key in Azure Key Vault`), offset: m[0].lastIndexOf(m[1]) - 1 }),
  },
  {
    id: 'k8s-cert-manager', langs: ['shell'],
    pattern: /^([ \t]*)privateKey:[ \t]*\r?\n(?:\1[ \t]+[^ \t\r\n][^\n]*\n|[ \t]*\r?\n){0,8}?\1[ \t]+algorithm:[ \t]*["']?(RSA|ECDSA|Ed25519|MLDSA\w*)\b/gm,
    hit: m => m[2].startsWith('MLDSA')
      ? safeHit('ML-DSA', 'certificate key (cert-manager privateKey.algorithm)', m[0].lastIndexOf(m[2]))
      : algoHit(classify(m[2]), 'certificate key (cert-manager privateKey.algorithm)', m[0].lastIndexOf(m[2])),
  },
  {
    id: 'k8s-ingress-curves', langs: ['shell'],
    pattern: /\bssl-ecdh-curve["']?[ \t]*:[ \t]*["']?([\w:-]+)/g,
    hit: m => /^auto$/i.test(m[1])   // OpenSSL's defaults, not a group list
      ? null
      : /mlkem/i.test(m[1])
        ? safeHit('X25519MLKEM768', 'TLS group configured')
        : kx(m[1], `TLS groups without a post-quantum hybrid (ingress-nginx ssl-ecdh-curve ${m[1]})`, FIX.tlsGroups),
  },

  // Package manifests: the whole file at once, since what a line means depends on where it is
  {
    id: 'deps-crypto-library', langs: ['manifest'],
    pattern: /[\s\S]+/g,
    hit: m => manifestDeps(m[0]),
  },

  // Commands in scripts, Dockerfiles, CI files, package.json ─────────────────
  {
    id: 'cmd-openssl', langs: ['shell', 'config', 'js', 'manifest'],
    pattern: /\bopenssl\s+(genrsa|dhparam|ecparam\b[^\n]{0,500}-genkey|genpkey\b[^\n]{0,500}-algorithm\s+([\w-]+)|req\b[^\n]{0,500}-newkey\s+([\w:-]+))/g,
    hit: m => {
      if (m[1] === 'genrsa') return key('RSA', 'RSA key generated (openssl genrsa)')
      if (m[1] === 'dhparam') return kx('DH', 'Diffie-Hellman parameters generated (openssl dhparam)')
      if (m[1].startsWith('ecparam')) return key('EC', 'EC key generated (openssl ecparam -genkey)')
      if (m[2]) return algoHit(classify(m[2]), `key generated (openssl genpkey -algorithm ${m[2]})`)
      if (m[3]) return algoHit(classify(m[3].split(':')[0] === 'rsa' ? m[3] : m[3].split(':')[0]), `key generated (openssl req -newkey ${m[3]})`)
      return null
    },
  },
  {
    id: 'cmd-ssh-keygen', langs: ['shell', 'config', 'js', 'manifest'],
    pattern: /\bssh-keygen\b[^\n]{0,500}?-t\s+(ecdsa-sk|ed25519-sk|rsa|dsa|ecdsa|ed25519)\b/g,
    hit: m => algoHit(classify(m[1]), `SSH key generated (ssh-keygen -t ${m[1]})`),
  },

  // Server configuration ──────────────────────────────────────────────────────
  {
    id: 'ssh-kex', langs: ['config'],
    pattern: /^[ \t]*KexAlgorithms[ \t]+([^\s#]+)/gim,
    hit: m => /mlkem|sntrup/i.test(m[1])
      ? safeHit(/mlkem/i.test(m[1]) ? 'mlkem768x25519-sha256' : 'sntrup761x25519-sha512', 'SSH key exchange')
      : kx('ECDH/DH', 'SSH KexAlgorithms without a post-quantum hybrid', FIX.sshKex),
  },
  {
    id: 'tls-groups', langs: ['config'],
    pattern: /^[ \t]*(ssl_ecdh_curve|ssl_conf_command[ \t]+(?:Groups|Curves)|SSLOpenSSLConfCmd[ \t]+(?:Groups|Curves)|Groups|Curves)(?:[ \t]*=|[ \t])[ \t]*([^\s;#"]+)/gim,
    hit: m => {
      // A bare "Groups" / "Curves" key only counts when its value names TLS groups
      if (/^(Groups|Curves)$/i.test(m[1].trim()) && !/x25519|x448|p-?256|p-?384|p-?521|prime256v1|secp\d+|ffdhe|mlkem/i.test(m[2])) return null
      // "auto" leaves OpenSSL's defaults, which include X25519MLKEM768 from OpenSSL 3.5
      if (/^auto$/i.test(m[2])) return null
      return /mlkem/i.test(m[2])
        ? safeHit('X25519MLKEM768', 'TLS group configured')
        : kx(m[2], `TLS groups without a post-quantum hybrid (${m[1].trim()} ${m[2]})`, FIX.tlsGroups)
    },
  },

  // Symmetric crypto weakened by Grover ───────────────────────────────────────
  {
    id: 'aes-128', langs: [...CODE, 'shell', 'config'],
    pattern: /\b(aes-?128(?:-(?:cbc|gcm|ctr|cfb8?|ofb|ecb|ccm|ocb|xts))?)\b/gi,
    hit: m => ({ algorithm: 'AES-128', category: 'symmetric', message: `128-bit AES (${m[1]})`, fix: FIX.symmetric }),
  },
  {
    id: 'webcrypto-aes-128', langs: ['js'],
    pattern: /\bname\s*:\s*['"`]AES-(?:GCM|CBC|CTR|KW)['"`]\s*,\s*length\s*:\s*128\b/g,
    hit: () => ({ algorithm: 'AES-128', category: 'symmetric', message: '128-bit AES key in Web Crypto', fix: FIX.symmetric }),
  },
  {
    id: '3des', langs: [...CODE, 'shell', 'config'],
    pattern: /\b(des-ede3(?:-cbc)?|3des|DESede|TripleDES)\b/gi,
    hit: m => ({ algorithm: '3DES', category: 'symmetric', message: `Triple DES (${m[1]}), already weak today`, fix: FIX.symmetric }),
  },

  // Already post-quantum, wherever it is named ────────────────────────────────
  {
    id: 'pq-named', langs: [...CODE, 'shell', 'config', 'manifest'],
    pattern: /\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519-sha256|ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87)|SLH-DSA-[\w-]+|Kyber(?:512|768|1024)|Dilithium[235])\b/g,
    hit: m => safeHit(m[1], 'named'),
  },
]

// ── Keys in any text file ──────────────────────────────────────────────────────

/** SSH public keys: authorized_keys, known_hosts, *.pub, or pasted into config */
export const SSH_PUBLIC_KEY = /\b(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+AAAA[0-9A-Za-z+/=]{20,}/g

// The body may not hold another BEGIN, so a marker string in code can't swallow a later key
export const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----((?:(?!-----BEGIN )[\s\S])*?)-----END \1-----/g

export { PRIORITY }

/** Every rule id a finding can carry, for validating the config. */
export const RULE_IDS: readonly string[] = [...RULES.map(r => r.id), 'pem', 'ssh-public-key']
