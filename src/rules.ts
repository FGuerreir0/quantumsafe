// The patterns that find quantum-vulnerable cryptography, grouped by language.
//
// A rule is a global regex plus a function that turns a match into zero or more hits.
// Rules look for the places where an algorithm is chosen (key generation, an import, an
// algorithm name passed to an API, a config line), not every use of a key afterwards.

import { FIX, PRIORITY, fixFor } from './advice'
import type { Category, Priority } from './types'

export type Lang = 'js' | 'py' | 'go' | 'jvm' | 'cs' | 'rs' | 'php' | 'rb' | 'shell' | 'config'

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
  if (/withecdsa$/.test(n) || n === 'ecdsa' || n.startsWith('ecdsa-sha2') || n === 'ecdsa-sk') return { algorithm: 'ECDSA', category: 'signature' }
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

/** Hits for a comma-separated import list, one per vulnerable name. */
function importList(list: string, names: Record<string, () => Hit>): Hit[] {
  const hits: Hit[] = []
  for (const raw of list.replace(/[()\\]/g, ' ').split(/[,\s]+/)) {
    const name = raw.split(/\s+as\s+/)[0].trim()
    const make = names[name]
    if (make) hits.push(make())
  }
  return hits
}

// ── Rules ──────────────────────────────────────────────────────────────────────

const CODE: Lang[] = ['js', 'py', 'go', 'jvm', 'cs', 'rs', 'php', 'rb']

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
    pattern: /(?:\bfrom\s+|\brequire\s*\(\s*|\bimport\s*\(\s*|^\s*import\s+)['"`](node-rsa|jsrsasign|elliptic|eccrypto|secp256k1|tweetnacl|node-forge|@noble\/secp256k1|@noble\/ed25519|@noble\/curves(?:\/[\w.-]+)?|@noble\/post-quantum(?:\/[\w.-]+)?|crystals-kyber|pqc-kyber|mlkem)['"`]/gm,
    hit: m => {
      const lib = m[1]
      if (lib === 'node-rsa' || lib === 'jsrsasign') return key('RSA', `RSA library imported (${lib})`)
      if (lib === 'node-forge') return key('RSA/EC', 'node-forge imported (RSA and EC keys)')
      if (lib === 'tweetnacl') return kx('X25519/Ed25519', 'tweetnacl imported (X25519 box, Ed25519 sign)')
      if (lib === '@noble/ed25519' || /\/(ed25519|ed448)/.test(lib)) return sig('Ed25519', `Ed25519 library imported (${lib})`)
      if (lib.startsWith('@noble/post-quantum') || lib === 'mlkem') return safeHit('ML-KEM/ML-DSA', `library imported (${lib})`)
      if (lib === 'crystals-kyber' || lib === 'pqc-kyber') return safeHit('Kyber', `library imported (${lib})`)
      if (lib === '@noble/curves') return key('EC', 'elliptic-curve library imported (@noble/curves)')
      return sig('ECDSA', `elliptic-curve library imported (${lib})`)
    },
  },
  {
    id: 'js-forge', langs: ['js'],
    pattern: /\bpki\.(rsa\.generateKeyPair|ed25519\.generateKeyPair)\s*\(|\.encrypt\s*\([^)\n]*['"`]RSA-OAEP['"`]/g,
    hit: m => m[1]?.startsWith('ed25519')
      ? sig('Ed25519', 'Ed25519 key pair generated with node-forge')
      : m[1] ? key('RSA', 'RSA key pair generated with node-forge') : enc('RSA', 'RSA-OAEP encryption with node-forge'),
  },
  {
    id: 'js-tls-groups', langs: ['js'],
    pattern: /\becdhCurve\s*:\s*['"`]([^'"`]+)['"`]/g,
    hit: m => /mlkem/i.test(m[1])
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
    pattern: /\bfrom\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+([^\n#]+)/g,
    hit: m => importList(m[1], {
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
    pattern: /\bfrom\s+Crypto(?:dome)?\.PublicKey\s+import\s+([^\n#]+)/g,
    hit: m => importList(m[1], {
      RSA: () => key('RSA', 'RSA imported from PyCryptodome'),
      ECC: () => key('EC', 'ECC imported from PyCryptodome'),
      DSA: () => sig('DSA', 'DSA imported from PyCryptodome'),
      ElGamal: () => kx('ElGamal', 'ElGamal imported from PyCryptodome'),
    }),
  },
  {
    id: 'py-libraries', langs: ['py'],
    pattern: /^\s*(?:import|from)\s+(rsa|ecdsa|nacl\.public|nacl\.signing|oqs|pqcrypto[\w.]*|kyber[\w.]*)\b/gm,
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
    pattern: /"(crypto\/rsa|crypto\/ecdsa|crypto\/ecdh|crypto\/ed25519|crypto\/dsa|crypto\/elliptic|golang\.org\/x\/crypto\/curve25519|golang\.org\/x\/crypto\/ed25519|crypto\/mlkem|github\.com\/cloudflare\/circl\/[\w/]*(?:mlkem|mldsa|kyber|dilithium|slhdsa)[\w/]*)"/g,
    hit: m => {
      const p = m[1]
      if (/mlkem|mldsa|slhdsa/.test(p)) return safeHit(p.includes('dsa') ? 'ML-DSA' : 'ML-KEM', `package imported (${p})`)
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
    pattern: /CurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{([^}]*)\}/g,
    hit: m => /MLKEM/i.test(m[1])
      ? safeHit('X25519MLKEM768', 'TLS curve preference')
      : kx('ECDHE', 'TLS CurvePreferences without X25519MLKEM768', FIX.tlsGroups),
  },

  // Java / Kotlin / Scala ────────────────────────────────────────────────────
  {
    id: 'jvm-getinstance', langs: ['jvm'],
    pattern: /\b(KeyPairGenerator|Signature|KeyAgreement|Cipher|KeyFactory|KEM)\.getInstance\s*\(\s*"([^"]+)"/g,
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
    pattern: /\.(Encrypt|Decrypt)\s*\([^)\n]*RSAEncryptionPadding/g,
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
    pattern: /^\s*(?:pub\s+)?use\s+(rsa|p256|p384|p521|k256|ecdsa|ed25519_dalek|x25519_dalek|ed25519|curve25519_dalek|ml_kem|ml_dsa|slh_dsa|pqcrypto\w*|oqs|kyber\w*)\b/gm,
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
    pattern: /\bOPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b|\bopenssl_(public_encrypt|private_decrypt)\s*\(/g,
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

  // Commands in scripts, Dockerfiles, CI files, package.json ─────────────────
  {
    id: 'cmd-openssl', langs: ['shell', 'config', 'js'],
    pattern: /\bopenssl\s+(genrsa|dhparam|ecparam\b[^\n]*-genkey|genpkey\b[^\n]*-algorithm\s+([\w-]+)|req\b[^\n]*-newkey\s+([\w:-]+))/g,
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
    id: 'cmd-ssh-keygen', langs: ['shell', 'config', 'js'],
    pattern: /\bssh-keygen\b[^\n]*?-t\s+(rsa|dsa|ecdsa|ed25519|ecdsa-sk|ed25519-sk)\b/g,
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
    pattern: /^[ \t]*(ssl_ecdh_curve|ssl_conf_command[ \t]+(?:Groups|Curves)|SSLOpenSSLConfCmd[ \t]+(?:Groups|Curves)|Groups|Curves)[ \t]*[=\s][ \t]*([^\s;#"]+)/gim,
    hit: m => {
      // A bare "Groups" / "Curves" key only counts when its value names TLS groups
      if (/^(Groups|Curves)$/i.test(m[1].trim()) && !/x25519|x448|p-?256|p-?384|p-?521|prime256v1|secp\d+|ffdhe|mlkem/i.test(m[2])) return null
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
    id: 'pq-named', langs: [...CODE, 'shell', 'config'],
    pattern: /\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|mlkem768x25519-sha256|ML-KEM-(?:512|768|1024)|ML-DSA-(?:44|65|87)|SLH-DSA-[\w-]+|Kyber(?:512|768|1024)|Dilithium[235])\b/g,
    hit: m => safeHit(m[1], 'named'),
  },
]

// ── Keys in any text file ──────────────────────────────────────────────────────

/** SSH public keys: authorized_keys, known_hosts, *.pub, or pasted into config */
export const SSH_PUBLIC_KEY = /\b(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+AAAA[0-9A-Za-z+/=]{20,}/g

export const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g

export { PRIORITY }
