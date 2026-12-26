// Keys and certificates found in text: PEM blocks and SSH public keys. node:crypto reads
// the real algorithm and size, so a PEM labelled only "PRIVATE KEY" still gets a name.

import { createPrivateKey, createPublicKey, X509Certificate, type KeyObject } from 'node:crypto'
import { FIX } from './advice'
import { classify, type Hit } from './rules'

/** Named-curve OIDs, and group orders for keys with explicit parameters, as hex DER */
const CURVES: [der: string, name: string][] = [
  ['06082a8648ce3d030107', 'P-256'], ['06052b81040022', 'P-384'], ['06052b81040023', 'P-521'], ['06052b8104000a', 'secp256k1'],
  ['06052b81040021', 'secp224r1'], ['06082a8648ce3d030101', 'prime192v1'],
  ['ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551', 'P-256'],
  ['ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973', 'P-384'],
  ['01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409', 'P-521'],
  ['fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141', 'secp256k1'],
  ['06092b2403030208010107', 'brainpoolP256r1'], ['06092b240303020801010b', 'brainpoolP384r1'], ['06092b240303020801010d', 'brainpoolP512r1'],
]

/**
 * "RSA-2048", "EC P-256", "Ed25519", "ML-DSA-65"… from a key object and the PEM it came
 * from. The curve is read from the PEM: asymmetricKeyDetails aborts the whole process on
 * some malformed EC keys, which try/catch can't stop.
 */
export function describeKey(k: KeyObject, pem: string): string {
  const type: string = k.asymmetricKeyType ?? 'unknown'
  if (type === 'ec') {
    const der = Buffer.from(pem.replace(/-----[^-]+-----/g, ''), 'base64').toString('hex')
    return `EC ${CURVES.find(([bytes]) => der.includes(bytes))?.[1] ?? ''}`.trim()
  }
  const bits = () => (k.asymmetricKeyDetails as { modulusLength?: number } | undefined)?.modulusLength ?? '?'
  if (type === 'rsa' || type === 'rsa-pss') return `RSA-${bits()}`
  if (type === 'dsa') return `DSA-${bits()}`
  if (type === 'dh') return 'DH'
  const named: Record<string, string> = { ed25519: 'Ed25519', ed448: 'Ed448', x25519: 'X25519', x448: 'X448' }
  return named[type] ?? type.toUpperCase()
}

function isPostQuantum(label: string): boolean {
  return /^(ML-|SLH-)/i.test(label)
}

/** The key type written inside an OpenSSH private key (the format node:crypto can't read). */
function opensshKeyType(body: string): string | null {
  try {
    const bytes = Buffer.from(body.replace(/\s+/g, ''), 'base64').toString('latin1')
    const m = bytes.match(/ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com/)
    return m ? m[0] : null
  } catch {
    return null
  }
}

function sshLabel(type: string): string {
  if (type === 'ssh-rsa') return 'RSA'
  if (type === 'ssh-dss') return 'DSA'
  if (type.startsWith('ecdsa-sha2-nistp')) return `ECDSA P-${type.slice(-3)}`
  if (type.includes('ecdsa')) return 'ECDSA P-256 (security key)'
  if (type.includes('ed25519')) return type.startsWith('sk-') ? 'Ed25519 (security key)' : 'Ed25519'
  return type
}

/**
 * The base64 inside a PEM block, however a source file wraps it (indentation, comment
 * markers, quotes, concatenation, "\n" escapes, "\" continuations). Null when what is left isn't base64:
 * marker strings in code, templates and placeholders.
 */
function pemBase64(label: string, body: string): string | null {
  const lines = body
    // Each character can only match one way, and a run of backslashes is only tried from its start: both stay linear
    .replace(/["'`][ \t]*(?:[+.,][ \t]*)?(?:[\r\n]\s*)?["'`]/g, '\n')   // "…" + "…"
    .replace(/(?<!\\)(?:(?:\\+r)?\\+n|\\+r)/g, '\n')
    .split(/\r?\n/)
    .map(l => l.trim())
    .map(l => (l.endsWith('\\') ? l.slice(0, -1).trimEnd() : l)   // "\" continuation
      .replace(/^(?:\/\/+|#+|\*|--|;)(?:\s+|$)/, '')   // a commented-out key is still committed
      .replace(/^[+.]\s*(?=["'`])/, '')
      .replace(/(?:(?<=["'`\s])\+|[.,;])$/, '').trim()
      .replace(/^[bfru]{1,2}(?=["'])/, '')
      .replace(/^["'`]+|["'`]+$/g, ''))
    .filter(l => !/^[A-Za-z][\w-]*:/.test(l))   // RFC 1421 headers: Proc-Type, DEK-Info
  const joined = lines.join('')
  // A key flattened onto one line with spaces (as in some env vars): long base64 runs only, so
  // a placeholder sentence made of short words doesn't pass
  const b64 = /^(?:[A-Za-z0-9+/=]{16,} +)+[A-Za-z0-9+/=]{1,}$/.test(joined) ? joined.replace(/ +/g, '') : joined
  // EC parameters are only a curve's identifier, much shorter than any key
  const min = label === 'EC PARAMETERS' ? 8 : 40
  return b64.length >= min && /^[A-Za-z0-9+/=]+$/.test(b64) ? b64 : null
}

/** A hit for one PEM block, or null when it holds no key or nothing with a public-key algorithm. */
export function pemHit(label: string, body: string): Hit | null {
  const b64 = pemBase64(label, body)
  if (!b64) return null
  const pem = `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g)!.join('\n')}\n-----END ${label}-----\n`
  const safe = (algorithm: string, what: string): Hit => ({ algorithm, category: 'post-quantum', message: `${what} with ${algorithm}`, fix: FIX.safe })

  if (label === 'CERTIFICATE' || label === 'TRUSTED CERTIFICATE') {
    try {
      const cert = new X509Certificate(pem)
      const algo = describeKey(cert.publicKey, pem)
      const cn = cert.subject.match(/CN=([^\n,]+)/)?.[1]
      const until = new Date(cert.validTo).toISOString().slice(0, 10)
      const what = `certificate${cn ? ` for ${cn}` : ''}, valid until ${until}`
      if (isPostQuantum(algo)) return safe(algo, what)
      return { algorithm: algo, category: 'key-material', message: `${algo} ${what}`, fix: FIX.keyMaterial }
    } catch {
      return { algorithm: 'unknown', category: 'key-material', message: 'certificate that could not be parsed', fix: FIX.keyMaterial }
    }
  }

  if (/PRIVATE KEY$/.test(label)) {
    let algo: string | null = null
    if (label === 'OPENSSH PRIVATE KEY') {
      const t = opensshKeyType(b64)
      algo = t ? sshLabel(t) : null
    } else if (label !== 'ENCRYPTED PRIVATE KEY') {
      try { algo = describeKey(createPrivateKey(pem), pem) } catch { /* encrypted or unusual */ }
    }
    if (!algo) {
      const guess = label.replace(/\s*PRIVATE KEY$/, '')
      algo = guess && guess !== 'ENCRYPTED' && guess !== 'OPENSSH' ? guess : 'unknown algorithm'
    }
    if (isPostQuantum(algo)) {
      return { algorithm: algo, category: 'key-material', priority: 'high', message: `private key committed (${algo}, already post-quantum)`, fix: FIX.privateKey }
    }
    return { algorithm: algo, category: 'key-material', priority: 'high', message: `${algo} private key committed to the repository`, fix: FIX.privateKey }
  }

  if (label === 'PUBLIC KEY' || label === 'RSA PUBLIC KEY') {
    try {
      const algo = describeKey(createPublicKey(pem), pem)
      if (isPostQuantum(algo)) return safe(algo, 'public key')
      return { algorithm: algo, category: 'key-material', message: `${algo} public key`, fix: FIX.keyMaterial }
    } catch {
      return { algorithm: label.startsWith('RSA') ? 'RSA' : 'unknown', category: 'key-material', message: 'public key', fix: FIX.keyMaterial }
    }
  }

  if (label === 'CERTIFICATE REQUEST' || label === 'NEW CERTIFICATE REQUEST') {
    return { algorithm: 'unknown', category: 'key-material', message: 'certificate signing request (check its key algorithm)', fix: FIX.keyMaterial }
  }

  if (label === 'DH PARAMETERS' || label === 'X9.42 DH PARAMETERS') {
    return { algorithm: 'DH', category: 'key-exchange', message: 'Diffie-Hellman parameters', fix: FIX.keyExchange }
  }

  if (label === 'EC PARAMETERS') {
    return { algorithm: 'EC', category: 'key-material', message: 'elliptic-curve parameters', fix: FIX.keyMaterial }
  }

  return null
}

/** A hit for an SSH public key line. */
export function sshKeyHit(type: string): Hit {
  const algo = sshLabel(type)
  const c = classify(type.replace(/^sk-/, '').replace(/@openssh\.com$/, ''))
  return {
    algorithm: algo,
    category: 'key-material',
    message: `SSH ${algo} public key`,
    fix: c?.category === 'signature' || c?.category === 'key-material'
      ? 'SSH user and host keys are signatures: less urgent than key exchange. Make sure the server offers mlkem768x25519-sha256 for the session itself.'
      : FIX.keyMaterial,
  }
}
