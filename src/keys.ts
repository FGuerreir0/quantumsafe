// Keys and certificates found in text: PEM blocks and SSH public keys. node:crypto reads
// the real algorithm and size, so a PEM labelled only "PRIVATE KEY" still gets a name.

import { createPrivateKey, createPublicKey, X509Certificate, type KeyObject } from 'node:crypto'
import { FIX } from './advice'
import { classify, type Hit } from './rules'

const CURVES: Record<string, string> = {
  prime256v1: 'P-256', secp256r1: 'P-256', 'P-256': 'P-256',
  secp384r1: 'P-384', 'P-384': 'P-384',
  secp521r1: 'P-521', 'P-521': 'P-521',
  secp256k1: 'secp256k1',
}

/** "RSA-2048", "ECDSA P-256", "Ed25519", "ML-DSA-65"… from a key object */
export function describeKey(k: KeyObject): string {
  const type: string = k.asymmetricKeyType ?? 'unknown'
  const d = (k.asymmetricKeyDetails ?? {}) as { modulusLength?: number; namedCurve?: string }
  if (type === 'rsa' || type === 'rsa-pss') return `RSA-${d.modulusLength ?? '?'}`
  if (type === 'ec') return `EC ${CURVES[d.namedCurve ?? ''] ?? d.namedCurve ?? ''}`.trim()
  if (type === 'dsa') return `DSA-${d.modulusLength ?? '?'}`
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

/** A hit for one PEM block, or null when it holds nothing with a public-key algorithm. */
export function pemHit(label: string, pem: string, body: string): Hit | null {
  const safe = (algorithm: string, what: string): Hit => ({ algorithm, category: 'post-quantum', message: `${what} with ${algorithm}`, fix: FIX.safe })

  if (label === 'CERTIFICATE' || label === 'TRUSTED CERTIFICATE') {
    try {
      const cert = new X509Certificate(pem)
      const algo = describeKey(cert.publicKey)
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
      const t = opensshKeyType(body)
      algo = t ? sshLabel(t) : null
    } else if (label !== 'ENCRYPTED PRIVATE KEY') {
      try { algo = describeKey(createPrivateKey(pem)) } catch { /* encrypted or unusual */ }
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
      const algo = describeKey(createPublicKey(pem))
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
