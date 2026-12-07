import type { Category, Priority } from './types'

export const PRIORITY: Record<Category, Priority> = {
  'key-exchange': 'high',
  'encryption': 'high',
  'signature': 'medium',
  'key-material': 'medium',
  'symmetric': 'low',
  'post-quantum': 'info',
}

/** What to move to, per category. Kept short: one line in the terminal. */
export const FIX = {
  keyExchange:
    'Move to ML-KEM-768, ideally as the hybrid X25519MLKEM768 (TLS) or mlkem768x25519-sha256 (SSH). ' +
    'Available in OpenSSL 3.5+, Go 1.24 (crypto/mlkem), Java 24, and @noble/post-quantum for JS.',
  encryption:
    'Data encrypted with RSA today can be recorded and decrypted later. Encapsulate a key with ML-KEM-768 ' +
    'and encrypt the data with AES-256-GCM instead.',
  signature:
    'Plan a move to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) for keys that must last decades. ' +
    'Start with long-lived keys: root certificates, firmware and document signing.',
  jwt:
    'There is no standard post-quantum JWT algorithm yet (ML-DSA for JOSE is being standardized). ' +
    'Keep tokens short-lived and the algorithm configurable so it can be swapped.',
  keyMaterial:
    'A quantum-vulnerable key. Plan to replace it with an ML-KEM / ML-DSA key when your stack supports it.',
  privateKey:
    'A private key committed to the repository is a leaked secret: rotate it and remove it from history. ' +
    'Its replacement can be post-quantum.',
  tlsGroups:
    'Add the hybrid group X25519MLKEM768 first in the list (OpenSSL 3.5+, BoringSSL, Go 1.24, Node built on OpenSSL 3.5).',
  sshKex:
    'Put mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 (OpenSSH 8.5+) first in KexAlgorithms.',
  symmetric:
    "Grover's algorithm halves the effective key strength. Use AES-256.",
  preStandard:
    'Already post-quantum, but Kyber / Dilithium / SPHINCS+ are the pre-standard versions. ' +
    'Move to the final ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205): they are not compatible.',
  safe:
    'Already post-quantum. Nothing to do.',
}

/** Key-exchange or signature advice for an algorithm family name. */
export function fixFor(category: Category): string {
  switch (category) {
    case 'key-exchange': return FIX.keyExchange
    case 'encryption': return FIX.encryption
    case 'signature': return FIX.signature
    case 'key-material': return FIX.keyMaterial
    case 'symmetric': return FIX.symmetric
    case 'post-quantum': return FIX.safe
  }
}
