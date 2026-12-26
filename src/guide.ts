// Where post-quantum algorithms are available, per language and platform. Used by the MCP
// server's migration-guide tool. Versions are the first ones that ship the feature.

export interface GuideEntry {
  keyExchange: string
  signatures: string
  tls?: string
}

export const GUIDE: Record<string, GuideEntry> = {
  javascript: {
    keyExchange: '@noble/post-quantum (ml_kem768), audited and dependency-free. Recent Node.js releases built on OpenSSL 3.5 also expose ML-KEM in node:crypto: check your version.',
    signatures: '@noble/post-quantum (ml_dsa65, slh_dsa_sha2_128s).',
    tls: 'Node.js built on OpenSSL 3.5+: set ecdhCurve to "X25519MLKEM768:X25519". Browsers (Chrome, Firefox, Safari) already negotiate X25519MLKEM768.',
  },
  python: {
    keyExchange: 'liboqs-python (import oqs; oqs.KeyEncapsulation("ML-KEM-768")).',
    signatures: 'liboqs-python (oqs.Signature("ML-DSA-65")).',
    tls: 'Use a Python built against OpenSSL 3.5+, which offers X25519MLKEM768 by default.',
  },
  go: {
    keyExchange: 'crypto/mlkem (Go 1.24+): mlkem.GenerateKey768().',
    signatures: 'github.com/cloudflare/circl/sign/mldsa (ML-DSA); the standard library has no ML-DSA yet.',
    tls: 'crypto/tls negotiates X25519MLKEM768 by default since Go 1.24. Keep it in CurvePreferences if you set them.',
  },
  java: {
    keyExchange: 'JDK 24+: KEM.getInstance("ML-KEM") with KeyPairGenerator.getInstance("ML-KEM-768"). Older JDKs: Bouncy Castle (org.bouncycastle.pqc).',
    signatures: 'JDK 24+: KeyPairGenerator / Signature.getInstance("ML-DSA-65"). Older JDKs: Bouncy Castle.',
  },
  csharp: {
    keyExchange: '.NET 10: System.Security.Cryptography.MLKem (needs an OS crypto library that supports it).',
    signatures: '.NET 10: MLDsa and SlhDsa.',
  },
  rust: {
    keyExchange: 'RustCrypto ml-kem crate, or aws-lc-rs.',
    signatures: 'RustCrypto ml-dsa and slh-dsa crates.',
    tls: 'rustls supports X25519MLKEM768 with the aws-lc-rs provider.',
  },
  c: {
    keyExchange: 'OpenSSL 3.5+: EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL). Or liboqs (OQS_KEM_new). BoringSSL and AWS-LC have ML-KEM too.',
    signatures: 'OpenSSL 3.5+: ML-DSA and SLH-DSA through the same EVP API ("ML-DSA-65"). Or liboqs (OQS_SIG_new).',
    tls: 'OpenSSL 3.5+ offers X25519MLKEM768 in its default TLS groups: drop group lists that leave it out. On BoringSSL or AWS-LC, check whether your version enables it by default.',
  },
  swift: {
    keyExchange: 'CryptoKit on iOS 26 / macOS 26: MLKEM768, MLKEM1024, or the hybrid XWingMLKEM768X25519.',
    signatures: 'CryptoKit on iOS 26 / macOS 26: MLDSA65, MLDSA87.',
    tls: 'URLSession and Network.framework offer X25519MLKEM768 by default on iOS 26 / macOS 26; the server has to support it.',
  },
  cloud: {
    keyExchange: 'Load balancer and CDN post-quantum TLS options vary by provider: check your provider\'s docs for a policy with X25519MLKEM768.',
    signatures: 'AWS KMS: ML_DSA_44, ML_DSA_65 and ML_DSA_87 key specs. Google Cloud KMS: PQ_SIGN_ML_DSA_65 or PQ_SIGN_SLH_DSA_SHA2_128S. Public TLS certificates from ACM and other managed CAs are still RSA/ECDSA; AWS Private CA can issue ML-DSA certificates.',
  },
  kubernetes: {
    keyExchange: 'ingress-nginx: ssl-ecdh-curve "X25519MLKEM768:X25519" needs a controller whose nginx is built on OpenSSL 3.5+. ingress-nginx was retired in March 2026: check the TLS group settings of the controller you move to.',
    signatures: 'cert-manager keys are mostly RSA, ECDSA or Ed25519: ML-DSA (algorithm: MLDSA) is alpha in 1.22, behind the MLDSAPrivateKeys feature gate, and public CAs do not issue ML-DSA certificates yet. Fix key exchange first.',
  },
  'tls servers': {
    keyExchange: 'OpenSSL 3.5+ offers X25519MLKEM768 by default. nginx built on it: ssl_ecdh_curve X25519MLKEM768:X25519; Caddy and Cloudflare negotiate it already.',
    signatures: 'Certificates stay RSA/ECDSA for now: public CAs do not issue ML-DSA certificates yet. Fix key exchange first.',
  },
  ssh: {
    keyExchange: 'OpenSSH 9.9+: KexAlgorithms mlkem768x25519-sha256 (the default since OpenSSH 10.0). OpenSSH 8.5+: sntrup761x25519-sha512.',
    signatures: 'Host and user keys stay Ed25519 for now; they are signatures, so less urgent than the key exchange.',
  },
}

export const GUIDE_ALIASES: Record<string, string> = {
  js: 'javascript', ts: 'javascript', typescript: 'javascript', node: 'javascript', nodejs: 'javascript',
  py: 'python', golang: 'go', kotlin: 'java', jvm: 'java', 'c#': 'csharp', cs: 'csharp', dotnet: 'csharp', '.net': 'csharp',
  tls: 'tls servers', nginx: 'tls servers', apache: 'tls servers', openssl: 'tls servers', openssh: 'ssh',
  'c++': 'c', cpp: 'c', 'objective-c': 'c', objc: 'c', ios: 'swift', macos: 'swift', apple: 'swift', cryptokit: 'swift',
  aws: 'cloud', gcp: 'cloud', azure: 'cloud', kms: 'cloud', terraform: 'cloud', k8s: 'kubernetes', 'cert-manager': 'kubernetes', ingress: 'kubernetes',
}

export function guideFor(language: string): { name: string; entry: GuideEntry } | null {
  const key = language.trim().toLowerCase()
  const name = GUIDE[key] ? key : GUIDE_ALIASES[key]
  return name ? { name, entry: GUIDE[name] } : null
}

export function formatGuide(name: string, e: GuideEntry): string {
  const lines = [`Post-quantum options for ${name}:`, `  Key exchange / encryption: ${e.keyExchange}`, `  Signatures: ${e.signatures}`]
  if (e.tls) lines.push(`  TLS: ${e.tls}`)
  lines.push('', 'Priority: replace key exchange and encryption first (data recorded today can be decrypted later), then long-lived signing keys.')
  return lines.join('\n')
}
