/** What a piece of cryptography is used for. Decides how urgent the migration is. */
export type Category =
  | 'key-exchange'   // ECDH, DH, X25519, TLS / SSH groups
  | 'encryption'     // RSA encryption (RSA-OAEP, publicEncrypt…)
  | 'signature'      // RSA / ECDSA / EdDSA / DSA signatures, JWT algorithms
  | 'key-material'   // a key or certificate in the repo
  | 'symmetric'      // AES-128, 3DES: weakened, not broken
  | 'post-quantum'   // already ML-KEM, ML-DSA, SLH-DSA or a hybrid

/**
 * high:   key exchange and encryption. Traffic recorded today can be decrypted once a large
 *         quantum computer exists ("harvest now, decrypt later"), so it matters already.
 * medium: signatures and keys. Forging one needs the quantum computer at the time, so the
 *         risk is in long-lived keys: root certificates, firmware, signed documents.
 * low:    symmetric crypto that Grover's algorithm weakens but doesn't break.
 * info:   already post-quantum.
 */
export type Priority = 'high' | 'medium' | 'low' | 'info'

export interface Finding {
  /** Path relative to the scanned root, with forward slashes */
  file: string
  line: number
  column: number
  rule: string
  /** e.g. "RSA-2048", "ECDSA P-256", "X25519" */
  algorithm: string
  category: Category
  priority: Priority
  /** One line on what was found */
  message: string
  /** What to move to */
  fix: string
  /** The source line, trimmed, with whitespace collapsed, pasted keys left out, and cut */
  snippet: string
}

/** What a rule can be set to in the config: turned off, or moved to another priority. */
export type RuleSetting = 'off' | Exclude<Priority, 'info'>

export interface ScanOptions {
  /** Directory names to skip, on top of the defaults (node_modules, .git, dist…) */
  ignoreDirs?: string[]
  /** Largest file to read, in bytes. Default 1 MB */
  maxFileSize?: number
  /** Include files that are already post-quantum (priority "info"). Default true */
  includeSafe?: boolean
  /** Inside a git repository, skip what .gitignore excludes. Default true */
  useGitignore?: boolean
  /**
   * Files and folders to skip, gitignore-style: "vendor" or "*_test.go" match a name at any
   * depth; "src/generated" (with a slash) is relative to `excludeBase`.
   */
  exclude?: string[]
  /** Folder that anchored `exclude` patterns are relative to. Default: the scanned folder (a scanned file's folder) */
  excludeBase?: string
  /** More exclude patterns, each group anchored at its own folder, added to `exclude` */
  extraExclude?: { patterns: string[]; base: string }[]
  /** Turn rules off or change their priority, by rule id: { "aes-128": "off", "jwt-alg": "low" } */
  rules?: Record<string, RuleSetting>
  /** Absolute paths checked only for keys and certificates, such as the config and baseline files */
  skipFiles?: string[]
}

export interface ScanResult {
  root: string
  filesScanned: number
  findings: Finding[]
  /** Set when a baseline was applied */
  baseline?: BaselineSummary
}

export interface BaselineSummary {
  /** The baseline file, as given */
  file: string
  /** Findings left out because the baseline already has them */
  hidden: number
  /** Baseline entries under the scanned path with no matching finding any more (fixed, or the code moved files) */
  fixed: number
}
