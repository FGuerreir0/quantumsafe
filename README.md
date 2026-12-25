<h1 align="center">quantumsafe</h1>

<p align="center">
  <strong>Finds the cryptography in your code that quantum computers will break, and tells you what to move to.</strong>
</p>

<p align="center">
  <a href="https://github.com/FGuerreir0/quantumsafe/actions/workflows/ci.yml"><img src="https://github.com/FGuerreir0/quantumsafe/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://www.npmjs.com/package/quantumsafe"><img src="https://img.shields.io/npm/v/quantumsafe" alt="npm"></a>
  <img src="https://img.shields.io/badge/runtime%20dependencies-0-brightgreen" alt="zero dependencies">
  <a href="https://buymeacoffee.com/fabioguerreiro"><img src="https://img.shields.io/badge/buy%20me%20a%20coffee-support-FFDD00?logo=buymeacoffee&logoColor=black" alt="Buy me a coffee"></a>
</p>

<p align="center">
  <a href="https://fguerreir0.github.io/quantumsafe/"><strong>Why it matters now →</strong></a>
</p>

```bash
npx quantumsafe
```

```
# HIGH    key exchange and encryption: harvest now, decrypt later  (3)
deploy/sshd_config:1:1: SSH KexAlgorithms without a post-quantum hybrid
    → Put mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 (OpenSSH 8.5+) first in KexAlgorithms.
src/auth.ts:5:41: RSA encryption (crypto.publicEncrypt)
    → Encapsulate a key with ML-KEM-768 and encrypt the data with AES-256-GCM instead.
src/auth.ts:6:24: ECDH key exchange (crypto.createECDH)
    → Move to ML-KEM-768, ideally as the hybrid X25519MLKEM768…

# MEDIUM  signatures and keys  (2)
src/auth.ts:4:35: RSA key pair generated with node:crypto
src/auth.ts:7:82: JWT signing algorithm RS256

# Already post-quantum  (1)
src/pq.ts:1:1: ML-KEM/ML-DSA library imported (@noble/post-quantum/ml-kem)
```

Every finding is one `file:line:column: message` line, so Emacs `grep-mode`, Vim's quickfix
list and editor terminals can jump straight to it. Paths are relative to where you run the
command, or absolute when the scanned folder is outside it.

## Why

A large enough quantum computer breaks RSA, elliptic curves (ECDSA, ECDH, Ed25519, X25519)
and Diffie-Hellman. NIST published the replacements in 2024: **ML-KEM** (FIPS 203) for key
exchange, **ML-DSA** (FIPS 204) and **SLH-DSA** (FIPS 205) for signatures.

You don't have to wait for the quantum computer to have a problem. Encrypted traffic recorded
today can be decrypted later ("harvest now, decrypt later"), which is why key exchange is the
part to fix first. quantumsafe tells you where that is in your code, and in what order to deal
with it.

## What it finds

| Priority | What | Why that priority |
|---|---|---|
| **high** | Key exchange and encryption: ECDH, DH, X25519, RSA encryption, TLS and SSH configs without a hybrid, committed private keys | Data recorded today can be decrypted later |
| **medium** | Signatures and keys: RSA, ECDSA, Ed25519, DSA, JWT `RS*`/`ES*`/`PS*`/`EdDSA`, certificates, SSH keys | Forging needs the quantum computer at the time, so the risk is in long-lived keys |
| **low** | AES-128 and 3DES | Grover's algorithm halves symmetric strength; AES-256 is fine |
| **info** | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768, liboqs… | Already post-quantum (Kyber and Dilithium get a note to move to the final standards) |

**Languages and files:**

- JavaScript and TypeScript: `node:crypto`, Web Crypto, node-forge, jsonwebtoken, tweetnacl, elliptic, @noble.
- Python: cryptography, PyCryptodome, python-rsa, ecdsa, PyNaCl, paramiko.
- Go, Java and Kotlin (JCA), C#, Rust (RustCrypto, dalek, ring), PHP (openssl, sodium), Ruby.
- Commands in shell scripts, Dockerfiles and CI files: `openssl genrsa`, `openssl req -newkey`, `ssh-keygen -t`.
- Server config: `sshd_config` `KexAlgorithms`, nginx `ssl_ecdh_curve`, Apache and OpenSSL `Groups`.
- Keys and certificates: PEM blocks and SSH public keys. The real algorithm and size are read
  with `node:crypto`, for example "RSA-2048 certificate for api.example.com, valid until 2027-03-01".

Inside a git repository it follows `.gitignore`. `node_modules`, build output, lockfiles and
minified files are always skipped.

## Usage

```bash
npx quantumsafe                 # scan the current folder
npx quantumsafe src             # scan a folder or a single file
npx quantumsafe --json          # machine-readable
npx quantumsafe --sarif > quantumsafe.sarif   # GitHub code scanning
```

| Option | |
|---|---|
| `--fail-on <level>` | Exit 1 when a finding is at this level or above: `high` (default), `medium`, `low`, `never` |
| `--no-safe` | Leave out code that is already post-quantum |
| `--ignore <dirs>` | Comma-separated directory names to skip, on top of the defaults |
| `--all` | Also scan files that `.gitignore` excludes |

Exit codes: `0` nothing at the `--fail-on` level, `1` findings at that level, `2` bad usage.

To skip a line, add a `quantumsafe-ignore` comment on it, or on a comment line just above it.

## Claude Code plugin

Coding agents reach for RSA and ECDH because that's what most code on the internet uses. The
plugin stops them adding more:

```
/plugin install quantumsafe --marketplace FGuerreir0/quantumsafe
```

On Claude Code versions without `--marketplace`, add the marketplace first:
`/plugin marketplace add FGuerreir0/quantumsafe`, then `/plugin install quantumsafe@quantumsafe`.

- **A hook after every Edit and Write.** It scans only the code the agent just wrote (an Edit
  that only changes existing RSA code isn't flagged again). When that code picks a
  quantum-vulnerable algorithm, the hook tells the agent what to use instead. It never blocks
  the edit, and any error means silence.
- **The MCP server** (below), so the agent can check code before writing it.

When the classical algorithm is really needed (a legacy device, a protocol with no post-quantum
option yet), the agent keeps it, adds a `quantumsafe-ignore` comment saying why, and tells you.
Set `QUANTUMSAFE_HOOK=off` to turn the hook off for a session.

## MCP server

```bash
claude mcp add quantumsafe -- npx -y quantumsafe mcp     # included in the plugin
```

| Tool | |
|---|---|
| `check_code` | Checks a snippet (with a file name for its language) before it is written |
| `scan_project` | Scans a folder, ranked by priority |
| `migration_guide` | Where ML-KEM, ML-DSA and hybrid TLS are available for JavaScript, Python, Go, Java, C#, Rust, TLS servers and SSH |

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: FGuerreir0/quantumsafe@v0.2.0
  with:
    fail-on: high              # high (default), medium, low, never
    sarif-file: quantumsafe.sarif
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: quantumsafe.sarif
```

The action writes a summary table on the workflow run and annotations on the lines. With
`sarif-file` and the upload step, the findings also show up in **Security → Code scanning**
and on pull requests. Outputs: `high`, `medium`, `low`.

### As a library

```ts
import { scan, scanText } from 'quantumsafe'

const { findings } = scan('./src')
const hits = scanText(code, 'server.ts')
```

## What it doesn't do

- It finds where an algorithm is chosen (key generation, imports, algorithm names, configs),
  not every use of a key afterwards, and it doesn't follow values across files.
- It reads source, not compiled binaries or dependencies' internals. Libraries you call that
  pick RSA or ECDH internally won't show unless you name the algorithm.
- MD5 and SHA-1 are out of scope: they are broken today, not by quantum computers, and other
  linters cover them.

## Support

quantumsafe is free, MIT licensed and has no runtime dependencies.
If it helped your migration, you can [buy me a coffee](https://buymeacoffee.com/fabioguerreiro).

## License

MIT
