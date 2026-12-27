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

## ECDH key exchange (crypto.createECDH)  (2)
src/auth.ts:6:24: ECDH key exchange (crypto.createECDH)
    → Move to ML-KEM-768, ideally as the hybrid X25519MLKEM768…
src/session.ts:12:16: ECDH key exchange (crypto.createECDH)

## SSH KexAlgorithms without a post-quantum hybrid  (1)
deploy/sshd_config:1:1: SSH KexAlgorithms without a post-quantum hybrid
    → Put mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 (OpenSSH 8.5+) first in KexAlgorithms.

# MEDIUM  signatures and keys  (2)

## JWT signing algorithm RS256  (1)
src/auth.ts:7:82: JWT signing algorithm RS256

## RSA key pair generated with node:crypto  (1)
src/auth.ts:4:35: RSA key pair generated with node:crypto

# Already post-quantum  (1)

## ML-KEM/ML-DSA library imported (@noble/post-quantum/ml-kem)  (1)
src/pq.ts:1:1: ML-KEM/ML-DSA library imported (@noble/post-quantum/ml-kem)
```

Within each priority, findings are grouped by message, the most frequent first, so a large
project reads as a short list of kinds of problem. Every finding is still one
`file:line:column: message` line (headings are `#` comments), so Emacs `grep-mode`, Vim's
quickfix list and editor terminals can jump straight to it. Paths are relative to where you run the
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
| **low** | AES-128 and 3DES; crypto libraries declared as dependencies | Grover's algorithm halves symmetric strength (AES-256 is fine); a dependency is inventory, the code using it is reported on its own |
| **info** | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768, liboqs… | Already post-quantum (Kyber and Dilithium get a note to move to the final standards) |

**Languages and files:**

- JavaScript and TypeScript: `node:crypto`, Web Crypto, node-forge, jsonwebtoken, tweetnacl, elliptic, @noble.
- Python: cryptography, PyCryptodome, python-rsa, ecdsa, PyNaCl, paramiko.
- Go, Java and Kotlin (JCA), C#, Rust (RustCrypto, dalek, ring), PHP (openssl, sodium), Ruby.
- C, C++ and Objective-C: OpenSSL (EVP and legacy APIs), TLS group lists, libsodium, mbedTLS, liboqs.
- Swift: CryptoKit and the Security framework.
- Terraform, CloudFormation and Kubernetes: `tls_private_key`, AWS KMS key specs, Google Cloud KMS
  algorithms, Azure Key Vault keys, ACM `key_algorithm`, cert-manager `privateKey.algorithm`,
  ingress-nginx `ssl-ecdh-curve`.
- Package manifests (package.json, composer.json, requirements*.txt, Pipfile, pyproject.toml,
  setup.cfg, go.mod, Cargo.toml, Gemfile): known quantum-vulnerable and post-quantum libraries
  declared as dependencies, at low priority (the code that uses them is reported on its own).
- Commands in shell scripts, Dockerfiles and CI files: `openssl genrsa`, `openssl req -newkey`, `ssh-keygen -t`.
- Server config: `sshd_config` `KexAlgorithms`, nginx `ssl_ecdh_curve`, Apache and OpenSSL `Groups`.
- Keys and certificates: PEM blocks and SSH public keys. The real algorithm and size are read
  with `node:crypto`, for example "RSA-2048 certificate for api.example.com, valid until 2027-03-01".

Inside a git repository it follows `.gitignore`. `node_modules`, build output, lockfiles and
minified files are always skipped, and so are JSON files quantumsafe wrote itself (`--json`,
`--cbom`, `--sarif` or baseline output), so saving a report in the project doesn't add findings.
Those files, and `quantumsafe.json`, are still checked for private keys and certificates.

## Usage

```bash
npx quantumsafe                 # scan the current folder
npx quantumsafe src             # scan a folder or a single file
npx quantumsafe --json          # machine-readable
npx quantumsafe --sarif > quantumsafe.sarif   # GitHub code scanning
npx quantumsafe --cbom > cbom.json              # CycloneDX 1.6 cryptography inventory
```

| Option | |
|---|---|
| `--json` / `--sarif` / `--cbom` | Output format (default: text) |
| `--fail-on <level>` | Exit 1 when a finding is at this level or above: `high` (default), `medium`, `low`, `never` |
| `--no-safe` | Leave out code that is already post-quantum |
| `--exclude <patterns>` | Comma-separated files or folders to skip (see [Excluding files](#excluding-files)) |
| `--ignore <dirs>` | Comma-separated folder names to skip, on top of the defaults |
| `--all` | Also scan files that `.gitignore` excludes |
| `--baseline <file>` | Report only findings that are not in this baseline |
| `--write-baseline <file>` | Record the current findings as the baseline, and exit 0 |
| `--no-baseline` | Ignore the baseline set in `quantumsafe.json` |
| `--config <file>` / `--no-config` | Use this config file / don't read any |

Exit codes: `0` nothing at the `--fail-on` level, `1` findings at that level, `2` bad usage
or a broken config or baseline.

To skip a line, add a `quantumsafe-ignore` comment on it, or on a comment line just above it.
Lines that are only a comment are not scanned (except for keys: a commented-out private key is
still a committed key).

### CBOM

`--cbom` prints a [CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) cryptography bill of
materials: an inventory of the algorithms and keys found, for compliance and migration tracking.
There is one `cryptographic-asset` component per algorithm and use, listing every file and line
where it appears, with its priority and suggested fix.

It is a full inventory: algorithms that are already post-quantum are always included, and the
baseline doesn't apply. `--fail-on` still sets the exit code, counting every finding.

## Configuration

Put a `quantumsafe.json` at the root of the repository. quantumsafe looks for it in the scanned
folder and the folders above it, up to the repository root.

```json
{
  "exclude": ["**/testdata", "*_test.go", "src/generated"],
  "rules": { "aes-128": "off", "jwt-alg": "low" },
  "failOn": "medium",
  "includeSafe": true,
  "baseline": "quantumsafe-baseline.json"
}
```

| Key | |
|---|---|
| `exclude` | Files and folders to skip (see below) |
| `rules` | Turn a rule `"off"`, or move it to `"high"`, `"medium"` or `"low"`. Rule ids are listed [below](#rules); `--json` shows each finding's rule |
| `failOn` | Like `--fail-on` |
| `includeSafe` | `false` is like `--no-safe` |
| `baseline` | Baseline file used on every run, like `--baseline` |

Paths in the file are relative to its folder. Options given on the command line win over it,
except `--exclude`, which adds to the config's patterns. The Claude Code hook follows it too (it
stays silent in excluded files and for rules that are off), and so does the MCP server's
`scan_project` tool.

### Excluding files

Patterns work like `.gitignore`, and also apply when a single file is named on the command line.
When the file or folder you ask to scan is itself excluded, the run passes with a note on stderr
that nothing was scanned (the GitHub Action shows it as a warning):

| Pattern | Skips |
|---|---|
| `vendor` | Any file or folder named `vendor`, at any depth |
| `*_test.go` | Matching file names at any depth |
| `src/generated` | That folder (with a slash, the pattern is relative to the config's folder; on the command line, to where you run it) |
| `/build.sh` | As in `.gitignore`, a leading slash means that folder only, not `sub/build.sh`. `./build.sh` means the same. Filesystem paths are not supported |
| `**/testdata` | `testdata` folders at any depth under the root |
| `src/**/fixtures`, `*.{pem,key}` | `**` crosses folders, `*` and `?` don't; braces give alternatives |

`node_modules`, `vendor`, build output, lockfiles and minified files are always skipped.

Git Bash on Windows rewrites a `/build.sh` argument into a Windows path, so on the command line
write `./build.sh` there (or set `MSYS_NO_PATHCONV=1`).

### Baseline: adopting quantumsafe on an existing project

A project with 200 findings can't turn on `--fail-on high` in CI on day one. Record what is
there today, and fail only on new findings:

```bash
npx quantumsafe --write-baseline quantumsafe-baseline.json   # commit this file
npx quantumsafe --baseline quantumsafe-baseline.json         # reports only new findings
```

Or set `"baseline"` in `quantumsafe.json` so every run uses it. Findings are matched by file,
rule and source line, not line number, so adding code above a finding doesn't make it new.
When findings in the baseline are fixed, the report says so; run `--write-baseline` again to
drop them. Scanning a subfolder or a single file only counts the entries inside it, and suggests
rewriting the baseline only when the scan covers the baseline's folder.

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
| `migration_guide` | Where ML-KEM, ML-DSA and hybrid TLS are available for JavaScript, Python, Go, Java, C#, Rust, C/C++, Swift, cloud KMS, Kubernetes, TLS servers and SSH |

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: FGuerreir0/quantumsafe@v1.1.0
  with:
    fail-on: high              # high, medium, low, never (default: failOn from quantumsafe.json, or high)
    sarif-file: quantumsafe.sarif
    # baseline: quantumsafe-baseline.json   # only new findings fail the build
    # cbom-file: cbom.json                  # also write the CycloneDX cryptography inventory
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: quantumsafe.sarif
```

The action writes a summary table on the workflow run and annotations on the lines. With
`sarif-file` and the upload step, the findings also show up in **Security → Code scanning**
and on pull requests. Outputs: `high`, `medium`, `low`. The action reads `quantumsafe.json`
from the repository. Inputs: `path`, `fail-on`, `sarif-file`, `cbom-file`, `baseline`.
Annotations, the summary (both list up to 50 findings) and SARIF give file paths from the
repository root, also when `path` is a subfolder.

Running `npx quantumsafe` yourself in a workflow works too. Its text output is wrapped in
`::stop-commands::` there, so code or file names from the scanned repository can't be read by
the runner as workflow commands. If you pipe it (`| head`, say), use `--json` or `--sarif`
instead: a pipe closed early cuts off the closing line, and the runner then ignores commands for
the rest of that step.

## Library

```ts
import { scan, scanText } from 'quantumsafe'

const { findings } = scan('./src')
const hits = scanText(code, 'server.ts')

// exclude is relative to excludeBase; extraExclude adds patterns anchored elsewhere
scan('./src', { exclude: ['generated'], extraExclude: [{ patterns: ['/legacy'], base: process.cwd() }] })
```

## Rules

Each finding has a rule id, which `rules` in `quantumsafe.json` takes.

| Where | Rule ids |
|---|---|
| JavaScript / TypeScript | `js-keygen`, `js-rsa-encrypt`, `js-rsa-sign`, `js-ecdh`, `js-dh`, `js-webcrypto`, `js-library`, `js-forge`, `js-tls-groups`, `jwt-alg` |
| Python | `py-cryptography`, `py-oaep`, `py-pycryptodome`, `py-libraries`, `py-paramiko-keygen` |
| Go | `go-imports`, `go-tls-curves` |
| Java / Kotlin | `jvm-getinstance`, `jvm-bouncycastle-pqc` |
| C# | `cs-create`, `cs-rsa-encrypt`, `cs-pqc` |
| Rust | `rs-crates`, `rs-ring` |
| PHP | `php-openssl`, `php-sodium` |
| Ruby | `rb-openssl`, `rb-ed25519` |
| C / C++ / Objective-C | `c-openssl-evp`, `c-openssl-name`, `c-openssl-legacy`, `c-tls-groups`, `c-sodium`, `c-mbedtls`, `c-liboqs`, `c-evp-symmetric` |
| Swift | `swift-cryptokit`, `swift-seckey` |
| Cloud and Kubernetes | `tf-tls-private-key`, `cloud-kms-key`, `gcp-kms-algorithm`, `azure-key-vault`, `k8s-cert-manager`, `k8s-ingress-curves` |
| Commands and config | `cmd-openssl`, `cmd-ssh-keygen`, `ssh-kex`, `tls-groups` |
| Keys and certificates | `pem`, `ssh-public-key` |
| Symmetric | `aes-128`, `webcrypto-aes-128`, `3des` |
| Package manifests | `deps-crypto-library` |
| Already post-quantum | `pq-named` |

[docs/rules.md](docs/rules.md) describes each rule: what it finds, in which files, and at what
priority.

## Precision

Before 1.0, quantumsafe was run on 14 public repositories pinned to a release (JavaScript,
Python, Go, Java, C#, Rust, PHP, Ruby, C, Swift, Terraform and Kubernetes; listed in
[bench/repos.json](bench/repos.json)), and samples of every rule's findings were judged by hand.
The false positives found (comments, size getters in libsodium, marker strings that look like
PEM blocks) were fixed, which cut the findings from 2151 to 1989 with no loss of real ones in the
audit. The whole run takes under 2 seconds once the repositories are cloned.
[bench/precision.md](bench/precision.md) has the method, the per-rule results and the known
limits; `npm run bench` reruns it.

A false positive is a bug: please [report it](https://github.com/FGuerreir0/quantumsafe/issues/new?template=false_positive.yml).

## Stability

From 1.0, quantumsafe follows [semantic versioning](https://semver.org). These only change in a
new major version:

- the command-line options and exit codes;
- the `--json` output, versioned by its `schemaVersion` field (currently `1`): fields may be
  added, but not removed or changed;
- rule ids: a rule is never renamed, and removing one is a breaking change;
- the `quantumsafe.json` keys and the baseline file format;
- the library's exports and the GitHub Action's inputs and outputs.

Messages, fix suggestions and the text report's wording may improve in any release, and new
rules may find more. To keep CI stable across upgrades, use a baseline.
See [CHANGELOG.md](CHANGELOG.md).

## What it doesn't do

- It finds where an algorithm is chosen (key generation, imports, algorithm names, configs),
  not every use of a key afterwards, and it doesn't follow values across files.
- It reads source, not compiled binaries or dependencies' internals. A library you call that
  picks RSA or ECDH internally only shows if you name the algorithm, or if it is a known crypto
  library declared in a package manifest.
- MD5 and SHA-1 are out of scope: they are broken today, not by quantum computers, and other
  linters cover them.

## Support

quantumsafe is free, MIT licensed and has no runtime dependencies.
If it helped your migration, you can [buy me a coffee](https://buymeacoffee.com/fabioguerreiro).

## License

MIT
