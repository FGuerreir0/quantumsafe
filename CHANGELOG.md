# Changelog

All notable changes to quantumsafe. Versions follow [semantic versioning](https://semver.org);
see the 1.0.0 entry for what is covered.

## 1.1.0

- **Text output is grouped**: within each priority, findings are grouped under a
  `## <message>  (count)` heading, the most frequent first, so a large project reads as a short
  list of kinds of problem. Every finding is still a full `file:line:column: message` line and
  headings are `#` comments, so grep-mode and quickfix lists keep working. `--json`, `--sarif`
  and `--cbom` are unchanged. Suggested by @forthrin in #1.

## 1.0.0

The first stable release. From 1.0, these follow semantic versioning: a breaking change to
any of them only comes in a new major version.

- **What is stable:** the CLI options and exit codes (`0` nothing at the `--fail-on` level,
  `1` findings at that level, `2` bad usage or a broken config or baseline); the `--json`
  shape, versioned by its new `schemaVersion` field (now `1`); rule ids (never renamed;
  removing one is a breaking change); the `quantumsafe.json` keys; the baseline file format
  (`schemaVersion` 1); the library exports; the GitHub Action inputs and outputs. Messages,
  fix texts and the text report's wording may improve in any release.

### Adopting it on an existing project

- **`quantumsafe.json`**, looked for in the scanned folder and above it, up to the repository
  root: `exclude`, `rules` (turn a rule off or change its priority), `failOn`, `includeSafe`
  and `baseline`. Unknown keys and rule ids are errors, so a typo doesn't go unnoticed.
  `--config <file>` and `--no-config` override the lookup.
- **`--exclude <patterns>`**: gitignore-style patterns (`vendor`, `*_test.go`, `src/generated`,
  `**/testdata`; a leading `/` or `./` anchors to the base folder). Excluded folders are not walked
  at all, and a single file named on the command line follows the excludes too. When the
  target itself is excluded, a note on stderr says nothing was scanned (a warning in the
  GitHub Action, part of the answer in MCP `scan_project`), and `--write-baseline` refuses
  with exit 2 instead of replacing the baseline with an empty one.
- **Baselines**: `--write-baseline <file>` records the current findings; `--baseline <file>`
  (or `"baseline"` in the config) then reports only new ones. Findings are matched by file,
  rule and source line, not line number. The report says how many were hidden, and how many
  baseline entries under the scanned path have been fixed. `--no-baseline` ignores the
  configured one.
- The Claude Code hook follows `quantumsafe.json`: silent in excluded files and for rules
  that are off. The MCP `scan_project` tool applies exclude, rules and baseline.

### New languages and files

- **C, C++ and Objective-C**: OpenSSL (`EVP_PKEY_*` key types, `EVP_PKEY_CTX_new_from_name`,
  `EVP_PKEY_Q_keygen`, the legacy `RSA_*` / `EC_KEY_*` / `ECDH_*` / `DH_*` APIs, TLS group lists,
  `EVP_aes_128_*`, `EVP_des_ede3*`), libsodium, mbedTLS and liboqs.
- **Swift**: CryptoKit (`P256`/`P384`/`P521`/`Curve25519` key agreement and signing, and the
  post-quantum `MLKEM768`, `MLDSA65`, X-Wing) and Security framework keys.
- **Cloud and Kubernetes**: Terraform `tls_private_key`, AWS KMS and ACM key specs (also in
  CloudFormation), Google Cloud KMS algorithms, Azure Key Vault keys, cert-manager
  `privateKey.algorithm`, ingress-nginx `ssl-ecdh-curve`. ML-DSA cloud keys show as post-quantum.
- **Dependencies** in package.json, requirements*.txt, Pipfile, pyproject.toml, setup.cfg,
  go.mod, Cargo.toml, composer.json and Gemfile (`deps-crypto-library`, low priority: the code
  that uses the library is what matters). `Gemfile` is now read as a manifest, not Ruby code,
  and the symmetric rules (`aes-128`, `3des`) no longer run on manifests.
- `migration_guide` (MCP) answers for C/C++, Swift, cloud KMS and Kubernetes.

### Accuracy

- Checked against 14 public repositories by hand before release (`npm run bench`,
  [bench/precision.md](bench/precision.md)): findings fell from 2151 to 1989 after the fixes below.
- Lines that are only a comment are no longer scanned (keys excepted: a commented-out private
  key still counts). `#` is a comment only in languages where it is one, so C preprocessor lines,
  Rust attributes and JS private fields are still read.
- PEM blocks: the body is normalised (indentation, quotes, concatenation, `\n` escapes, comment
  prefixes, a key flattened onto one line) before it is read, so keys embedded in source get
  their real algorithm; marker strings and placeholders are no longer reported as keys. EC
  curves are read from the key itself, which also fixes a crash on a malformed EC key.
- Findings on an import now point at the import line, not the blank line above it; names in a
  parenthesised multi-line Python import are each reported.
- Fewer false positives: libsodium size and name getters, `openssl_*` names inside error
  strings, `ssl_ecdh_curve auto` / `ecdhCurve: 'auto'`. Better labels: circl `slhdsa` is SLH-DSA,
  `ssh-keygen -t ed25519-sk`, `@noble/curves/ed25519` and `ed448` (key exchange too),
  `SHA256withECDSAinP1363Format`.
- A rule set to `"off"` no longer hides a finding another rule would report on the same line.
- RSA encryption in C# and node-forge is found when an argument is itself a call, and Swift
  ECIES is no longer labelled RSA in that case.
- JSON files quantumsafe wrote (`--json`, `--cbom`, SARIF, a baseline) are not scanned again,
  except for keys and certificates, as in `quantumsafe.json`.
- No more catastrophic backtracking on unusual input (unclosed Python import lists,
  cert-manager keys without an algorithm, long runs of spaces or backslashes, long lines that
  repeat a command or API name).
- An unexpected error exits 2 with a message, not 1 (which means findings).
- The finding's `snippet` has its whitespace collapsed, so reformatting a long line keeps its
  baseline fingerprint, and leaves out the body of a key pasted on the line, keeping the code around it.

### Output

- **`--cbom`**: a CycloneDX 1.6 cryptography bill of materials, one component per algorithm and
  use with every occurrence. It is a full inventory: post-quantum algorithms are included and
  the baseline doesn't apply. The action has a `cbom-file` input.
- `--json` starts with `schemaVersion` and `tool` (name and version), and has a `baseline`
  block (`file`, `hidden`, `fixed`) when a baseline is used.
- SARIF rules link to their documentation (`helpUri`, [docs/rules.md](docs/rules.md)), and results
  carry `partialFingerprints`, so code scanning keeps tracking an alert when code moves.
- GitHub Action: new `baseline` and `cbom-file` inputs. `fail-on` now defaults to `failOn` from
  `quantumsafe.json` (or `high`), and a broken config fails the step with exit 2.
- GitHub Action: annotations, the summary and SARIF use paths from the repository root when
  `path` is a subfolder, and large result sets no longer fail the step with SIGPIPE. A run that produces no result (npx
  failing, say) fails the step instead of reporting no findings.
- Security: text captured from scanned files (a curve or algorithm name in a finding's message)
  could hold a line break, so a crafted file could print GitHub workflow commands such as
  `::stop-commands::` into a CI log. Captured values no longer span lines, every finding's
  message, algorithm and fix are kept on one line, and the action escapes annotation data.
  Error messages that quote a `quantumsafe.json` or baseline are kept on one line too. When the
  CLI runs inside GitHub Actions (`GITHUB_ACTIONS=true`), its text output is wrapped in
  `::stop-commands::`, so a snippet or file name from the scanned code can't act as a command.

### Library

- New exports: `formatCbom`, `RULE_IDS`, `applyRules`, `findConfig`, `loadConfig`,
  `validateConfig`, `scanOptionsFrom`, `createBaseline`, `readBaseline`, `applyBaseline`,
  `fingerprint`. `ScanOptions` takes `exclude`, `excludeBase`, `extraExclude`, `rules` and
  `skipFiles`.
  `formatJson(result, version?)` adds the tool version when given.

### Project

- [docs/rules.md](docs/rules.md) documents every rule; CONTRIBUTING.md explains how to add one;
  SECURITY.md says how to report a vulnerability privately; issue forms for false positives
  and missed detections.
- A new website, with a FAQ on post-quantum migration: https://fguerreir0.github.io/quantumsafe/

## 0.2.0

- Text output is grep-style: one `file:line:column: message` line per finding, with `#`
  headings. Paths are relative to the working directory, or absolute when the scanned folder
  is outside it, so Emacs grep-mode, Vim's quickfix list and editor terminals can open them
  ([#1](https://github.com/FGuerreir0/quantumsafe/issues/1)).

## 0.1.0

First release: CLI, Claude Code plugin (hook and MCP server), GitHub Action and library.
