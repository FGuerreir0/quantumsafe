# Precision of the rules (1.0)

Judged on 2026-12-25, with `src/` as it was in the working tree that day.

## Method

- `npm run bench` scans the public repos in `bench/repos.json`, each pinned to a tag, and writes the counts and timings to `bench/results.md`.
- It also writes up to 8 findings per rule to `bench/samples.json`. These are judged by hand.
- A finding is a true positive (TP) when the code really selects or uses that algorithm, or is a test or test vector of it. It is a false positive (FP) for a wrong algorithm, prose or a comment, an unrelated identifier, or a different meaning. Tests count as TP.

## Result

In the current sample, 178 of 184 findings are TP (97%) and 6 are FP. This is a sample, not a measure of all 1989 findings.

| Rule | Sampled | FP | Why |
| --- | --- | --- | --- |
| 3des | 8 | 1 | prose on an unmarked line in a block comment |
| aes-128 | 8 | 2 | a file name; a heading inside a Rust `/*! */` block |
| pq-named | 8 | 3 | help text and a CRD field description (priority info) |
| all other rules with findings | 160 | 0 | |

Rules with no findings in any repo are not judged here: `js-rsa-encrypt`, `js-rsa-sign`, `js-ecdh`, `js-dh`, `js-library`, `js-tls-groups`, `py-oaep`, `py-pycryptodome`, `go-tls-curves`, `jvm-bouncycastle-pqc`, `cs-rsa-encrypt`, `cs-pqc`, `rs-ring`, `rb-ed25519`, `c-openssl-name`, `c-tls-groups`, `c-mbedtls`, `c-liboqs`, `swift-seckey`, `tf-tls-private-key`, `gcp-kms-algorithm`, `azure-key-vault`, `k8s-ingress-curves`, `ssh-kex`, `tls-groups`, `webcrypto-aes-128`.

## Before and after the fixes

| Rule | Before | After |
| --- | --- | --- |
| c-sodium | 518 | 455 |
| 3des | 115 | 94 |
| aes-128 | 156 | 130 |
| pq-named | 91 | 62 |
| jwt-alg | 253 | 245 |
| swift-cryptokit | 44 | 36 |
| php-openssl | 12 | 7 |
| php-sodium | 15 | 10 |
| cmd-openssl | 10 | 8 |
| pem | 466 | 471 |
| **All rules** | **2151** | **1989** |

For `pem`, about 29 marker and placeholder blocks are no longer reported, and about 34 real test keys that the markers had swallowed are now found. `pem` findings with an unknown algorithm went from 130 to 37.

## Fixed

- Comment-only lines are skipped by every rule except `pem` and `ssh-public-key`.
- `c-sodium`: size and name getters and `scalarmult_ristretto255*` are not reported, `scalarmult_ed25519*` is no longer called X25519, and ML-DSA, ML-KEM and X-Wing calls are no longer called Ed25519.
- `pem`: marker strings and placeholders are not reported, and keys wrapped in source code (indented, quoted, concatenated, escaped) are read.
- `php-openssl`: a function named with no argument, as in an error message, is not reported.
- `py-libraries`, `rs-crates` and `js-library`: an import is reported on its own line, not on a blank line above it.

## Known limitations

- Unmarked lines inside `/* */` blocks and docstrings are still reported (for example rustls `rustls/src/manual/tlsvulns.rs:103` and `defaults.rs:5`, and phpseclib `PKCS1.php:109` for `3des`).
- Stub keys shorter than 40 characters, common in test fixtures, are not reported.
- A PEM block whose `END` line has the wrong number of dashes is not reported.
- `aes-128` matches inside a file name such as `perf-aes128-rustls.svg`.
- `pq-named` matches help text and field descriptions. These are priority info.

## Speed

From `bench/results.md`: 4779 files in 1743 ms of scan time with a warm file cache, so the whole bench takes under about 2 s. The slowest repo is cert-manager (1142 files) at 430 ms.
