# Rules

Every finding carries a rule id. This page says what each one finds. SARIF output links to the headings here.

**Priorities**
- **high**: key exchange, encryption and committed private keys. Data recorded today can be decrypted later.
- **medium**: signatures and keys. **low**: AES-128, 3DES and declared dependencies. **info**: already post-quantum.

**Turning a rule off, or changing its priority**, in `quantumsafe.json`:

```json
{ "rules": { "aes-128": "off", "jwt-alg": "low" } }
```

A rule can be set to `off`, `high`, `medium` or `low`. A priority setting does not change `info` findings; `off` removes them too.

**Skipping one line:** put a `quantumsafe-ignore` comment on the line, or on a comment line just above it.

**Stability:** from 1.0, rule ids are never renamed. Removing a rule is a breaking change.

**Good to know**
- One line reports each algorithm and category once, under the first rule that matches and is not turned off. An already post-quantum algorithm is reported once per file.
- A line that is only a comment is skipped, except for keys (`pem`, `ssh-public-key`). Rules still match text, so an example in a string, a trailing comment, or an unmarked line inside a block comment or docstring is reported.
- A comment line starts with `//`, `/*`, `*` followed by a space, `--` followed by a space, or `<!--`. `;` counts only in Config files, `rem` only in Scripts and data, and `#` only in Python, Ruby, PHP, Terraform, Scripts and data, Config and Manifests (so not C preprocessor lines or JavaScript private fields). `#[` attributes and `#!` lines are not comments.
- File types named below:
  - **JS/TS:** `.js` `.mjs` `.cjs` `.jsx` `.ts` `.tsx` `.mts` `.cts` `.vue` `.svelte` `.astro`
  - **Python:** `.py` `.pyw`. **JVM:** `.java` `.kt` `.kts` `.scala` `.groovy`
  - **C family:** `.c` `.h` `.cc` `.cpp` `.cxx` `.hpp` `.hh` `.hxx` `.m` `.mm` `.ino`
  - **Scripts and data:** `.sh` `.bash` `.zsh` `.ps1` `.psm1` `.bat` `.cmd` `.yml` `.yaml` `.json` `.toml` `.mk`, `Dockerfile*`, `Makefile`, `Jenkinsfile`
  - **Config:** `.conf` `.cnf` `.cfg` `.ini` `.config`, `sshd_config`, `ssh_config`
  - **Terraform:** `.tf` `.tfvars` `.hcl`
  - **Manifests:** `package.json`, `composer.json`, `Gemfile`, `go.mod`, `Cargo.toml`, `pyproject.toml`, `Pipfile`, `setup.cfg`, `requirements*.txt`
  - **Code:** JS/TS, Python, Go, JVM, C#, Rust, PHP, Ruby, C family and Swift
- Lockfiles, minified files and source maps are not read. quantumsafe's own files (its config, baselines and JSON output) are read for keys and certificates only.

## JavaScript and TypeScript

### js-keygen
`generateKeyPair` / `generateKeyPairSync` with the algorithm as a quoted string.
- Files: JS/TS
- Reports: by algorithm. `rsa`, `ec` (key-material) and `dsa`, `ed25519` (signature) are medium; `x25519`, `x448`, `dh` are high; `ml-kem-*`, `ml-dsa-*` are info.
- Example (`a.ts`): `crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })`

### js-rsa-encrypt
Calls to `publicEncrypt` or `privateDecrypt`.
- Files: JS/TS
- Reports: RSA, encryption, high
- Example (`a.ts`): `crypto.publicEncrypt(publicKey, data)`

### js-rsa-sign
`createSign` / `createVerify` with an `RSA-...` algorithm name.
- Files: JS/TS
- Reports: RSA, signature, medium
- Not flagged: names without the `RSA-` prefix, such as `createSign('SHA256')`, since the key decides the algorithm.
- Example (`a.ts`): `crypto.createSign('RSA-SHA256')`

### js-ecdh
Calls to `createECDH`.
- Files: JS/TS
- Reports: ECDH, key-exchange, high
- Example (`a.ts`): `crypto.createECDH('prime256v1')`

### js-dh
`createDiffieHellman`, `createDiffieHellmanGroup` and `getDiffieHellman`.
- Files: JS/TS
- Reports: DH, key-exchange, high
- Example (`a.ts`): `crypto.createDiffieHellman(2048)`

### js-webcrypto
A Web Crypto `name:` of `RSA-OAEP`, `RSA-PSS`, `RSASSA-PKCS1-v1_5`, `ECDSA`, `ECDH`, `Ed25519`, `X25519`, `Ed448` or `X448`.
- Files: JS/TS
- Reports: RSA-OAEP (encryption), ECDH, X25519, X448 are high; the signature names are medium.
- Example (`a.ts`): `subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])`

### js-library
Imports or requires of `node-rsa`, `jsrsasign`, `node-forge`, `tweetnacl`, `elliptic`, `eccrypto`, `secp256k1`, `@noble/secp256k1`, `@noble/ed25519`, `@noble/curves`, and the post-quantum `@noble/post-quantum`, `mlkem`, `crystals-kyber`, `pqc-kyber`.
- Files: JS/TS
- Reports: by library. `tweetnacl`, `@noble/curves/ed25519` and `@noble/curves/ed448` are high (key exchange: X25519/Ed25519, X448/Ed448); RSA, ECDSA, Ed25519 and EC libraries are medium; post-quantum ones are info.
- Example (`a.ts`): `import forge from 'node-forge'`

### js-forge
node-forge's `pki.rsa.generateKeyPair`, `pki.ed25519.generateKeyPair`, and `.encrypt(..., 'RSA-OAEP')` on one line.
- Files: JS/TS
- Reports: key generation is medium (RSA key-material or Ed25519 signature); RSA-OAEP encryption is high.
- Example (`a.js`): `forge.pki.rsa.generateKeyPair({ bits: 2048 })`

### js-tls-groups
The `ecdhCurve:` TLS option.
- Files: JS/TS
- Reports: high (key-exchange) when the value has no `mlkem` group; info when it does.
- Not flagged: `ecdhCurve: 'auto'` (Node's default, OpenSSL's own list).
- Example (`a.ts`): `tls.createServer({ ecdhCurve: 'X25519:P-256' })`

## JWT and JOSE

### jwt-alg
The quoted names `RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `ES256K` and `EdDSA`.
- Files: Code
- Reports: RSA, ECDSA or Ed25519, signature, medium
- Not flagged: lines without one of `alg`, `jwt`, `jws`, `jose`, `jwk`, `sign`, `token` or `verify`.
- Example (`a.ts`): `jwt.sign(payload, key, { algorithm: 'RS256' })`

## Python

### py-cryptography
`from cryptography.hazmat.primitives.asymmetric import ...` of `rsa`, `ec`, `dsa`, `dh`, `ed25519`, `ed448`, `x25519` or `x448`.
- Files: Python
- Reports: one finding per name. In a parenthesised import over several lines, each name is reported on its own line. `dh`, `x25519`, `x448` are high; the others medium.
- Example (`a.py`): `from cryptography.hazmat.primitives.asymmetric import rsa, x25519`

### py-oaep
`padding.OAEP` or `PKCS1_OAEP`.
- Files: Python
- Reports: RSA, encryption, high
- Example (`a.py`): `cipher = PKCS1_OAEP.new(key)`

### py-pycryptodome
`from Crypto.PublicKey import ...` (or `Cryptodome`) of `RSA`, `ECC`, `DSA` or `ElGamal`.
- Files: Python
- Reports: `ElGamal` is high; `RSA`, `ECC`, `DSA` are medium. In a parenthesised import over several lines, each name is reported on its own line.
- Example (`a.py`): `from Crypto.PublicKey import RSA`

### py-libraries
An `import` or `from` of `rsa`, `ecdsa`, `nacl.public`, `nacl.signing`, `oqs`, `pqcrypto*` or `kyber*`.
- Files: Python
- Reports: `nacl.public` is high; `rsa`, `ecdsa`, `nacl.signing` are medium; `oqs`, `pqcrypto`, `kyber` are info.
- Example (`a.py`): `import rsa`

### py-paramiko-keygen
paramiko's `RSAKey`, `ECDSAKey`, `DSSKey` or `Ed25519Key` `.generate()`.
- Files: Python
- Reports: RSA, ECDSA, DSA or Ed25519 SSH keys, medium
- Example (`a.py`): `key = paramiko.RSAKey.generate(2048)`

## Go

### go-imports
Imports of `crypto/rsa`, `ecdsa`, `ecdh`, `ed25519`, `dsa`, `elliptic`, `mlkem`, `golang.org/x/crypto/curve25519` or `ed25519`, and the post-quantum packages of `cloudflare/circl`.
- Files: `.go`
- Reports: `ecdh` and `curve25519` are high; the other classical packages medium; post-quantum ones info (circl `slhdsa` is SLH-DSA).
- Example (`a.go`): `import "crypto/ecdh"`

### go-tls-curves
A `CurvePreferences: []tls.CurveID{...}` list.
- Files: `.go`
- Reports: high (key-exchange) when the list has no `MLKEM` curve; info when it does.
- Example (`a.go`): `cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}`

## Java, Kotlin and Scala

### jvm-getinstance
`getInstance("...")` on `KeyPairGenerator`, `Signature`, `KeyAgreement`, `Cipher`, `KeyFactory` or `KEM`.
- Files: JVM
- Reports: by name. RSA ciphers and key agreement are high; signatures and keys medium; ML-KEM, ML-DSA, SLH-DSA info. `SHA256withECDSAinP1363Format` and `SHA256withPLAIN-ECDSA` count as ECDSA signatures.
- Not flagged: ciphers other than RSA.
- Example (`A.java`): `Signature.getInstance("SHA256withRSA")`

### jvm-bouncycastle-pqc
Imports from `org.bouncycastle.pqc`.
- Files: JVM
- Reports: info (already post-quantum)
- Example (`A.java`): `import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;`

## C#

### cs-create
`Create()` on `RSA`, `ECDsa`, `ECDiffieHellman`, `DSA`, and `new` of their `CryptoServiceProvider`, `Cng` and `OpenSsl` classes.
- Files: `.cs`
- Reports: ECDH is high; RSA, ECDSA and DSA are medium.
- Example (`a.cs`): `var rsa = RSA.Create(2048);`

### cs-rsa-encrypt
`.Encrypt(...)` or `.Decrypt(...)` with `RSAEncryptionPadding` on the same line.
- Files: `.cs`
- Reports: RSA, encryption, high
- Example (`a.cs`): `rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256)`

### cs-pqc
The .NET types `MLKem`, `MLDsa` and `SlhDsa`.
- Files: `.cs`
- Reports: info (already post-quantum)
- Example (`a.cs`): `using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);`

## Rust

### rs-crates
`use` of `rsa`, `p256`, `p384`, `p521`, `k256`, `ecdsa`, `ed25519`, `ed25519_dalek`, `x25519_dalek`, `curve25519_dalek`, and the post-quantum `ml_kem`, `ml_dsa`, `slh_dsa`, `pqcrypto*`, `oqs`, `kyber*`.
- Files: `.rs`
- Reports: `x25519_dalek` is high; the other classical crates medium; post-quantum ones info.
- Example (`a.rs`): `use rsa::RsaPrivateKey;`

### rs-ring
`ring::signature::` RSA, ECDSA and Ed25519 items, and `ring::agreement::` X25519 and ECDH items.
- Files: `.rs`
- Reports: key agreement is high; signatures medium.
- Example (`a.rs`): `let alg = &ring::agreement::X25519;`

## PHP

### php-openssl
`OPENSSL_KEYTYPE_RSA/EC/DSA/DH`, `openssl_public_encrypt` and `openssl_private_decrypt`.
- Files: `.php`
- Reports: encryption and DH are high; RSA, EC and DSA keys medium.
- Not flagged: a function name with no argument, as in an error message.
- Example (`a.php`): `openssl_public_encrypt($data, $out, $key);`

### php-sodium
`sodium_crypto_box*`, `kx*`, `scalarmult*` and `sign*` calls.
- Files: `.php`
- Reports: `box`, `kx`, `scalarmult` are X25519 (high); `sign` is Ed25519 (medium).
- Example (`a.php`): `$kp = sodium_crypto_box_keypair();`

## Ruby

### rb-openssl
`OpenSSL::PKey::RSA`, `EC`, `DSA` or `DH`.
- Files: `.rb`, `Vagrantfile`
- Reports: `DH` is high; `RSA`, `EC`, `DSA` are medium.
- Example (`a.rb`): `key = OpenSSL::PKey::RSA.new(2048)`

### rb-ed25519
`Ed25519::SigningKey` and `RbNaCl::SigningKey`, `Box`, `PrivateKey`.
- Files: `.rb`, `Vagrantfile`
- Reports: `Box` and `PrivateKey` are X25519 (high); signing keys are Ed25519 (medium).
- Example (`a.rb`): `signing_key = Ed25519::SigningKey.generate`

## C, C++ and Objective-C

### c-openssl-evp
OpenSSL `EVP_PKEY_` key type constants: `RSA`, `RSA_PSS`, `EC`, `DH`, `DHX`, `DSA`, `X25519`, `X448`, `ED25519`, `ED448`.
- Files: C family
- Reports: `DH`, `X25519`, `X448` are high; the others medium.
- Example (`a.c`): `ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);`

### c-openssl-name
An algorithm name string passed to `EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_Q_keygen`, `EVP_PKEY_fromdata_init`, `EVP_KEM_fetch`, `EVP_SIGNATURE_fetch` or `EVP_KEYMGMT_fetch`.
- Files: C family
- Reports: by algorithm: high for key exchange, medium for signatures and keys, info for post-quantum.
- Example (`a.c`): `ctx = EVP_PKEY_CTX_new_from_name(NULL, "X25519", NULL);`

### c-openssl-legacy
Older OpenSSL functions for RSA, EC, ECDH, ECDSA, DH and DSA, such as `RSA_generate_key_ex` or `ECDH_compute_key`.
- Files: C family
- Reports: RSA encryption, ECDH and DH are high; RSA, ECDSA, DSA and EC signatures and keys medium.
- Example (`a.c`): `RSA_public_encrypt(len, in, out, rsa, RSA_PKCS1_OAEP_PADDING);`

### c-tls-groups
`SSL_set1_groups_list` / `curves_list` and the `SSL_CTX_` forms, with a literal list.
- Files: C family
- Reports: high (key-exchange) when the list has no `mlkem` group; info when it does.
- Example (`a.c`): `SSL_CTX_set1_groups_list(ctx, "X25519:P-256");`

### c-sodium
libsodium `crypto_box`, `crypto_kx`, `crypto_scalarmult` and `crypto_sign` calls, and `crypto_*` calls naming `mldsa`, `mlkem` or `xwing`.
- Files: C family
- Reports: `box`, `kx`, `scalarmult` are X25519 (high); `sign` is Ed25519 (medium); `scalarmult_ed25519*` is Ed25519 key material (medium); `crypto_*` calls naming `mldsa`, `mlkem` or `xwing` are info.
- Not flagged: size and name getters (`*bytes*`, `*primitive*`) and `scalarmult_ristretto255*`.
- Example (`a.c`): `crypto_box_keypair(pk, sk);`

### c-mbedtls
mbedTLS `rsa`, `ecdh`, `ecdsa`, `dhm` and `ecp` setup, key and operation functions, and `MBEDTLS_PK_RSA`, `ECKEY`, `ECDSA`.
- Files: C family
- Reports: ECDH and DH are high; RSA, ECDSA and EC keys medium. `ecp` calls and `MBEDTLS_PK_ECKEY` are reported as EC keys.
- Example (`a.c`): `mbedtls_ecdh_init(&ecdh);`

### c-liboqs
liboqs `OQS_KEM_alg_*` and `OQS_SIG_alg_*` names for ML-KEM, ML-DSA, SLH-DSA, Kyber, Dilithium, SPHINCS+ and Falcon.
- Files: C family
- Reports: info; pre-standard names get a note to move to the final standards.
- Example (`a.c`): `kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);`

### c-evp-symmetric
OpenSSL `EVP_aes_128_*` and `EVP_des_ede3*` cipher functions.
- Files: C family
- Reports: AES-128 or 3DES, symmetric, low
- Example (`a.c`): `EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv);`

## Swift

### swift-cryptokit
CryptoKit `P256`, `P384`, `P521`, `Curve25519` with `.KeyAgreement` or `.Signing`, and the `MLKEM768`, `MLKEM1024`, `MLDSA65`, `MLDSA87`, `XWingMLKEM768X25519` types.
- Files: `.swift`
- Reports: key agreement is high; signing medium; post-quantum types info.
- Example (`a.swift`): `let key = Curve25519.KeyAgreement.PrivateKey()`

### swift-seckey
Security framework `kSecAttrKeyTypeRSA`, `ECSECPrimeRandom`, `EC`, and `SecKeyCreateEncryptedData`.
- Files: `.swift`
- Reports: `SecKeyCreateEncryptedData` is high: ECDH when its arguments on that line name ECIES, otherwise RSA encryption. RSA and EC keys are medium.
- Example (`a.swift`): `attributes[kSecAttrKeyType] = kSecAttrKeyTypeRSA`

## Cloud and Kubernetes

### tf-tls-private-key
A Terraform `tls_private_key` resource with `algorithm` `RSA`, `ECDSA` or `ED25519`.
- Files: Terraform
- Reports: medium (RSA key-material; ECDSA or Ed25519 signature)
- Example (`main.tf`): `resource "tls_private_key" "k" { algorithm = "RSA" }`

### cloud-kms-key
`customer_master_key_spec`, `key_spec`, `KeySpec`, `key_algorithm` or `KeyAlgorithm` set to an RSA, elliptic-curve, Edwards-curve or ML-DSA value (AWS KMS and ACM style).
- Files: Terraform, Scripts and data (CloudFormation templates)
- Reports: RSA and EC keys are medium; `ECC_NIST_EDWARDS25519` is an Ed25519 signature (medium); `ML_DSA_*` is info.
- Example (`main.tf`): `customer_master_key_spec = "RSA_2048"`

### gcp-kms-algorithm
Google Cloud KMS algorithm names: `RSA_SIGN_*`, `RSA_DECRYPT_OAEP_*`, `EC_SIGN_*`, `PQ_SIGN_*`.
- Files: Terraform, Scripts and data
- Reports: `RSA_DECRYPT` is high; signing keys medium; `PQ_SIGN` info.
- Example (`main.tf`): `algorithm = "EC_SIGN_P256_SHA256"`

### azure-key-vault
An `azurerm_key_vault_key` resource with `key_type` `RSA`, `RSA-HSM`, `EC` or `EC-HSM`.
- Files: Terraform
- Reports: RSA or EC, key-material, medium
- Example (`main.tf`): `resource "azurerm_key_vault_key" "k" { key_type = "RSA" }`

### k8s-cert-manager
A `privateKey:` block with `algorithm:` `RSA`, `ECDSA`, `Ed25519` or `MLDSA` (cert-manager).
- Files: Scripts and data, written as indented YAML
- Reports: medium; `MLDSA` is info
- Example (`cert.yaml`):

```yaml
privateKey:
  algorithm: ECDSA
```

### k8s-ingress-curves
The ingress-nginx `ssl-ecdh-curve` setting.
- Files: Scripts and data
- Reports: high (key-exchange) when the value has no `mlkem` group; info when it does.
- Not flagged: `auto` (OpenSSL's defaults).
- Example (`cm.yaml`): `ssl-ecdh-curve: "X25519:secp384r1"`

## Dependencies

### deps-crypto-library
A known RSA, elliptic-curve or post-quantum library declared as a dependency, such as `node-rsa` or `elliptic` (npm), `rsa` or `ecdsa` (Python), `ed25519-dalek` (Cargo), `x25519` (Ruby) or `filippo.io/edwards25519` (Go).
- Files: Manifests
- Reports: always **low** for classical libraries (the code that uses them is reported on its own); info for post-quantum ones.
- Not flagged: libraries outside the built-in list, and lockfiles.
- Example (`package.json`): `"node-rsa": "^1.1.1"`

## Commands

### cmd-openssl
`openssl genrsa`, `dhparam`, `ecparam -genkey`, `genpkey -algorithm X` and `req -newkey X`.
- Files: Scripts and data, Config, JS/TS, Manifests
- Reports: `dhparam` and key-exchange algorithms are high; RSA, EC and signature keys medium; post-quantum info.
- Example (`setup.sh`): `openssl genrsa -out server.key 2048`

### cmd-ssh-keygen
`ssh-keygen -t` with `rsa`, `dsa`, `ecdsa` or `ed25519` (including the `-sk` forms).
- Files: Scripts and data, Config, JS/TS, Manifests
- Reports: SSH key, medium. `ed25519-sk` and `ecdsa-sk` are named as such in the message, as Ed25519 and ECDSA.
- Example (`setup.sh`): `ssh-keygen -t ed25519 -f deploy_key`

## Server configuration

### ssh-kex
A `KexAlgorithms` line.
- Files: Config
- Reports: high (key-exchange) when the list has no `mlkem` or `sntrup` entry; info when it does.
- Example (`sshd_config`): `KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256`

### tls-groups
nginx `ssl_ecdh_curve`, `ssl_conf_command Groups/Curves`, Apache `SSLOpenSSLConfCmd`, and OpenSSL `Groups` / `Curves` keys.
- Files: Config
- Reports: high (key-exchange) when the value has no `mlkem` group; info when it does.
- Not flagged: a bare `Groups` or `Curves` key whose value names no TLS group, and the value `auto`.
- Example (`nginx.conf`): `ssl_ecdh_curve X25519:prime256v1;`

## Symmetric

### aes-128
`aes-128` or `aes128`, alone or with a mode (`-gcm`, `-cbc` and so on).
- Files: Code, Scripts and data, Config
- Reports: AES-128, symmetric, low
- Not flagged: the underscore spelling `AES_128`.
- Example (`a.ts`): `crypto.createCipheriv('aes-128-gcm', key, iv)`

### webcrypto-aes-128
A Web Crypto `AES-GCM`, `CBC`, `CTR` or `KW` algorithm followed by `length: 128`.
- Files: JS/TS
- Reports: AES-128, symmetric, low
- Example (`a.ts`): `subtle.generateKey({ name: 'AES-GCM', length: 128 }, false, ['encrypt'])`

### 3des
`des-ede3`, `des-ede3-cbc`, `3des`, `DESede` or `TripleDES`, in any case.
- Files: Code, Scripts and data, Config
- Reports: 3DES, symmetric, low
- Example (`A.java`): `Cipher.getInstance("DESede/CBC/PKCS5Padding")`

## Already post-quantum

### pq-named
The names `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `mlkem768x25519-sha256`, `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, `SLH-DSA-*`, `Kyber512/768/1024` and `Dilithium2/3/5`.
- Files: Code, Scripts and data, Config, Manifests
- Reports: info. Kyber and Dilithium get a note to move to the final standards.
- Example (`a.py`): `ALG = "ML-KEM-768"`

## Keys and certificates

### pem
PEM blocks: certificates, private, public and RSA public keys, certificate requests, DH and EC parameters. `node:crypto` reads the algorithm and size where it can, and the EC curve is read from the key's DER. The body is normalised first: indentation, quotes, string concatenation, `\n` escapes, `\` line continuations and comment prefixes are removed, and a key flattened onto one line with spaces is joined. A commented-out key still counts.
- Files: every file quantumsafe reads, including `.pem` `.crt` `.cer` `.key` `.csr` `.p8` `.env` `.properties` `.xml` `.txt`
- Reports: private keys and DH parameters are high; certificates, public keys, requests and EC parameters medium; post-quantum certificates and public keys info.
- Not flagged: other block types, and a block whose body is not base64 after that (marker strings, placeholders) or is shorter than 40 characters (`EC PARAMETERS` excepted). A post-quantum private key is still high, because it is a committed secret.
- Example: a block starting `-----BEGIN RSA PRIVATE KEY-----` with its matching `END` line.

### ssh-public-key
`ssh-rsa`, `ssh-dss`, `ecdsa-sha2-nistp*`, `ssh-ed25519` and security-key (`sk-`) public keys.
- Files: every file quantumsafe reads, including `.pub`, `authorized_keys`, `known_hosts`
- Reports: key-material, medium
- Example (`authorized_keys`): `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExample user@host`
