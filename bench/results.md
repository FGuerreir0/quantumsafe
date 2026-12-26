# Benchmark results

Written by `npm run bench`; do not edit by hand.

## Totals

| Repo | Ref | Files | ms | high | medium | low | info | Findings |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| digitalbazaar/forge | v1.4.5 | 148 | 126 | 22 | 93 | 101 | 0 | 216 |
| auth0/node-jsonwebtoken | v9.0.3 | 69 | 27 | 9 | 59 | 0 | 0 | 68 |
| paramiko/paramiko | 4.0.0 | 124 | 56 | 25 | 29 | 23 | 0 | 77 |
| FiloSottile/age | v1.3.2 | 71 | 33 | 10 | 19 | 1 | 5 | 35 |
| jwtk/jjwt | 0.13.0 | 699 | 234 | 13 | 55 | 0 | 0 | 68 |
| jwt-dotnet/jwt | 20261220.1 | 138 | 44 | 0 | 33 | 0 | 0 | 33 |
| rustls/rustls | v/0.23.49 | 291 | 123 | 33 | 22 | 12 | 11 | 78 |
| phpseclib/phpseclib | 4.0.5 | 632 | 196 | 96 | 121 | 76 | 0 | 293 |
| jwt/ruby-jwt | v3.5.0 | 134 | 39 | 7 | 259 | 0 | 15 | 281 |
| jedisct1/libsodium | 1.0.23-RELEASE | 495 | 164 | 265 | 138 | 0 | 11 | 414 |
| openssh/openssh-portable | V_10_6_P2 | 678 | 225 | 17 | 159 | 22 | 17 | 215 |
| vapor/jwt-kit | 5.9.2 | 139 | 41 | 12 | 59 | 0 | 12 | 83 |
| terraform-aws-modules/terraform-aws-kms | v4.2.2 | 19 | 5 | 0 | 1 | 0 | 0 | 1 |
| cert-manager/cert-manager | v1.22.0 | 1142 | 430 | 17 | 86 | 0 | 24 | 127 |
| **Total** |  | 4779 | 1743 | 526 | 1133 | 235 | 95 | 1989 |

## Findings per rule

| Rule | Findings | Repos |
| --- | --- | --- |
| pem | 471 | 11 |
| c-sodium | 455 | 2 |
| jwt-alg | 245 | 7 |
| aes-128 | 130 | 5 |
| ssh-public-key | 126 | 6 |
| rb-openssl | 104 | 1 |
| 3des | 94 | 5 |
| go-imports | 74 | 2 |
| pq-named | 62 | 6 |
| js-forge | 40 | 1 |
| swift-cryptokit | 36 | 1 |
| cmd-ssh-keygen | 22 | 2 |
| cs-create | 22 | 1 |
| c-openssl-legacy | 21 | 1 |
| c-openssl-evp | 16 | 1 |
| deps-crypto-library | 10 | 3 |
| js-keygen | 10 | 2 |
| php-sodium | 10 | 1 |
| py-paramiko-keygen | 9 | 1 |
| cmd-openssl | 8 | 3 |
| php-openssl | 7 | 1 |
| py-cryptography | 6 | 1 |
| jvm-getinstance | 3 | 1 |
| js-webcrypto | 2 | 1 |
| rs-crates | 2 | 1 |
| c-evp-symmetric | 1 | 1 |
| cloud-kms-key | 1 | 1 |
| k8s-cert-manager | 1 | 1 |
| py-libraries | 1 | 1 |

## digitalbazaar/forge (v1.4.5)

JavaScript (crypto library). 148 files in 126 ms.

| Rule | Findings |
| --- | --- |
| pem | 65 |
| aes-128 | 63 |
| js-forge | 40 |
| 3des | 38 |
| js-keygen | 4 |
| cmd-openssl | 3 |
| js-webcrypto | 2 |
| ssh-public-key | 1 |

## auth0/node-jsonwebtoken (v9.0.3)

JavaScript (JWT). 69 files in 27 ms.

| Rule | Findings |
| --- | --- |
| jwt-alg | 44 |
| pem | 18 |
| js-keygen | 6 |

## paramiko/paramiko (4.0.0)

Python (SSH). 124 files in 56 ms.

| Rule | Findings |
| --- | --- |
| pem | 24 |
| ssh-public-key | 14 |
| aes-128 | 12 |
| 3des | 10 |
| py-paramiko-keygen | 9 |
| py-cryptography | 6 |
| deps-crypto-library | 1 |
| py-libraries | 1 |

## FiloSottile/age (v1.3.2)

Go. 71 files in 33 ms.

| Rule | Findings |
| --- | --- |
| go-imports | 14 |
| ssh-public-key | 12 |
| pem | 5 |
| pq-named | 3 |
| deps-crypto-library | 1 |

## jwtk/jjwt (0.13.0)

Java (JWT). 699 files in 234 ms.

| Rule | Findings |
| --- | --- |
| pem | 39 |
| jwt-alg | 26 |
| jvm-getinstance | 3 |

## jwt-dotnet/jwt (20261220.1)

C# (JWT). 138 files in 44 ms.

| Rule | Findings |
| --- | --- |
| cs-create | 22 |
| jwt-alg | 11 |

## rustls/rustls (v/0.23.49)

Rust (TLS). 291 files in 123 ms.

| Rule | Findings |
| --- | --- |
| pem | 53 |
| pq-named | 11 |
| deps-crypto-library | 8 |
| aes-128 | 3 |
| rs-crates | 2 |
| 3des | 1 |

## phpseclib/phpseclib (4.0.5)

PHP. 632 files in 196 ms.

| Rule | Findings |
| --- | --- |
| pem | 177 |
| 3des | 39 |
| aes-128 | 37 |
| ssh-public-key | 14 |
| php-sodium | 10 |
| php-openssl | 7 |
| jwt-alg | 5 |
| cmd-ssh-keygen | 4 |

## jwt/ruby-jwt (v3.5.0)

Ruby (JWT). 134 files in 39 ms.

| Rule | Findings |
| --- | --- |
| jwt-alg | 142 |
| rb-openssl | 104 |
| pem | 15 |
| pq-named | 15 |
| ssh-public-key | 5 |

## jedisct1/libsodium (1.0.23-RELEASE)

C (libsodium). 495 files in 164 ms.

| Rule | Findings |
| --- | --- |
| c-sodium | 414 |

## openssh/openssh-portable (V_10_6_P2)

C (SSH, OpenSSL). 678 files in 225 ms.

| Rule | Findings |
| --- | --- |
| ssh-public-key | 80 |
| c-sodium | 41 |
| c-openssl-legacy | 21 |
| cmd-ssh-keygen | 18 |
| c-openssl-evp | 16 |
| aes-128 | 15 |
| pem | 9 |
| pq-named | 7 |
| 3des | 6 |
| c-evp-symmetric | 1 |
| cmd-openssl | 1 |

## vapor/jwt-kit (5.9.2)

Swift (CryptoKit). 139 files in 41 ms.

| Rule | Findings |
| --- | --- |
| swift-cryptokit | 36 |
| pem | 24 |
| jwt-alg | 16 |
| cmd-openssl | 4 |
| pq-named | 3 |

## terraform-aws-modules/terraform-aws-kms (v4.2.2)

Terraform. 19 files in 5 ms.

| Rule | Findings |
| --- | --- |
| cloud-kms-key | 1 |

## cert-manager/cert-manager (v1.22.0)

Kubernetes (YAML, Go). 1142 files in 430 ms.

| Rule | Findings |
| --- | --- |
| go-imports | 60 |
| pem | 42 |
| pq-named | 23 |
| jwt-alg | 1 |
| k8s-cert-manager | 1 |
