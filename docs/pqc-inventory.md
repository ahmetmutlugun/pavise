# Cryptography inventory and post-quantum readiness (QS-PQC-001…004)

Answers "what public-key cryptography does this app ship?" (2026-12-21). Code:
`src/binary/crypto_inventory.rs`. Output: `crypto_inventory` in JSON, a section in the HTML
report, and four Info findings that also reach SARIF. Nothing here is scored, and
`--min-severity` hides the findings but not the inventory.

| ID | Fires when |
|---|---|
| QS-PQC-001 | RSA/ECC/DH key exchange or encryption is referenced |
| QS-PQC-002 | RSA/ECC signatures are referenced |
| QS-PQC-003 | ML-KEM, ML-DSA, X-Wing or liboqs is referenced |
| QS-PQC-004 | A bundled TLS library has no built-in X25519MLKEM768 |

001 and 002 are separate because the urgency differs. Recorded ciphertext can be decrypted
later ("harvest now, decrypt later"); a recorded signature gives an attacker nothing today.
A key type alone (`kSecAttrKeyTypeRSA`, which pinning code imports) is listed as
`key-material` with no finding.

## Algorithms: imported symbols

- **CryptoKit**: mangled prefixes such as `_$s9CryptoKit8MLKEM768O`, optionally with
  `13SecureEnclaveO` first. They were copied from `nm -u` of programs built with Xcode 26.6,
  not from documentation. An app using only AES-GCM and SHA-256 matches nothing.
- **Security.framework**: `kSecKeyAlgorithm{RSA,ECDSA,ECDH,ECIES}…` constants. It also exports
  ML-KEM/ML-DSA constants, but they aren't in the public headers, so they are ignored.
- **OpenSSL/BoringSSL/liboqs** functions, only when imported from another binary.

An import means the code *references* an algorithm. It doesn't show that it runs.

## TLS libraries: embedded strings

| Library | Marker | Hybrid key exchange |
|---|---|---|
| BoringSSL | `NO_SUPPORTED_VERSIONS_ENABLED` | group name `X25519MLKEM768` present |
| Go | `crypto/tls.(*Conn)` | group name present |
| OpenSSL | cipher name + version banner | version ≥ 3.5 |
| rustls, mbedTLS, OpenSSL without a banner | crate path, cipher name | unknown, no finding |

**Don't trust the group name in OpenSSL.** Its trace table names groups the build can't
negotiate: 3.3 contains `X25519Kyber768`. rustls names every group in an enum, and support
depends on its crypto provider. `crypto/tls` alone also matches QEMU's `crypto/tlscreds.c`.

"Supported" means built in. Whether a connection uses it depends on the app's configuration
and the server. Apple's system TLS isn't listed, since the OS decides (iOS 26+ offers the hybrid).

## Corpus result (33 apps)

- No score and no other finding changed. Scan time is unchanged within noise.
- 8 apps reference classical key exchange or encryption, 6 classical signatures.
- 0 apps reference a post-quantum API of their own.
- 16 apps bundle a TLS library. 7 have at least one that supports X25519MLKEM768, and 6 have
  at least one that doesn't (one app has both).

The corpus is open-source sideload builds, mostly from May 2026 or earlier, so these numbers
don't describe the App Store.

## Gaps

- A statically linked, stripped crypto library leaves no imports. Only its TLS part is seen.
- `SecKeyEncrypt`, `SecKeyRawSign` and `EVP_PKEY_*` don't say which algorithm they use.
- OpenSSL with a separate post-quantum provider (oqs-provider) still reads as "not supported".
- The `pavise-testapps` suite has no post-quantum app yet.
