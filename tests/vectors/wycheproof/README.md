# Project Wycheproof test vectors (subset)

From [C2SP/wycheproof](https://github.com/C2SP/wycheproof), `testvectors_v1/`, fetched 2026-12-12, compressed with
`gzip -9 -n`. Apache License 2.0 (see THIRD_PARTY_NOTICES.md). `tests/unit/test_crypto_vectors.py` checks the
SHA-256 of each file after decompression, so a changed vector is a failing test, not a silent pass.

| File | Tests | Used for |
|---|---|---|
| ecdsa_secp256r1_sha256_test.json | 484 | ES256 with DER signatures (passkeys) |
| ecdsa_secp256r1_sha256_p1363_test.json | 262 | ES256 with r \|\| s signatures (JOSE, OpenID Connect) |
| ed25519_test.json | 210 | EdDSA (passkeys, JOSE, the vault's restore check) |
| rsa_signature_{2048,3072,4096}_sha256_test.json | 776 | RS256 (passkeys, OpenID Connect) |
