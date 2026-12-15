# Cryptographic posture

`pctl crypto` (also the `crypto_posture` agent tool) lists every channel that protects something on
the host: what it protects, the algorithms **measured on this host**, and what a future quantum computer
would change for it. It is read-only. This page explains the classes.

**One post-quantum component does not make the platform quantum-resistant.** The vault is
post-quantum hybrid when its recipients are `age1pq1` keys. SSH key exchange is post-quantum hybrid
with clients that offer it. Bridge's TLS, the outbound API calls and every signature remain classical.
`pctl crypto` says so in its first line whenever any channel in use still relies on classical key
exchange.

## Classes

| Class | Meaning | Typical examples |
|---|---|---|
| **post-quantum hybrid** | Confidentiality holds against a future quantum computer (ML-KEM-768 or NTRU Prime sntrup761) **and** against today's attacks (X25519). Breaking it needs both to fail. | age `mlkem768x25519`, SSH `sntrup761x25519-sha512`, TLS `X25519MLKEM768` |
| **symmetric 256-bit** | Not materially weakened by known quantum attacks: Grover's algorithm at most halves the effective key length, which leaves 128 bits. | restic (AES-256), WireGuard with a preshared key |
| **classical key exchange** | Secure today. Traffic or files *recorded today* could be decrypted once a large enough quantum computer exists ("harvest now, decrypt later"). | TLS with X25519/ECDHE only, age `X25519`, WireGuard without a preshared key |
| **classical signature** | Authenticity, not confidentiality. A forger needs a quantum computer *at the time of the attack*; recordings give no head start. Replace when post-quantum signatures reach the tools. | Ed25519 manifest and GitOps signatures, SSH host keys |
| **key beside the data** | The decryption key sits on the same disk as the ciphertext. An attacker who has the disk has the key; the cipher's quantum resistance changes nothing. Protection is file permissions and disk access. | `/etc/paas/*.age` encrypted to the host identity |
| not in use | Nothing to protect on this host yet. | WireGuard with no device, no Cloudflare Tunnel |

## What each finding means for the owner

- **Vault:** files recorded from the Telegram channel or copied from a package stay confidential
  against a future quantum computer, as long as ML-KEM-768 or X25519 holds. Restoring needs age 1.3.0
  or newer on the owner's computer (Windows: `winget upgrade FiloSottile.age`).
- **SSH:** the hybrid exchange is used only when the client offers it. OpenSSH 9.0 and newer do so by
  default. The OpenSSH client built into Windows depends on the Windows build (`ssh -V`: 8.1 does not
  offer it, 9.x does). Check it once:
  ```powershell
  ssh -v root@<server> exit 2>&1 | Select-String "kex: algorithm"
  # expected: kex: algorithm: sntrup761x25519-sha512@openssh.com
  ```
  A client that does not offer it falls back to `curve25519-sha256`, which is classical. A current
  Win32-OpenSSH release (github.com/PowerShell/Win32-OpenSSH) is one way to get it.
- **Bridge:** two classical layers (WireGuard, then TLS) protect the traffic. Two options, neither
  required today:
  - a WireGuard **preshared key** per device (`pctl access psk DEVICE`, see [access.md](access.md))
    mixes a 256-bit symmetric secret into every handshake. Recorded traffic then stays confidential
    even if Curve25519 falls, as long as the preshared key never travelled over a classical channel.
    It is delivered through a root-only file read over SSH (whose key exchange is post-quantum
    hybrid), never through chat or Bridge.
  - Bridge's TLS is Python's `ssl` on the host's OpenSSL. Measured with Bridge's own TLS context
    (`tests/realistic/pq_tls_e2e.py`, `release/evidence/review9/pq_tls_e2e.jsonl`): on Ubuntu 24.04
    (OpenSSL 3.0.13) a browser gets X25519 and an offer of X25519MLKEM768 alone is refused; on Ubuntu
    26.04 (OpenSSL 3.5.5) the same code agrees on X25519MLKEM768 with a browser, with no change. A
    custom OpenSSL build on the production host is not worth it; see the migration plan below.
- **Outbound API calls:** a recorded token is useful only while it is valid. Rotating tokens bounds
  the risk. The vault content is already post-quantum encrypted before it reaches Telegram's API.
- **restic transport:** the repository is local today. restic 0.20.0 is built with Go 1.27, whose TLS
  offers `X25519MLKEM768` by default. Whether a remote target uses it depends on the provider, and
  `pctl crypto` reports it as "depends on the provider" until it is measured.
- **Signatures:** Ed25519 everywhere. Nothing recorded today helps a future forger. Migrate when
  OpenSSH and age ship post-quantum signatures; nothing to do now.

## Crypto agility

- The vault does not hard-code an algorithm. A recipient's type is parsed (`x25519`,
  `mlkem768x25519`) and recorded with it. Every file's stanzas are checked against the recipients, and
  the mode is shown everywhere. Adding a future recipient type means one table entry in
  `vault_restore.RECIPIENT_TYPES` plus the age version that introduced it.
- Old copies stay readable after a change. A recipient change starts a new generation, and older
  generations remain until the owner deletes them. age's file format is versioned and backwards
  compatible, so classical files written by age 1.1 still decrypt with 1.3 and 1.4.
- The age binary is pinned (version and SHA-256) and verified against its Sigsum transparency-log
  proof before it is pinned (`tools/age/verify-release.sh`). Bootstrap test-decrypts every existing
  secret before it switches binaries.
- age 1.4.0 (December 2026) makes post-quantum keys the default and warns about classical ones. Vault
  files written by 1.3.2 decrypt with 1.4.0; `tests/realistic/vault.sh` checks this on every run
  with 1.4.0 on the "owner's computer" side.

## Signature checks for sign-in (passkeys and OpenID Connect)

Encryption, key exchange and transport are left to age, OpenSSH, WireGuard, OpenSSL and restic. One piece is
Patuvra's own: checking signatures when someone signs in. A passkey's assertion (ECDSA P-256, Ed25519, RSA
PKCS#1 v1.5) and an identity provider's ID token (RS256, ES256, EdDSA) are verified by Python code in pctl, and the
passkey's CBOR/COSE data is parsed by pctl. It verifies only, with public keys and public inputs: no secret key
lives in this code, so timing side channels do not reveal anything.

Because it is our own, it is checked against outside references on every test run (`tests/unit/test_crypto_vectors.py`):

- **Project Wycheproof** (Apache-2.0, vendored in `tests/vectors/wycheproof/`, each file pinned by SHA-256):
  ECDSA P-256 with SHA-256 in DER and raw form, Ed25519, and RSA PKCS#1 v1.5 signatures with 2048, 3072 and 4096 bit
  keys; 1,732 vectors, each verdict must match ("acceptable" vectors may go either way). 0 mismatches.
- **Differential tests** against pyca/cryptography (used by the tests only, skipped when it is not installed):
  random keys and messages, and mutated signatures, keys and messages; both must agree on every case.
- **A CBOR fuzzer**: random and mutated input to the decoder must either parse or raise its own error, never crash,
  hang or recurse without bound.

Replacing this code with a dependency was considered and not done: the verifiers are small, agree with the
reference on every vector, and a dependency would add compiled code (and its updates) to every install.

## Not implemented

- No custom encryption or key exchange: age, OpenSSH, WireGuard, OpenSSL and restic do all of it. The one exception
  in signature checking is above.
- No post-quantum TLS on Bridge on Ubuntu 24.04 or Debian 12 (their OpenSSL 3.0 has no ML-KEM).
- No post-quantum signatures anywhere (the tools do not ship them yet).
- The Cloudflare Tunnel's post-quantum status is not measured, because no tunnel runs. When one runs,
  `pctl crypto` lists it as "classical key exchange" with "not verified" until it is measured.

## How TLS is measured

`pctl crypto` asks each TLS listener the way a browser asks: `pctl/tlsprobe.py` sends one TLS 1.3 ClientHello that
offers X25519MLKEM768 and X25519 with a key share for each (what current Chrome, Edge and Firefox send), then a
second that offers X25519MLKEM768 alone, and reads the group in the server's ServerHello. Up to 0.21.0 it ran the
host's own `openssl s_client`, which described that client rather than the server. The probe implements no
cryptography and never completes a handshake: its ML-KEM-768 share is an encapsulation key whose vector is zero (a
valid encoding under FIPS 203's input check) and its X25519 share is random bytes; the connection is closed after the
ServerHello. `tests/unit/test_tlsprobe.py` checks it against Python's own TLS server (classical, and with OpenSSL 3.5
defaults where the test's OpenSSL has them).

## Post-quantum migration plan

Nothing here is a claim that the platform is quantum-resistant. Each line says what protects the channel today
(measured where it says so), what would change it, and what Patuvra does about it. Encrypted traffic recorded today
is the urgent case ("harvest now, decrypt later"); a signature only has to be replaced before a quantum computer
that can forge it exists.

| Channel | Today | What changes it | Patuvra's step |
|---|---|---|---|
| Vault (age) | post-quantum hybrid with `age1pq1` recipients | done | keep pinning age; 1.4.0 defaults to post-quantum keys |
| SSH key exchange | post-quantum hybrid (`sntrup761x25519-sha512` first on Ubuntu 24.04's OpenSSH; OpenSSH 10.0 and newer default to `mlkem768x25519-sha256`) with clients that offer it | done on the server | `pctl crypto` reads `sshd -T`; nothing to do |
| Bridge TLS | X25519 on Ubuntu 24.04 (measured) | the host's OpenSSL reaching 3.5: Ubuntu 26.04 LTS agrees on X25519MLKEM768 with Bridge's unchanged code (measured) | measured on every `pctl crypto` run; Ubuntu 26.04 is not a supported host until the VM release gate runs on it |
| Bridge transport | WireGuard: classical, or symmetric with a preshared key per device | available now | `pctl access psk DEVICE` (see access.md) |
| Public sites | TLS ends at Cloudflare's edge, which offers X25519MLKEM768 to visitors (Cloudflare's documentation, not measured here) | Cloudflare | the tunnel's own key exchange stays "not verified" in `pctl crypto` until it is measured on the host |
| Edge proxy and Supabase engine TLS | the pinned Caddy 2.11.9 agrees on X25519MLKEM768 with a browser (measured); the edge itself serves plain HTTP behind the tunnel | done | keep Caddy on Go's default key exchange (no `curves` setting) |
| Outbound API calls | Python's `ssl` on OpenSSL 3.0: classical | OpenSSL 3.5 (expected to offer X25519MLKEM768 as a client; not measured) | rotate tokens; vault content is already post-quantum encrypted |
| restic to a remote target | depends on the provider | the provider | reported as "depends on the provider" |
| Signatures (GitOps commits, release tags, state manifests: Ed25519; host keys; TLS certificates; passkeys and ID tokens) | classical | OpenSSH shipping post-quantum signatures (not yet: openssh.org/pq.html); certificate authorities and passkey authenticators shipping them | re-key the release signer, GitOps signers and host keys once OpenSSH signs with a post-quantum algorithm; a passkey or ID-token algorithm is added only from a vetted implementation with published test vectors, not written here |

What is deliberately not done: a TLS terminator in front of Bridge only to get ML-KEM on Ubuntu 24.04 (the pinned
Caddy would give it, measured above). Bridge maps the WireGuard peer address of each connection to a registered
device and binds sessions to it; a proxy in front would hide that address unless it passed it on (the PROXY
protocol), one more moving part on the most sensitive listener, for traffic that already runs inside WireGuard,
where a preshared key protects it today.
