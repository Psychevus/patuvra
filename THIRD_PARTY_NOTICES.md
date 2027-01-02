# Third-party notices

## Included in this repository
| Where | What | Licence |
|---|---|---|
| `pctl/vault_restore.py`: `_add`, `_mul`, `_recover_x`, `_decompress`, `ed25519_verify` | Ed25519 verification adapted from the reference implementation in RFC 8032, section 6 (S. Josefsson, I. Liusvaara), Copyright (c) 2017 IETF Trust and the persons identified as authors of the code | Revised BSD License (IETF Trust Legal Provisions, section 4.e); full text in the file |
| `pctl/vault_restore.py`: `_bech32_polymod` | bech32 checksum as specified in BIP-173 (Pieter Wuille, Greg Maxwell) | BSD-2-Clause; full text in the file |
| `console/bridge-sans.woff2` | "Bridge Sans": a subset of Geist 1.800 (Basic Latin and common punctuation; weight axis cut to 300 to 600; kerning, ligatures and tabular figures kept), Copyright 2024 The Geist Project Authors | SIL Open Font License 1.1; full text in `console/bridge-sans.OFL.txt` |
| `pctl/supabase_gateway.py`: `ENVOY_YAML`, `CDS_YAML`, `LDS_TEMPLATE_YAML` | Envoy API-gateway configuration of Supabase's self-hosted setup (`docker/volumes/api/envoy/`, supabase/supabase@833a875ea2ea), included unchanged, Copyright (c) Supabase, Inc. | Apache-2.0; notice in the file |
| `tests/vectors/wycheproof/` (tests only) | Project Wycheproof test vectors (C2SP/wycheproof, `testvectors_v1/`), Copyright Google LLC and the Wycheproof authors | Apache-2.0 |

## Installed from upstream, not included
| Component | Licence | How it is installed |
|---|---|---|
| age, age-keygen, age-inspect | BSD-3-Clause | release binaries pinned by SHA-256 and verified with Sigsum; the licence is installed beside them |
| restic | BSD-2-Clause | release binary pinned by SHA-256 |
| Caddy (edge proxy image) | Apache-2.0 | container image pinned by digest |
| Supabase-compatible data plane (`kind = "supabase"`): supabase/postgres, Supabase Auth (GoTrue), PostgREST, Envoy, Caddy | PostgreSQL licence plus each bundled extension's own (supabase/postgres), MIT (Auth, PostgREST), Apache-2.0 (Envoy, Caddy) | container images pinned by digest, pulled when a service is created |
| cloudflared (optional tunnel connector) | Apache-2.0 | container image pinned by digest |
| Docker Engine | Apache-2.0 | Docker's apt repository |
| WireGuard tools | GPL-2.0 | Ubuntu package |
| Python 3.12, OpenSSH, OpenSSL, systemd | their own licences | Ubuntu packages |
| terraform-plugin-framework and what it needs (`integrations/terraform/go.sum`), only in a provider that you build yourself | MPL-2.0; gRPC Apache-2.0, others MIT and BSD | Go modules, pinned by their sums |
| Playwright (tests only) | Apache-2.0 | installed into the test VM only |
