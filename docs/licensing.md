# Licensing

Owner decision, 2026-12-09: the Community edition is open source under the **GNU Affero General Public
License, version 3** (SPDX `AGPL-3.0-only`), with a **commercial licence** available from Psychevus.
The repository is still private; this document describes the terms it will be published under.

## Which licence applies where
| Part | Licence | Why |
|---|---|---|
| Everything not listed below: `pctl/`, `console/`, `host/`, `edge/`, `poc/`, `tests/`, `tools/`, `docs/`, `install.sh` | AGPL-3.0-only (`LICENSE`) | the control plane stays open, also when someone offers it as a service |
| `templates/`, `examples/` | Apache-2.0 (`templates/LICENSE`, `examples/LICENSE`) | you copy these into your own repositories; they must not put any condition on your code |
| Code adapted from third parties | its own licence (`THIRD_PARTY_NOTICES.md`) | required by those licences |

`pctl/product.py` carries the same identifier (`PRODUCT["license"]`), and Bridge shows it on the
Platform page together with a link to the source once a public repository is set.

## What the AGPL means in practice
* **Running your applications on it puts no condition on them.** Applications, their images, their
  repositories and your desired-state repository are separate works. The platform only starts and
  routes them.
* **Using it unchanged needs nothing from you**, on any number of servers, for any purpose,
  including commercial work for your clients.
* **Changing it and letting other people use the changed version over a network** (for example a
  hosting offer built on a modified control plane or console) obliges you to offer those users the
  source of your version under the same licence (section 13).
* **Distributing it**, changed or not, means passing on the same licence and the source.

This is a summary for orientation, not legal advice; the licence text decides.

## Commercial licence
Organisations that cannot accept the AGPL, or that want to ship a changed version without publishing
the changes, can get the same code under a commercial licence from Psychevus. Features that will be
sold as part of a paid edition are planned to live in a separate `ee/` directory under their own
licence; no such code exists today, and this repository contains only the Community edition
(`PRODUCT["edition"] = "community"`, no licence checks of any kind).

Security features of the Community edition (two-factor sign-in, no public ports, encrypted secrets,
signed desired state, backups with verified restores) are not planned to move behind a paid edition.

## Contributions
Offering both licences is only possible while Psychevus may license every line under both. For that
reason contributions are accepted under the contributor licence agreement in `CLA.md`: contributors
keep their copyright and grant Psychevus the right to license the contribution under the AGPL and
under other terms. `CONTRIBUTING.md` explains the practical steps.

## Name and logo
The licences cover the code, not the names. "Patuvra", "Bridge" as the name of its console, and the
logo (`docs/brand/`) identify the software published by Psychevus.
* You may say truthfully that something runs on, works with or is based on Patuvra.
* A changed version that you distribute or offer to others needs its own name and logo, so nobody
  mistakes it for the original. The code keeps the product name in one place for this purpose
  (`pctl/product.py`).
* Trademark registration is not done yet (see below).

## Third-party software
Used as separate programs or container images (Docker, Caddy, restic, age, cloudflared and the
others in `THIRD_PARTY_NOTICES.md`), each under its own licence. The control plane itself uses only
the Python standard library. Three small pieces of third-party code are included in the source and
keep their BSD and Apache-2.0 notices; all three licences are compatible with the AGPL.

## Before publication
`tests/unit/test_publication.py` keeps this list honest: `PAAS_RELEASE=1 python3 -m unittest
tests/unit/test_publication.py` fails while a file still carries an open item.

| Item | Where | State |
|---|---|---|
| Licensor of the CLA: the maintainer publishing as Psychevus, passing to a successor company | `CLA.md` | done; a lawyer's review before the first outside contribution is merged |
| Contact address for security and conduct reports: security@psychevus.com | `SECURITY.md`, `CODE_OF_CONDUCT.md` | done |
| Private vulnerability reporting on the public repository | repository settings | at publication |
| Public repository URL | `pctl/product.py` (`PRODUCT["repository"]`), `get.sh` (`REPO`) | done |
| History: publish from a fresh history, not from the private development history | docs/publishing.md, `tools/publish/fresh-history.sh` | done |
| The release key (SSH Ed25519, kept offline) and the first signed release tag | `release-signers`, `get.sh` (`KEYS`), docs/upgrade.md | key done; tag at publication |
| Professional trademark clearance and registration (classes 9, 42 and 45) | `docs/brand/patuvra.md` | open, not a blocker |

## Why this model
| Option | Fits | Trade-off |
|---|---|---|
| Apache-2.0 | maximum adoption, patent grant | anyone can host it commercially without giving back |
| **AGPL-3.0 + commercial licence (chosen)** | open core, protects a hosted offering | some companies avoid the AGPL; they are the audience of the commercial licence |
| FSL / BSL (converts to Apache after 2 years) | commercial runway with eventual openness | not OSI open source; community scepticism |
