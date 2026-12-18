# Security policy

Patuvra is security-sensitive software: `pctl` runs as root and controls every workload.

* **Reporting**: privately, through "Report a vulnerability" on the repository's Security tab
  (GitHub private vulnerability reporting), or by e-mail to security@psychevus.com if you do not use
  GitHub. Do not open public issues for vulnerabilities. Include
  the version (`pctl version`), what an attacker needs and what they gain, and the steps to reproduce;
  leave out real domains, addresses and secrets.
* **What to expect**: an acknowledgement within 5 working days. Fixes are
  released with a regression test and a changelog entry; reporters are credited unless they prefer
  not to be. Please give us 90 days, or until a fix is released, before publishing details.
* **Supported versions**: the latest release; fixes are not backported while the version is below 1.0.
* **Threat model**: docs/threat-model.md (assets, boundaries, controls, residual risks).
* **Reviews**: eleven adversarial reviews by the people building the platform (Reviews #1 to #11 in
  docs/threat-model.md), none of them independent; every finding is fixed and has a
  regression test (unit tests + acceptance T24, T26-T33).
* **For an independent reviewer**: docs/audit-brief.md (scope, the footholds to assume, the trusted core,
  how to rebuild the disposable machines and rerun every adversarial test).
* **Design rules**: allow-list policy; no Docker socket in any container; secrets only on tmpfs;
  signed, monotonic GitOps; least-privilege roles enforced by the OS; AI agents request, humans confirm.
* **Dependencies**: Python stdlib only for the control plane; Docker/containerd/Caddy/restic pinned
  and updated through unattended-upgrades or digest-pinned PRs.
