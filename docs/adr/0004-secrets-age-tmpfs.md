# ADR-0004: Secrets = age-encrypted files in Git, materialised only on tmpfs

Status: accepted (PoC verified: T03, T15, T22, reboot test) - 2026-12-01

* Secrets are dotenv files encrypted with age to: the host recipient + an offline recovery
  recipient. Only ciphertext enters Git and the release store.
* At deploy, pctl decrypts in memory and writes one file per key to
  `/run/paas/secrets/<project>/` (tmpfs, 0400, owned by the remapped container uid), mounted as
  Compose file secrets at `/run/secrets/<KEY>`. Values never appear in env vars,
  `docker inspect`, process args, journald or pctl output (redaction as a second layer).
* After reboot tmpfs is empty but dockerd restores containers immediately; therefore
  `docker.service` has `ExecStartPre=-/usr/local/sbin/pctl secrets-restore` (no Docker calls).
* The host age key (`/etc/paas/keys`) is excluded from backups; the recovery identity is kept
  offline. Ubuntu's age 1.1.1 has an unpatched plugin-name advisory (GHSA-32gq-x56h-299c); pctl
  only accepts native `age1...` X25519 recipients, which removes that vector.
* SOPS was considered; per-value encryption is not needed and it adds a binary outside the
  Ubuntu archive. systemd-creds adds no real boundary against root without a TPM.
Apps that only read env vars need a 3-line entrypoint shim reading /run/secrets (documented).
