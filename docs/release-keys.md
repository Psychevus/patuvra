# Release keys, signatures and provenance

Everything an installation trusts about new code comes down to the keys in `release-signers`. This page says what
they sign, how anyone checks a release, and how the keys change over time.

## What is signed

| What | How | Checked by |
|---|---|---|
| The release tag `vX.Y.Z` | `git tag -s` with an SSH key (`gpg.format=ssh`) | `install.sh --upgrade` and `get.sh`, against the keys the server already trusts |
| The release files | `ssh-keygen -Y sign -n patuvra-release` over `SHA256SUMS` | `tools/release/verify.sh` |

The release files are made from the tag by `tools/release/attest.py`, without the network and byte for byte the
same on any machine:

- `patuvra-X.Y.Z.tar.gz`: `git archive` of the tag, compressed without a timestamp;
- `patuvra-X.Y.Z.sbom.cdx.json`: the software bill of materials (CycloneDX 1.6): every container image the code
  pins with its digest, the binaries the installer checks by SHA-256, and the system packages it takes unpinned;
- `patuvra-X.Y.Z.evidence.json`: the release gate's evidence for this tree ([release-gate.md](release-gate.md));
- `patuvra-X.Y.Z.provenance.json`: an in-toto statement (SLSA provenance v1) naming the three files above, the
  tag, the commit and the digest of the source tree;
- `SHA256SUMS` and its signature `SHA256SUMS.sig`.

## Checking a release

```bash
git clone https://github.com/Psychevus/patuvra && cd patuvra
git -c gpg.ssh.allowedSignersFile=release-signers verify-tag v1.0.0     # the tag
tools/release/verify.sh ~/Downloads/patuvra-1.0.0/                     # the signature, then every checksum
tools/release/attest.py --tag v1.0.0 --out /tmp/again                  # the same files again, from the tag
diff /tmp/again/SHA256SUMS ~/Downloads/patuvra-1.0.0/SHA256SUMS          # identical: nothing was added on the way
```

`verify.sh` judges each key at the time the release was made, which the release's provenance names (SHA256SUMS
lists it, so a changed time fails the checksums): a key retired since still verifies what it signed before its end,
and a key removed from the list verifies nothing. The rotation below is exercised on test releases by
`tests/unit/test_key_rotation.py`.

Trust the key list you check against, not the one inside a download: `release-signers` of a checkout you already
trust, or `/etc/paas/release_signers` on an installed server.

## The keys

- Every key is an Ed25519 SSH key with the principal `patuvra-release`, listed in `release-signers` (git's
  allowed-signers format).
- There are to be two: the **signing key**, used for every release, and a **standby key**, kept offline (a hardware
  key or an encrypted copy that never sits on a networked machine) and used only to replace the signing key, both
  listed, so that losing or retiring one never strands an installation. Today `release-signers` lists the signing
  key only: the standby key is still to be made (REL-STANDBY-KEY in the register), and until it is, losing the
  signing key strands every installation.
- The private keys are never on a server, in a repository or in CI.

## Rotation

A server learns new keys only from a release signed by a key it already trusts: after a successful upgrade,
`install.sh --upgrade` takes over the verified release's `release-signers` (and `get.sh` carries the same list for
new installs). A rotation therefore takes two releases:

1. **Release N**, signed with the old key, lists the old and the new key. Installations that upgrade to N now
   trust both.
2. **Release N+1** is signed with the new key. In it the old key gets `valid-before="YYYYMMDD"` (the date of N+1),
   so a tag it signs with a later date no longer verifies; a release after that removes it.

Rotate the signing key every two years, when the person holding it changes, or when it is lost. A server that skips
release N cannot verify N+1: it upgrades to N first (the upgrade notes say so).

`valid-before` limits mistakes, not a thief: whoever holds a key also chooses the date in what they sign. A key
that may be stolen is removed, not dated.

## If a key is compromised

1. Sign an emergency release with the **standby** key that removes the compromised key from `release-signers` and
   from `get.sh`, and promotes the standby to signing key (a new standby is made at once and added in the next
   release).
2. Publish a security advisory naming the key's fingerprint, the time it may have been exposed from, and the tags
   it signed since then.
3. Every installation that upgrades to the emergency release stops trusting the compromised key. An installation
   that does not upgrade still trusts it: the advisory tells owners to upgrade, or to delete the line from
   `/etc/paas/release_signers` by hand.

If both keys are lost, existing installations can only move to a new key by hand (`--unsigned` once, for a commit
the owner has checked, or a new `/etc/paas/release_signers`). That is why the standby key is kept apart from the
signing key.

## Making a release (maintainers)

On the machine that has the release key, in a clean checkout of the public main, after the release gate passed and its
evidence is committed:

```bash
tools/release/publish.sh --check       # everything that must be true first; changes nothing, signs nothing
tools/release/publish.sh --publish     # the same checks, then the signed tag, the release files, the GitHub release
```

It refuses when the checkout is not the public main, when the gate did not prove this very tree, when something is open
before publication, when GitHub does not enforce the rulesets ([governance.md](governance.md)) or when the tag names
another commit. The key's passphrase is asked for by git and `ssh-keygen` and goes nowhere else. After a failure, run it
again: what is done already is checked and not done twice.
