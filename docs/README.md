# Documentation

`pctl help` and `pctl guide` answer most questions on the server itself. These pages are for the rest.

## Five pages to run a server

1. [Install](install.md), or [try it first](install.md#try-it-first) without a domain.
2. [Launch an app](onboarding.md).
3. [Backup and restore](runbooks/backup-restore.md): until this is set up, the data exists once.
4. [Troubleshooting](runbooks/troubleshooting.md): what the doctor's findings mean and what to do.
5. [Upgrade](upgrade.md).

## When you need it

| For | Pages |
| --- | --- |
| Getting an app in | [push to deploy](autodeploy.md), [builds on another machine](remote-builds.md), [repositories](repositories.md), [builds without a Dockerfile](recipes.md), [Docker Compose files](compose-import.md), [ready-made apps](catalog.md), [signed images](image-signatures.md), [known faults in images](image-scan.md), [from another platform](migrate.md) |
| Releases | [deploy, approve, roll back](runbooks/deploy-and-rollback.md), [rollbacks and your data](rollback.md), [canary releases](canary.md), [replicas](replicas.md), [environments and clones](environments.md) |
| Data | [databases and caches](services.md), [point-in-time recovery](pitr.md), [scheduled jobs](jobs.md), [a directory of this server](host-directories.md), [export](export.md), [encrypted copy off the server](vault.md) |
| Names and the network | [domains](domains.md), [network](network.md), [where an app may go](egress.md), [a TCP port for an app](ports.md) |
| People and clients | [Bridge](runbooks/console.md), [private access](access.md), [team accounts](team.md), [organizations](organizations.md), [several servers in one Bridge](servers.md), [audit trail](audit.md), [AI clients](mcp.md), [Ask Bridge](ask-bridge.md), [coding agents](agents.md), [integrations](integrations.md) |
| Knowing how it is | [situation](situation.md), [logs](logs.md), [notifications](notifications.md), [objectives](objectives.md), [what each app used](usage.md), [metrics](metrics-export.md), [your own collector](telemetry.md) |
| Trouble | [an incident](runbooks/incident.md), [the server is lost](runbooks/disaster-recovery.md), [a second server](standby.md), [images and disk](image-gc.md) |
| The host | [patching](runbooks/patching.md), [SSH](runbooks/ssh-access.md), [install by hand](runbooks/bootstrap.md), [the boot loader](runbooks/grub-boot.md) |

## Reference

[Commands, files and what is promised about them](interfaces.md), [the API for programs](api-v1.md), [from your laptop](laptop.md), [Terraform and OpenTofu](terraform.md), [Bridge's HTTP API](api.md), [architecture](architecture.md),
[operating model](operating-model.md), [Docker guard](docker-guard.md), [cryptography](crypto.md),
[what the platform costs](footprint.md), [benchmarks](benchmarks.md), [beside other platforms](comparison.md), [licences](licensing.md).

## How the project checks itself

Nobody needs these to run a server. They are for a reviewer, a contributor, or a decision about trust.

[Threat model](threat-model.md) with every review's findings, [engineering register](register.md),
[assessment against 1.0](assessment.md), [trusted core](tcb-review-0.25.md), [brief for an auditor](audit-brief.md),
[release gate](release-gate.md), [release keys](release-keys.md), [governance](governance.md), [publishing](publishing.md),
[error handling](error-handling.md), [soak test](soak.md), [takeover test](dr-test.md), [beta programme](beta.md) and its
[checklist](beta-checklist.md), [product and design](product.md), and the [decisions](adr/).
