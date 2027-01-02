# Changelog

## 0.28.0

**This release closes a critical hole that every release up to 0.27.0 has: an app that uses PostgreSQL could become the administrator of the
database engine it shares with others** (R15-96 to R15-98, under "Fixed"). Upgrade soon if apps of people you do not fully trust run on your server, or
if one of your apps could be taken over by somebody else.

A review of 0.27.0 from outside the project named 35 findings. Each was tried on the released code before anything was changed; 32 were true here, and
what they led to is most of this release (docs/threat-model.md, "Review #15"). Beside it are the parts people asked other platforms for: MariaDB and S3 storage
as services, more copies when the load asks for them, an API and a Terraform provider, organizations, several servers in one Bridge, and a planned move to
another server that loses nothing.

A second review read this release before it came out and named eight points of its new code; each was true and is repaired here (docs/threat-model.md, "Review #16").

### Before you upgrade

- **A standby whose fence command has no `--check` no longer takes over by itself** (R15-25). The exit status of such a command says that
  your provider took the request, not that the old server is off. Give it a check on the standby (`pctl standby fence-command --run … --check …`);
  its doctor names it now. Without a fence command nothing changes. In an emergency: `--force --reason "how you know"`.
- **Before you go back from 0.28 to 0.27, read what the installer says** (R15-86), or `pctl upgrade-list --back-to 0.27.0`: it names what this server uses and 0.27
  does not know. A MariaDB or S3 service has no backup there, does not start again when it stops, and its apps cannot be deployed. Point-in-time recovery of Valkey is to be
  turned off first, or its log only grows. A list in `egress` (R15-60) is to be taken out first: the app would find no name, and after a reboot nothing would limit
  it. `[env.<env>.ports.<name>]` (R15-61) answers nobody. Of what is new and not in use nothing is asked.
- **A scheduled SQL job (`cron.job`) that names another role than its own app's is refused** (R15-97), and if the schema `cron` and its two tables belong to different roles, none of that database's jobs runs until all three
  belong to one. `paas-db-jobs list` on the server shows every job with its role. A job that ran as its app's own role goes on as before. Who put that program on the server did it by hand, and the upgrade does
  not replace it: `install -m 0755 host/db-jobs/paas-db-jobs /usr/local/sbin/ && systemctl restart paas-db-jobs`. `pctl upgrade-list` says whether it is still the old one.
- **No app may run as uid 10080 or 10081 any more** (R15-72, R15-77): they are MariaDB's and the S3 gateway's. The next deploy of an app that names one is refused, and says so; any other from 10001 on will do.
- **Apps write their logs into a file of their own**, from their next deploy on, and `paas-logs.service` reads it into the journal (R15-35).
  `pctl logs`, Bridge and `journalctl CONTAINER_TAG=…` stay as they are; `journalctl -u docker` no longer shows apps' lines. After going back to 0.27 the
  lines of an app deployed by 0.28 are in `docker logs` only, until its next deploy.

### New

* **For whoever publishes: a second release key, and what a second maintainer allows** (R15-21, R15-22). `tools/release/keys.py` lists the public
  half of a second key in both places that need it, retires or removes one, refuses to take the last one away, and rehearses the whole
  rotation with throwaway keys. `tools/release/rulesets.py check --profile strict` says what GitHub does not enforce yet of the rules a
  repository with two people can have.
* **A planned move to another server loses nothing** (R15-81, docs/standby.md). `pctl standby hand-over` on the old server copies everything while its apps
  serve, stops them and their stores, copies what was written since, and tells the standby that nothing runs there any more and how far each
  database was; that one takes over with `pctl standby promote --when-handed-over`, without waiting for a silence and without `--force`. MariaDB,
  Supabase planes and volumes that no backup takes come along too. Whatever goes wrong before that word brings the old server back, also a killed
  command or a cut link; `--undo` takes the word back for as long as the other one has not taken over. Until now such a move was a takeover
  after a crash that nobody had: the last minute of writes gone, MariaDB from last night, those volumes empty.
* **How this compares with other platforms** (W-MATRIX, docs/comparison.md): Coolify, Dokploy, CapRover, Kamal and Dokku, each cell with the file of
  their source it was read in, the three closest tried with the same app under load, and what is missing here with what is meant to happen. A tool
  looks every cell up again, also each "no", and says when the page is out of date.
* **Builds on another machine** (R15-68, docs/remote-builds.md). `pctl build remote HOST` gives a server's builds to a second one, over an SSH link with
  a pinned host key and a key that can start one command there. It is isolated there as at home, the image comes back, is checked and
  deployed as always, and the apps keep their memory. A machine that is away or full makes a push wait and says so; a lost connection
  starts the build again, three times at most.
* **Several servers in one Bridge** (R15-71, docs/servers.md). `pctl servers add NAME HOST` shows another server beside this one: its environments, what its
  doctor finds urgent, and whether it answers, with the time of what is shown. Deploy, approve, go back and restart can be asked of it, from Bridge or the
  command line. Each server stays its own master: the other one says who may ask and for what, runs its own checks and writes down who asked, and nothing
  depends on the server with that Bridge.
* **A second address for notifications** (R15-31): `pctl notify --second URL`, or in Bridge. What the first address refuses or does not answer goes
  to the second in the same moment and says so; each gets once what it did not take. The doctor says when both are on one machine, and when
  every address is served by the server the messages are about.
* **What your backup provider really refuses** (`tools/provider/backup_lock.py`, V-PROVIDER-LOCK). In a bucket made for it, it writes a small restic
  repository, tries to destroy it in every way the key allows, and brings it back. A report without keys says what was asked and what was
  answered. MinIO was tried; whoever uses another provider should try theirs once (docs/runbooks/backup-restore.md).
* **The time a takeover takes is measured as a visitor lives it** (R15-30): `tools/dr/dr.py` reports the first request that failed, the message,
  the decision, the promotion and the first read and write through the public name, all on one clock.

* **An upgrade says what it asks of this server, and keeps the list until it is done** (R15-42). `./install.sh --upgrade` shows it before it asks:
  for each app what is done already, what is open, what comes with its next deploy, and what only you can see. Afterwards `pctl upgrade-list` has the
  same rows; one turns to done by itself, or with `--done` where this server cannot look, and the doctor names what is left. It was "Before you
  upgrade" of three releases and four guides until now.
* **Which upgrades were tried is written down, and the installer says when yours was not** (R15-40): docs/upgrade.md has the list, each way with its
  evidence, and from 0.28 on `--upgrade` reads it in the release it is about to install. From 0.22, 0.23, 0.24, 0.25 and 0.27 the way here was gone there and back.
* **The state of a release after its gate** (R15-41, for whoever publishes): `tools/register.py status` says for one commit what its evidence settles of the
  register and what stays open. The register itself is part of what the gate seals, so it cannot know.
* **The long run keeps a record that lasts, and judges more** (R15-36, for whoever runs `tools/soak/soak.py`). It goes on after a stop, counts
  only hours without a hole, by a clock nobody can set, and chains its lines. A container, two releases in one run, files of another tree,
  a unit that was killed and came back small, requests or deploys that were never made: each fails it now. All of these passed before.
  The 72 hours themselves are still to be run.
* **ARM64 servers can be tried** (R15-47, W-B-ARM64): `./install.sh --try-arm64`. Every image and program has its pin for both processors, an image for the
  other one is refused wherever it comes in, and a standby with another processor than its primary is named and does not take over. It is
  **not supported yet**: no release gate has run on an ARM64 server ([docs/install.md](docs/install.md), "ARM64").
* **The provenance of a release has a signature of its own** (R15-48): `patuvra-X.Y.Z.intoto.jsonl`, a DSSE envelope made with the release key.
  `tools/release/verify.sh` checks it, and refuses a release from 0.28 on that comes without it ([docs/release-keys.md](docs/release-keys.md)).
* **Images from outside can be required to carry a signature** (R15-49): `[policy.image_signatures]` in `platform.toml` says which key an image from which
  registry needs, which run without, and what is refused. It is asked before an image is copied in, and at every deploy and rollback again with
  the key of that day, without the network. It reads what cosign 3 and cosign 2 write with a key of your own; "keyless" signatures are not
  read. Without the table nothing changes. `pctl image-signatures` shows what it says of the images that run ([docs/image-signatures.md](docs/image-signatures.md)).
* **Known faults in the images that run** (R15-50): `image_scan = true`, then once a day, or `pctl scan --now`. Apps, services and the platform's own images are compared with
  today's list; the doctor names critical faults that have a fix, and `--accept` silences one with a reason and an end. The scanner is pinned by digest and runs without a network, rights or secrets;
  this server fetches the list itself. Off by default: it takes 3 GB of disk while it runs ([docs/image-scan.md](docs/image-scan.md)).
* **A canary can go to some people first, and be held to more with each step** (R15-51, D-PROGRESSIVE): `canary_segment` names a header or a cookie whose senders always get it, also at a first step
  of 0 %; `canary_step_rules` gives a step its own objective, length and number of requests. Each decision is kept with the numbers of both releases, the test and its p value, and who made it:
  `pctl canary history APP` ([docs/canary.md](docs/canary.md)).
* **The number of an app's copies can follow its load** (R15-52, W-D-SCALE): with `replicas_max` more copies come when the processors they use, or the requests a second, ask for it, and go
  after ten minutes of less. Never more than `memory_budget`, the free memory and the processors have room for, and never in the way of a deploy. `pctl scale` says what was
  measured and why the number is what it is ([docs/replicas.md](docs/replicas.md#by-itself)). Apps without the setting are not measured, and nothing changes for them.
* **An API for programs that keeps its shape** (R15-53, W-E-API-IAC): `/api/v1`, described by an [OpenAPI 3.1 document](docs/openapi.json) that is made of the table that answers it, with
  keys of its own (`pctl api-key add NAME --role read|deploy|admin`), limited to some apps if you like, for 1 to 366 days. An app is reviewed, committed and taken away as the two files that it is
  in Git; root looks at the admin's key itself before it commits ([docs/api-v1.md](docs/api-v1.md)). Without a key nothing is open that was not before.
* **A provider for Terraform and OpenTofu** (R15-53): `integrations/terraform`. The server's own validator speaks at plan time, an apply ends when the app serves, a change that somebody else made
  is not written over, and destroying an app leaves its data. You build it yourself for now ([docs/terraform.md](docs/terraform.md)).
* **What an app promises its visitors** (R15-55, W-G-OBSERVE): `slo_error_rate` and `slo_p95_ms` in paas.toml. Root counts what the front door answered, and you hear when errors or slow answers come so fast that
  the promise will not hold, with the numbers, and when it holds again. A few unlucky requests of an app with few visitors are no alert. Bridge, `pctl objectives`, the doctor and the metrics say how it
  stands ([docs/objectives.md](docs/objectives.md)).
* **A log can be searched back in time** (R15-56, W-G-OBSERVE): `pctl logs APP ENV --grep TEXT --since 7d`, Bridge's Logs tab, `/api/v1/logs` and the AI tool `app_logs`. The answer says how far back it came. Secrets are
  taken out before anything is compared, so a guess is not answered ([docs/logs.md](docs/logs.md)).
* **Requests, deploys and events can go to your own collector** (R15-59, W-G-OBSERVE): `pctl telemetry --set https://…` sends them in OpenTelemetry's form, once a minute, and goes on where it stopped when
  the address was away. Each request then reaches the app with a `traceparent`, so that the app's own spans join the front door's. What visitors ask with, their addresses and known secrets stay here. Off
  until you name an address ([docs/telemetry.md](docs/telemetry.md)).
* **An app can be held to the places it needs** (R15-60, W-H-EDGE): `egress = ["api.stripe.com:443", "*.googleapis.com:443"]` in paas.toml. The kernel refuses everything else, names that are not in the
  list do not exist for the app, and a name's new address is open before the app hears of it. `egress_try = true` refuses nothing and shows for a while what would be; `pctl egress` and the
  doctor say what was refused. An app without the setting is as before ([docs/egress.md](docs/egress.md)).
* **An app can have a TCP port of the server** (R15-61, W-H-EDGE), for what does not speak HTTP: MQTT, Git over SSH, a game. `[env.production.ports.mqtt]` in paas.toml says which port leads to which
  service and who may connect; `app_ports` in the server's own settings says which ports may be asked for at all, and `pctl ports --apply` opens them in the firewall. A new release gets a port only after it
  took a connection there, open connections stay with the old one until it stops, and the app can be told who connects (PROXY protocol). `pctl ports` shows who is connected and who was turned away
  ([docs/ports.md](docs/ports.md)).
* **Your server from your laptop** (R15-62, W-J-DX): `curl -fsSO https://YOUR-BRIDGE/pctl.py`, then `python3 pctl.py login https://YOUR-BRIDGE`. It shows a code, you type it in Bridge, and from then on `logs APP -f` shows a log as it is
  written, over broken connections and restarts too; `apps`, `releases`, `rollback`, `approve` and `doctor` do the rest. One file, no installation. The laptop may never more than the person who let it in, at the moment it asks,
  and never what an admin may ([docs/laptop.md](docs/laptop.md)).
* **Several customers or teams on one server** (R15-65, W-K-ORG): an organization is some of the apps and the people who work on them, each with a role in it (`read`, `deploy`, `manager`). Its manager invites and
  removes its people without being an admin of anything, and nobody in it learns what else is on the server. `pctl org`, or Access > Organizations in Bridge. Accounts without one stay as they are
  ([docs/organizations.md](docs/organizations.md)).
* **What each app used, by the hour** (R15-65): `pctl usage --on` counts processor time, memory, storage, requests and bytes sent, for each app and organization, and says how much of each hour it really saw.
  `--url` sends every finished hour to your billing, signed, with ids that never change, until it is taken. Off until you turn it on ([docs/usage.md](docs/usage.md)).
* **A part of the audit trail that somebody else can check** (R15-65): `pctl events export --sign` numbers it, chains it to the one before and signs it; `pctl events verify`, or OpenSSH alone, says whether one was changed
  or is missing. For the whole server or for one organization ([docs/audit.md](docs/audit.md#signed-exports)).
* **The unit suite runs without root too** (R15-45, for whoever changes the code): 58 of its tests failed for an ordinary user and did not say why. What needs root
  says so and is named in `release/expected-skips.json`; CI runs the suite both ways. Six tests wrote the registry's fence into the firewall of the machine they ran on. Tests that only read the
  platform's text are fewer (R15-46): seventeen run what they were about, 34 name the step of the gate that does.
* **`pctl export` has everything now, and a new server can be made from it** (R15-66, L-SOVEREIGNTY). It takes Supabase stacks with their files and functions, the directories given to apps, the
  images built here and each database's owner, settings and privileges too. The files of an app are of one moment: its containers stand still while what they just wrote is read, usually for less than a
  second and never for more than `--pause` (10). `--check DIR` says later whether every file is as this server wrote it, and
  `pctl recovery restore --kit KIT.tgz --repository export:DIR` makes a server of it. The platform's own settings, which hold the keys of the backups' storage, and the secrets of a stack's Vault are
  in it only encrypted. It exits 1 when something is missing ([docs/export.md](docs/export.md)).
* **MariaDB as a service** (R15-72, W-I-DATA, [docs/services.md](docs/services.md#mariadb-kind--mariadb)), for what speaks MySQL: WordPress, most PHP programs, Laravel, Ghost.
  `pctl service create mariadb press`, then a binding as for PostgreSQL. Backups that a drill proves by content, `service restore`, updates, copies for previews and
  environments, rehearsals and the export hold for it too, and Launch offers it to an app whose code asks for MySQL.
* **Any second of a MariaDB database** (R15-72, [docs/pitr.md](docs/pitr.md#mariadb)): `pctl service pitr press on`. The engine puts each transaction into the archive before it
  says that it is in, so none that was confirmed is lost with the engine. A restore refuses a log with a missing, torn or changed file; MariaDB's own reader passes over it.
* **Any moment of a Valkey service** (R15-76, [docs/pitr.md](docs/pitr.md#valkey)): `pctl service pitr cache on`. The server copies its log into the archive once a minute,
  where the engine itself cannot reach it; `service restore --to` brings the whole service back to a second between two writes, and `pitr restore --to TIME --keep`
  leaves an engine to copy single keys from. The doctor says when the copying stands still, and now also when Valkey cannot rewrite its file.
* **S3 buckets as a service** (R15-77, W-I-DATA, [docs/services.md](docs/services.md#s3-buckets-kind--s3)): `pctl service create s3 files`, and each app environment that binds it
  has a bucket and a key of its own, under the names AWS's SDKs look for. A public name is there for links that a browser opens. The nightly backup takes the files while
  the app goes on; a drill compares every one of them with its type, tags and checksum, and then asks an engine for them with the apps' own keys. Previews get an empty bucket.
* **`outputs` for a binding to PostgreSQL, MariaDB or Valkey** (R15-72): host, port, user, password and database each under the name your app knows, beside the address or instead of it.
* **`pctl crypto` asks instead of guessing** (R15-80, [docs/crypto.md](docs/crypto.md)): which key exchange the Cloudflare Tunnel's connections, direct HTTPS, the
  way to a backup repository, the calls to providers and SSH to a standby, a build machine or another server really agree on. It was "not
  verified" for the tunnel, "depends on the provider" for backups, and direct HTTPS and SSH between servers were not in the list at all. Only
  first messages of a handshake are sent, none with an account or a key. A repository at an `http://` address is now called what it is.

### Fixed

* **An app could become the administrator of the database engine it shares with others** (R15-96, R15-97, R15-98; critical), up to 0.27.0, if it uses PostgreSQL. The platform read an app's database as the
  superuser when it was deployed and backed up, loaded its rows as the superuser in a restore, and ran its scheduled SQL in a session the superuser had put the app's role on. PostgreSQL runs what such
  a session meets with that session's rights, so a view named like a migration ledger, a function called `md5` in a schema of its own, a cast, a check, or `RESET ROLE` in a `cron.job` was enough: with it
  all other apps' data in that engine, and the engine's files. An app had to mean it, or be taken over first; if all apps of an engine are yours and nobody else writes their code or migrations,
  nothing was open to a stranger. The platform now works with a role made for that one session, which may do nothing in any other database
  ([docs/services.md](docs/services.md#with-whose-rights-the-platform-works)). MariaDB, new in this release, has it from the start (R15-99).
* **A scheduled SQL job could run as another app's role** (R15-97): `cron.job.username` was believed as long as it named no superuser. It has to be the owner of the job tables or a role that one is a member of.
* **`pctl service pitr … restore --replace` lost what was set for a database** (R15-100): `ALTER DATABASE … SET`, as a search path or a time limit, the rights others had to connect, and its comment.
* **A point-in-time restore to the second in which a part of the log is missing left that part out and said nothing** (R15-108). It is refused now, as every later second was.
* **What the timers take while nothing happens has not grown with what is new** (R15-110). The parts that this release adds had made each pass 5 to 26 % dearer than in 0.27.0; each run now makes the one command that
  was typed instead of all ninety-four, and loads what most passes do not use only where it is used. Measured in turns with 0.27.0 on one server: the seven routine commands together take what they took.
* **A container that had just gone was told as an attack on Docker** (R15-109): the Docker guard counted a request for it as a refusal, so the doctor said "high" for a day, and `docker start` got no answer at all
  instead of Docker's own "No such container". The same for a Docker that did not answer while it started. Neither counts now, nor does what the guard of an older release wrote down of them.
* **A checkpoint is about 10 MB again** (R15-111). It held Python's bytecode of every release that is kept, and fifty checkpoints stay. After a way back with one, `pctl doctor` names the command that makes the bytecode again.
* **What was changed of a data service while its backup ran was undone when the backup ended** (R15-95), in every release so far. The backup wrote the service's record as it had been when it began: a database that a deploy had
  bound in the meantime was no longer listed with the restore checks of its app, `pctl service resize` and `pctl service pitr … on` counted until the next start only, and the note of which app a Supabase plane
  belongs to could be lost, so that the next app that asked for its keys would have got them. Each writer now changes what it changed and nothing else.
* **A service whose passwords were not in memory when Docker started came back only with the next start of the server** (R15-87): Docker makes an empty directory of its own in their
  place, the S3 gateway or a part of a Supabase plane ended again and again, and `pctl service start` answered "belongs to uid 100000, not 0: refusing". Such a directory goes now, and the
  watchdog, which passed over a container that is "restarting", gives it its files and starts it. Seen after a server had started once on 0.27 and was upgraded again.
* **`pctl destroy` and jobs left volumes without a name, one more with every run** (R15-88): Docker makes one for each path that an image declares and nothing is mounted at. A scheduled job and a release command take
  theirs with them now, and `pctl destroy --purge-volumes` those of the app; an app's own stay otherwise, because it may have written there. What earlier runs left:
  `docker volume ls --filter dangling=true` shows it.
* **After the platform was removed, port 5000 refused everybody but root until the next start** (R15-88): the fence of a registry that was no longer there. It goes with the registry.
* **"IPv6 address without a default route" said what is not so, and was mailed as serious every day** (R15-84). Programs do not wait for timeouts in that state: they are refused at
  once (2 ms on Ubuntu 24.04) and use IPv4. It is a note of medium weight now, where the server has IPv4 and takes no visitors at its own address. It says whether the interface's
  configuration asks for a route and which gateway it was by until when, and gives the one command that puts it back. Where only the route to the gateway by itself is left, that address is named (R15-89). And a finding that is only less serious than yesterday is
  no longer announced as "no longer found".
* **After going back to a release before 0.26 the upgrade named a way forward that this release does not have** (R15-83): `./install.sh --rollback`. It names `--upgrade --to` there.
* **`pctl explain`, `pctl plan` and Bridge could read an app from two commits** (R15-85): `paas.toml` of one and `compose.yaml` of the one that arrived in the second between. They
  spoke of a release that nobody had asked for, or refused what is right. The deploys themselves were never made so: they hold the lock.
* **A takeover's outage was measured too short when the old server still answered at first** (R15-82): `tools/dr/dr.py` took its last good answer through
  the public name for the first one of the new server.
* **A sealed `DB_NAME` kept every release from being gone back to** (R15-73). The platform takes the values an app has sealed out of everything it writes. When one of them was the
  name of the database itself, the release's own history named it "[REDACTED]", differed from root's copy for it, and each rollback was refused with "someone changed the
  history". Names of databases, their roles and the addresses of services are no secrets now, whoever sealed one of them too; older records count again.
* **Point-in-time recovery reached back less than the days you chose** (R15-74): between N-1 and N, and with one day only minutes, right after the nightly base backup. The base
  backup that the oldest of these days needs stays now. The archive grows by about a day for it.
* **A part of the log that was lost after the newest base backup was told nowhere** (R15-75), and until the next night nothing that was written could be brought back. The doctor
  says it (high) with the command that ends it, and the nightly backup takes a new base by itself.
* **What a file says of itself did not come along to a standby** (R15-78): extended attributes and access lists, which a backup has. An app that gave a file such a list, or kept its type
  in it, missed both after a takeover. And whom an access list names is a number of the old server's: after a takeover or a recovery it named somebody else. In 0.27.0 too.
* **Setting an option on a kind of service that has none** (R15-77), `--public-host` for a PostgreSQL service for example, was passed over in silence. It is refused now.
* **A build in a container that was killed names its reason** (R15-69). It said `TypeError: argument should be a str` where the last line of the build's log belonged, "Killed" for example
  when memory ran out; and where the reason could be read, it was often the last line of the tidying after the build ("Total: 0B"). In 0.27.0 too.
* **Uninstalling takes away what other servers could still do here** (R15-70). The lines for a standby's key stayed in the `authorized_keys` of root: a key that might start one command of a
  platform that was gone. Only the platform's own lines go; every other one stays as it is.
* **An app that made a thousand directories one in the other ended the backup of every app** (R15-67). Python's own walk calls itself for each level; the run failed with `RecursionError` until somebody
  took the directories away. The platform walks through an app's files with a walk of its own now, as deep as a path can name, where restic ends too.
* **A deploy that failed was told as one that had worked, when another had ended in the same second** (R15-63). The API's `/progress` and Bridge's launch view took
  the newest deploy since the change for the change's own, by a clock of whole seconds. They ask Git now whether that deploy had the commit.
* **Bridge says why a raised role does not work yet** (R15-65). A session never becomes more than it was when it began; somebody who was made an admin read "this needs an admin session" until they signed in again. The guide said the
  role counts from the next request, which is true of a lower one only.
* **A private key that an app wrote between its other lines was shown** (R15-64) by `pctl logs`, Bridge and the search: only lines right beside each other were
  taken for one key. Two programs in one container, or a log at several levels, are enough for that.
* **The requests at the end of a turned-over log are counted** (R15-58). The front door's log is turned over at 16 MB, and the old file was packed at once. What had come since the last look, up to a minute of
  requests, was in no count any more: not in Signals, not in what decides about a canary, and nothing of the day before was there after a restart. Old files stay as they are now; it is 80 MB at most, as before.
* **A private key whose end was cut off is hidden too** (R15-58). An event or an alert holds the first part of what a program said; with the last line of the key missing, the rest was shown.
* **A log that begins in the middle of a private key no longer shows the rest of it** (R15-57). An app that writes a key into its log, line by line, had it hidden only when the first line and the last were both among
  the lines shown: `pctl logs -n 20`, and Bridge at the right moment, showed what was left of it.
* **A new configuration of the front door no longer sends 502 to visitors who wait for another app** (R15-54). An app that is just starting has five seconds before its visitors get an error, but the
  proxy ended that patience for everybody the moment any app, name or copy was added or taken away. They are handed to the new configuration now and wait there. And when an app got a second
  copy, its address was written where the proxy read the first one's: until the configuration for two was there, a second and a half in our load test, nobody reached the app. In every release up to 0.27.
* **"Immutable" was said of backups whose own key may take the bucket's rule away** (R15-38). What was there stayed protected; the next month's
  repository could be left without any retention. The nightly check asks now, without changing anything, and calls such a key unprotected: take
  `s3:PutBucketObjectLockConfiguration` from it. A provider that does not answer the question gets "retention verified", not "immutable".
* **A server with Ubuntu's own Docker lost it during the installation, which then ended half way** (R15-37). The check before it said "bootstrap
  will reuse it"; the bootstrap put Docker's packages over it, and stopped at the file of Compose that both bring. An upgrade
  without `PAAS_DOCKER_SOURCE=ubuntu` did the same below running apps. The Docker that is there stays now, whoever's packages it is.
* **An app that writes much took the log lines of all others with it** (R15-35). The journal had one limit for all containers together: beside
  one that wrote 200,000 lines at once, another kept 132 of its 400. Each container has a share of its own now, as large as the one for
  all was. What one writes past it is counted for it, said in its own log, and costs nobody else a line. The last words of a container that lives
  less than half a second and is removed at once are there too, also on a busy server (R15-113).
* **A browser tab that was closed too early wrote twenty lines into the server's journal** (R15-115), one traceback for each answer that nobody waited for any more, with and without TLS. What is a fault still leaves its own.
* **After another program had port 5000 for a moment, this server's image registry never came back** (R15-117): Docker 29.1, which Ubuntu brings, forgets the network of a container whose start failed for the port, and every start after that one goes well with nothing listening (29.10 does not). Nothing new could be deployed until somebody removed the container by hand. The watchdog and `pctl setup --apply` make it again on its volume; the images stay.
* **`pctl setup --apply` started a second, empty registry on a server of the first days** (R15-118) whose own, `poc-registry`, had stopped. It starts that one now.
* **The image registry wrote about 40 MB a day into the journal** (R15-119) while nobody deployed: each step of each question, in the room that the apps' logs share. It writes the requests and their answers now; one that runs is made again on its volume by the next daily collection of images.
* **After an upgrade from 0.25 or older Bridge could not read some apps' history** (R15-39), until somebody ran `pctl broker-access apply` once more:
  the first pass takes files apart that had two names, and those of the state repository were left without the entry of Bridge's user.
* **A look at an app's files in the middle of a pass saw half of them** (R15-43). While Git writes a new commit out, a file is away for a moment: a hold on a
  release was compared with half of the files and could count as ended, a command said there was no such app, a setting was tried on a copy with parts missing.
  Everything that reads there waits for the end of the write now.
* **`[docker_guard]` in platform.toml was called a setting without effect** (R15-44), though `bind_roots` in it is read.
* **The same notification arrived again and again** (R15-32). A receiver that takes a message and answers after more than five seconds, a mail relay
  for example, got it a second time a minute later, and every minute while it stayed that slow. It now has ten seconds; without an answer the
  message is sent again after a minute, ten minutes, an hour, six hours and a day, says that you may have it already, and carries the same
  `Idempotency-Key` each time. `pctl notify --test` says how long the address takes.
* **Notifications had no name of their own** (R15-33): the browser check of Cloudflare refuses Python's (403). They are `paas-notify` now.
* **A redirect counted as a delivery** (R15-34): the message was turned into a question without its text, and the sign-in page behind it answered 200.
* **A takeover went on although nothing had confirmed that the old primary was off** (R15-25): two servers could write. It now stops before
  anything is moved, and before the provider is asked for anything, unless a check confirms the fence or a person takes the risk by name
  and with a reason, which the new server's doctor shows. The check is asked for up to three minutes, as a provider needs a while (R15-27).
* **A takeover that stopped at its fence left the standby standing still** (R15-26): no database followed the primary any more, and the next try
  no longer asked whether the primary was back.
* **What a takeover brings is said store by store** (R15-28): where each database and volume comes from, how old it is, and which one comes up
  empty, in the plan, in the answer and in the record. "About two minutes" was only ever true of the databases kept warm.
* **After a takeover the lost server's backups passed for this one's** (R15-29), for an hour in Bridge and for longer in the doctor. They are
  named as what they are, and the doctor asks for a first backup of this server's own until there is one.
* **A lost or damaged record of a canary sent everybody to the previous release** (R15-7 to R15-10), also when the canary was held because
  that release may not read what its migration had changed. A record that is gone, torn, incomplete or older than the other one no
  longer ends a canary: it keeps its share, and is held for you when what was decided last cannot be told
  (`deploy.canary_record_lost`). An incomplete one also stopped every route change and deploy on the server.
* **A canary that was cut off in its end is finished** (R15-11). When the server stopped just after a promotion the new release was judged on as
  its own canary, and its containers were removed if they were unhealthy then; just after a retreat had been decided it could still be promoted.
* **The first new visitors after each step of a canary all went to the previous release** (R15-12): at 10 % ninety of them. Now one of ten
  is sent to the canary from the start.
* **A scheduled job could run twice** (R15-1 to R15-3). Which slot had run and which run was still going was read from the newest 200
  lines of the job's history, a file that is cut back. After 200 skipped slots a run that still worked was forgotten, and another
  started beside it; and after about a hundred runs (27 when they say much) a slot ran again when the server's clock was put
  back. A Docker that did not answer for a moment passed for one that had ended the last run. What decides is now kept by itself,
  written whole before a run starts; while Docker does not answer nothing starts beside an open run, and the doctor says so.
  `pctl jobs resolve` closes a run Docker says nothing of. Existing histories are read in; nothing has to be done.
* **A restored or promoted server ran jobs again that the lost one had run** (R15-4): those with `catch_up`, whose time lay between
  the copy and the loss. They are now recorded as not known and left to you. After a snapshot of your provider, which a server
  cannot notice, run `sudo pctl jobs copied`.
* **A record that a full disk cut short passed for a whole one** (R15-5), and the next record was lost in the same line. The scheduled jobs', the
  release commands' and Bridge's root records are now whole or an error.
* **The proof behind a release could lack what it was to prove** (R15-13 to R15-17). The check took evidence without a single measurement, with a
  budget whose verdict was "no", with a Debian that was an Ubuntu and with one good result written down twice. What has to be measured, and
  on what, is now a list, every budget is judged again from its figures, and a field of the wrong shape is named instead of ending in an
  error of the program. The evidence of 0.27.0, held to these rules, passes them.
* **The bill of materials of 0.27.0 names a source tree that does not exist** (R15-18): made on Windows, it left out which files are executable.
  Its components, the checksums and the signature are right (docs/release-keys.md, "Known errors in published files").
* **A release that was cut off while its files were sent stayed like that** (R15-19, R15-20): the next run said "exists already". Every file on
  GitHub is now compared with what the tag makes, by the script and by the public workflow.
* **The notes on GitHub sent the reader to a section that was not there** (R15-23): they had only the last version of the two that came together.
* **A command that was killed could fail once more when it was given again** (R15-123): `The container name "/…" is already in use`. Docker goes on making the
  container that a killed command asked for, and until it is there the name is taken and nobody is shown by whom. The next command waits for it, takes it away when it was
  never started, and goes on. A container that runs or ever ran stays, and is named as before. Restores, new services, drills, deploys, image builds and the
  copy of a new volume do so.
* **The end of a canary's retreat that was cut off** (R15-124) came with the watchdog's next minute, not with the next deploy, and if it was cut off in a certain
  moment, `pctl canary history` never showed that end and no message said so. The record keeps now who took the canary back and why until both are told.
* **A release's notes on GitHub put a link into the middle of a command** (R15-122, for whoever publishes), so that it could not be copied.
* **The release gate's test VM had no IPv4 on a host with IPv6** (R15-121, for whoever runs the gate), so that nothing reached it and the gate ended before its first
  step: QEMU takes `ipv6=on` alone for "IPv6 only". The VM has the same network on every host now, IPv4 alone.
* **The release gate's test of an app that may go to some places only could be red although the limits were right** (R15-125, for whoever runs the gate): the test's
  own places listened up to twenty seconds late on a server whose name is not in its hosts file. They listen at once now, and the test asks them first.
* **The name server of apps with a list of destinations left its sockets open when its port was taken** (R15-126).
* **A backup of an object store did not count a file as new that was written in its first milliseconds** (R15-127); nothing was missing from the backup. Linux gives
  files their times by a clock that is up to ten milliseconds behind the one a program reads.
* **Three unit tests could be red by chance on a kernel before 6.13** (R15-127, R15-128, for whoever runs the gate): such a kernel gives files their times by ticks of up
  to 10 ms. The whole suite was run with file times of that kind on Ubuntu 24.04 and Debian 12. A fourth (R15-142) called a harmless
  pattern slow when the machine was held up for some milliseconds at the wrong moment; it looks five times now, with pauses.
  Ten more (R15-143) had limits that a busy machine could pass; both suites run side by side at seven times the usual load now and stay green. One more
  (R15-146) tried three thousand sequences to find one of them, which takes a slow machine more than the ten minutes it had. Another
  (R15-147) compared file times rounded to ten microseconds, which two times less than one microsecond apart can fail, and the last (R15-148) asked more
  of the front door on a very busy machine than it promises. Each test module was repeated up to 400 times to find them.
* **While a Supabase project was imported, its Storage component could have changed a file of the host** (R15-130), had somebody taken that component over: root
  wrote the objects into the component's own volume by name, and a link put there at the right moment gave the file it pointed at another owner and mode. Root
  reaches every directory and file there by descriptors now and follows no link.
* **The metrics for a collector of your own were written through a link** (R15-131), if one waited in `metrics_textfile_dir`, which the collector's account often owns.
* **An import of a Supabase project on the same server went through the proxy that `http_proxy` names** (R15-132), if root's environment had one: no file came over, and
  that proxy could read the service keys. The vault read a rest-server on loopback the same way, with its password. Both are asked directly now: `localhost` and every IP
  address that is not a public one. A hosted project, and any other name, is still asked as the environment says (`no_proxy` included). **Whom it concerns:** only a
  server where root's environment had `http_proxy` while `pctl service import` ran against an `http://` address of that kind, or while the vault was used with a rest-server on
  loopback. There, whoever runs that proxy could have read them: change the service keys of both projects, or that server's password. Nothing says that it happened anywhere.
* **The realistic tests of the release gate ran beside the server's timers from the installer's test on** (R15-133, for whoever runs the gate), though the gate holds
  them: one was red when a minute began at the wrong moment. That test leaves the timers as it found them, and the gate looks before each one.
* **Three of those tests wait for what a timer of the server does by itself** (R15-141, for whoever runs the gate), which the gate holds: usage was not counted, no copy came and an
  app had no way to its files. Two name their timer in the manifest now, and it runs while they do; the third asks for the look itself.
* **A base backup of PostgreSQL could fail when a checkpoint fell into its first moment** (R15-144): `requested WAL segment … has already been removed`. It was reported, the
  next night's was made, and until then a restore to a moment took longer. Seen once in the release gate; on a real PostgreSQL with a checkpoint at
  exactly that moment it failed every time, and does not any more.
* **A restore to a moment could lack the last rows and say that nothing more had been written** (R15-145), while PostgreSQL's archive was behind: after a heavy load, or when a
  full disk had held the archive up. The archive was taken to reach as far as its newest file's time, which said when the file had been copied. A restore waits for what the
  engine has written now, and when the archive is still behind after half a minute it says so and copies nothing. MariaDB and Valkey never had this. If you put a PostgreSQL
  database back with `pctl service pitr … restore` right after such a time, look whether its last minutes are there: the former one is kept as `DB_before_…`.
* **The health check of the example apps asked too much of a small app** (R15-149): with a quarter of a processor it took up to 3.4 seconds of the 3 it may take, and a healthy
  app was restarted on a slow server. If you copied `examples/state`, take its new `healthcheck` line too: it needs a quarter of the time.
* **The upgrade test says what the front door promises** (R15-150, for whoever runs the gate): a connection that the proxy closes without an answer in the instant of a reload
  ([docs/architecture.md](docs/architecture.md), one request in twenty reloads at 200 a second) is asked once more, as cloudflared does, and counted. It has to be within a second
  of a reload in the proxy's own log; everything else is a failed request as before.
* **A canary's hold that could be written in one place only was forgotten with that one** (R15-134). It holds now as long as nothing proves that it was lifted.
* **Evidence of a measurement or an older upgrade that names one run twice, or another system, is refused** (R15-136, R15-137, for whoever publishes), and the gate asks for the older
  upgrades of this very tree before it starts (R15-138). A trial of a takeover counts what was lost while the promotion ran, and fails when nobody is served after it (R15-135).
* **The alerts of GitHub's code scanning were read one by one** (R15-129). Modes and owners that root gave by name are set on the opened file, which is never a
  link: the programs of the tunnel and the front door as they come out of their images, and what the intake may read. The record of the names an app was refused
  is for root alone.
* **The run of all deliberate faults ended at the first test that left a thousand directories in each other** (R15-120, for whoever changes the code):
  `tools/mutation/run.py` had lost its answers with it.

## 0.27.0

Every feature was run to its end on an installed server, many of them for the first time, with real counterparts: other
people's Compose files, a private Git server, a sign-in provider that hangs, a tunnel that is down, two servers in a pair, and a
database whose files are damaged. More than a hundred faults came up, some as old as the feature, and are fixed here. The
platform's own cost no longer grows with the number of apps, and its largest functions are steps with names.

**0.26.0 was finished but never released by itself.** What it changed is below, under its own heading, and comes with this
release.

### Before you upgrade

- **From 0.25 or older, read "Before you upgrade" of 0.26.0 below:** all of it is about you. Two things there are to be done
  afterwards: a new recovery kit with its code, and the new `ship.py` in repositories that deploy through GitHub Actions.
- **Apps that share a data service no longer reach each other's containers through its network** (R14-256). One that called
  another by the address or the name it had there has to use its public name now. Nothing changes for the way to the service itself, nor between the
  parts of one app.
- **What serves the web has to answer `health_path` before it gets a visitor** (R14-278). A release that has only errors there is
  refused without anybody having seen it; up to 0.26 it was switched to and taken back. With `replicas` every copy has to answer.
- **`healthcheck: {test: NONE}` is no health check** for the service that serves the web. It passed for one, and such an app is refused at
  its next release: give it a check, or leave the line out and take the image's.
- **A volume belongs to the app, also while it is empty** (R14-274). Each app gets that with its next release or the next start of the server.
- **More is told than before.** An app that lost its containers, a tunnel that carries nothing, a sign-in that somebody is
  guessing at, an alert that could not be delivered at the time: each sends a notification now. The first days may be louder.
- **Alert rules of your own Prometheus** need the new ones of docs/metrics-export.md: the old rule never noticed an app
  without containers.
- **Scripts:** a misspelt app or environment, and a check that found something, end with exit status 1 where they ended with 0.

### New

* **One app's files out of a backup** (R14-211): `pctl recovery files shop/production/data --to /root/shop-data` puts a volume, or a
  directory an app was given, as it was at a recovery point into a new directory, beside what the app has now. Its SQLite files
  are whole, its owners are this server's, and the answer says how to put one file back and how all of it. Until now the
  guide had a `restic` command for that. On a server that was itself restored from its backups it brought nothing, "0 files" and no
  error: Docker's directory has another name there. A SQLite file came as it was read while the app wrote it.

* **The doctor says when there is no room for another environment.** Docker gives a server a fixed number of container
  networks (256 with the pool this platform sets, about 125 environments). A release that finds none left is not a
  failed release any more: it says so once, what served keeps serving, and the next reconcile after a network came free
  deploys it. Measured on a real engine with 256 of 256 in use.

* **`pctl restart APP ENV`** (R14-242) starts the release that serves once more, in new containers: for a program that hangs, or that reads
  something only when it starts. An app with copies goes copy by copy, and no request is lost. A deploy of the release that serves does
  nothing, so until now a new commit was the only way. The watchdog does the same by itself for the apps of a data service that came
  back under another address or with another certificate.

* **`pctl help` is one screen**: the ten commands of every day, then all others by subject (`pctl help safety`); the whole list
  is `pctl help all`. A command that does not exist is answered with the nearest one, not with a list of eighty.

* **Deletion protection of the backups is proven on any S3 server, not only on R2** (B-BACKUP). With Object Lock root tries to
  delete the version it has just written with the backups' own key, and reads for how long it is kept. In compliance mode
  that reaches the highest level of protection, which R2's bucket locks cannot show. The runbook says how to make such a
  bucket and how to get the backups back after somebody deleted and overwrote all of them; both were done against a real
  MinIO server.

* **What strangers reach has no way to the images any more** (B-REGISTRY). The service that takes uploads from CI put them
  into the image registry itself, which knows no accounts: taken over, it could read every app's image, with whatever a
  build left in there. It keeps them in its own directory now, the registry answers root alone, and root brings in the
  image it is about to deploy, once GitHub's signature, the commit and the digests are right. The first upload of each app
  after the upgrade sends all of its layers once. An upload whose files are gone, or a registry that does not answer, is
  waited for with the reason; it was a failed deploy that stayed failed.

* **Bridge asks for you, not only for your session** (C-AUTH). Inviting someone, more access for an account, a new passkey,
  single sign-on, an MCP key or client, connecting a service and the platform's settings now need your passkey or your
  authenticator app's next code each time, and the passkey signs that one request. Up to 0.26 a session stolen within ten
  minutes of the sign-in could make itself a way in that lasts. What lowers or ends access never asks, and neither do
  sessions over SSH, WireGuard or Cloudflare Access ([team.md](docs/team.md#it-is-you-once-more)).

* **Slow readers of a large file no longer fill an app's memory.** What an app has written and nobody has taken yet waits at
  128 KB for each connection; it was up to 1 MB, and a few hundred slow requests for one file were enough to have the app
  killed. 600 of them left 452 MB in its connections before and 118 MB now; one reader is served as fast as before.
  Each environment gets it with its next release or the next start of the server; nothing is deployed for it.

* **Bridge says which file it cannot read, and what to do** (R14-101). Whole pages were "internal error (see journal)", and the
  journal's line had only the word PermissionError. The answer names the file and the command that lets Bridge read it
  again, and the journal has the place in the code. Getting started no longer calls backups "not configured" when it is
  their record that cannot be read, and a sign-in page on which nobody can sign in says why.

* **A check of the platform's own that stops working is said** (R14-102). The look from outside, the network check, the
  comparison with Git and nine more ride on other commands' runs, and their errors were swallowed so that the run went on.
  One that failed every time was missed by nobody, and the doctor kept showing what it had found last. After three runs
  and ten minutes the doctor now names it, and the situation briefing says what it could not find out.

* **"Not known" is no longer said as "none"** (R14-103). A volume whose folder Docker does not name is a copy to the standby
  that failed; it was left out while every status said that all was well. Bridge keeps the snapshots listed last while
  the backup target does not answer, and an export's README no longer says that no copy leaves the server when the
  backup settings could not be read.

* **Apps from a Docker Compose file start** (R14-104 to R14-109). Brought in with real files, WordPress with MariaDB, Uptime
  Kuma and everything with PostgreSQL's Alpine image never came up. A new volume now belongs to the user the app runs as,
  whoever its folder belongs to in the image; that holds for every app, not only imported ones. The user of an image that
  starts as root is who has its data. `postgres:16-alpine` is taken as `postgres:16`. `links` to services of the same file
  are understood. A registry that breaks off is asked again. `--yes` works without a name and ends with what became of the
  app: live, or why not. An image that must start as root is explained, with the two ways out. The release gate imports
  such files with their real images on both systems.

* **An app may answer its health path with a redirect** (R14-108). The platform's own request after a deploy followed it to
  wherever it led, with a preview's pass in it. It stays in the edge now: a redirect to the app's own address is followed
  there, any other counts as an answer. An app whose first page sends to its full address no longer fails its deploy, and
  neither does a health path that answers 204.

* **A `docker` command that was killed is no alarm** (R14-110). The doctor called its half request "something asked Docker for
  more than the platform's policy allows".

* **Private repositories are read with the app's own deploy key** (R14-112). Since Bridge has its own user, ssh ignored every key
  that `pctl repo connect` or Bridge > Launch made, because of the permission that user has on the file, and the answer was to
  add the key that was there already. Keys that earlier releases made work with their next use. Tried with a real Gitea server:
  from the address to the push that deploys, with builds that fail, keys taken away and exchanged, and a changed host key.

* **An app that is down and cannot be started again is said to be down** (R14-114). When an app's containers are gone the watchdog
  starts them again. When that failed it reported "revived" all the same, every minute; when this server's rules refuse the
  release by now, that was a line in the event log, and the doctor, which looks at containers that are there, said nothing.
  You get a message after two minutes and every six hours, the doctor calls it critical with the reason, and an image that
  somebody removed is fetched again.

* **A database can be given more memory again** (R14-116). Since 0.18 the Docker guard refused `pctl service resize` and the same
  in Bridge, whatever the size, and called each try an alarm. For the same reason a primary with a standby could not confirm that
  it had fenced itself. It can now, and lifting the fence gives every container its restart policy back.

* **`pctl deploy` reads Git first** (R14-117). In the minute after a push it deployed the release before it, because only the
  reconcile job read Git, and said that this is what Git asks for; with that job paused it stayed so. Now a deploy by hand
  and `pctl rehearse` take the newest commit, with the same checks, and say which one they used when they could not.
  `pctl plan` changes nothing, as before, and names a commit in Git that it does not show yet. An environment that is switched
  off in Git (`enabled = false`) is not deployed by hand either.

* **A data service that was deleted with `--purge` comes back from its backup** (R14-118): `pctl service restore NAME`, with every
  password and key it had. The purge asked for a fresh backup and then removed the passwords without which nothing could put
  it back; "to start over: delete --purge, then restore" was advice that did not work.
* **A deletion names what it leaves** (R14-252). `pctl service delete` and `pctl destroy` say which volumes stay and how they go for good. Of a
  Supabase plane it named the database's alone, and the files of its users stayed on the disk without a word. The passwords of a deleted
  service are kept for its backups also when a new one of its name is made; a creation that failed took them along.

* **A database whose files are damaged while an app uses it can be put back** (R14-195). Such a service could not be stopped
  (its apps are bound to it, and the backup a clean stop takes cannot be made of a broken engine), so its volume could not be
  removed, so every documented way was refused. Now `pctl service restore NAME --replace --confirm NAME` moves what is there
  into a volume of its own, by name and at once, and puts the backup in its place; the bound apps go on without a new deploy once
  it is healthy. What was moved aside is in no backup, so the doctor names it and it stays until you
  remove it, and `pctl service restore NAME --kept --confirm NAME` puts it back, so a restore that was the wrong answer costs
  nothing. Cut off at any point, the same command finishes it the same way. `pctl service show` and the doctor repeat the engine's own
  words (`FATAL: database files are incompatible with server`), and `pctl service stop NAME --confirm NAME` stops a service
  under its apps or without a backup. Proven on real PostgreSQL ([services.md](docs/services.md#putting-a-service-back-pctl-service-restore-name)).

* **Point-in-time recovery reaches past last night's backup** (R14-197). With it on, a lost or damaged engine came back only
  from the last backup, with no word of what its archive held since. `pctl service restore NAME --to latest` rebuilds the whole
  engine to the last write that can be read; from a damaged engine's volume it also takes what had not been archived yet.
  `--to TIME` rebuilds it as it was at a moment. Where the archive has more than the last backup, a plain restore names both
  ways and does nothing until you choose ([pitr.md](docs/pitr.md#the-whole-engine-from-its-archive-pctl-service-restore-name-to)).

* **Archives survive a restore, a resize and a damaged base backup.** The archive from before a restore stays readable for
  `keep_days` and is then removed; it was on the disk for ever, and no command could read it (R14-194). A service that was
  made smaller can be restored to a moment before that (R14-198). A base backup that cannot be read is skipped for the one
  before it (R14-199). Recovery turned on for a service with a former one's name failed for ever on what that one had left
  (R14-196).

* **The standby notices when the primary's database is restored or made anew** (R14-192). Its warm engine followed a database
  that no longer existed, and a takeover would have lost everything written since. It looks every minute, says so, refuses the
  takeover and builds the engine again from the new base by itself. Seen between two installed servers
  ([standby.md](docs/standby.md#warm-not-cold)).

* **`pctl standby unpair` ends a pair, from either side** (R14-178), and a server that waits to take over says that on every page
  and command, with what it waits for and when it heard the primary last. It looked like an empty server that wanted to be
  set up. One whose own way out is down says that it is cut off itself, and does not report the primary silent (R14-179).

* **An app finds its secrets where its code looks** (R14-164). Launch delivered them as files only, and most code reads variables.
  They are both now. The variables are found in PHP, Java, Kotlin, Rust, C# and Elixir too, and one the app does not need can be
  left out on purpose (R14-169). A value with quotes or spaces at its ends arrives as it was typed (R14-168).

* **`pctl secrets list | set | unset APP ENV`** (R14-171): a secret can be changed after the launch, typed without being shown or
  from a pipe. It is a signed commit and a new release like any other change; up to 0.26 the only way was to edit the state
  repository by hand ([onboarding.md](docs/onboarding.md#change-a-secret)).

* **An app with a Dockerfile of its own becomes healthy** (R14-165, R14-166). Go, PHP, Ruby, Java and sites behind nginx never did: the
  check called a program that only the platform's own recipes contain. It asks with what the image has now, and an image
  without a shell is told before the launch which line it needs. What nginx and Apache write at every start is prepared, and
  the port is read from the last stage, the command or the nginx configuration. Tried with real images on an installed server.

* **Where the state repository is on another Git host, Launch ends with commands that work** (R14-186): which file goes where, and
  `pctl secrets encrypt KEY` for each environment. `env clone --out DIR` writes the clone's files, and a clone no longer
  names variables whose secret it does not have, which stopped each of its deploys (R14-167). `import compose --out` never
  writes a secret in plain text, and the account behind sudo can take the files (R14-187). The doctor's last step after the
  move is the right one (R14-184).

* **Nightly backups over SFTP work** (R14-185). By hand they did; in the nightly run the key in root's home could not be read. The
  target has a key and a known host of its own now, which travel in the recovery kit, and the kit's commands by hand use
  them (R14-193). No kit is made with a password that is not the backups' (R14-189).

* **A server restored from another one's backups keeps serving** (R14-190). It took over that server's pairing too, and with a lease
  it stopped its own apps within minutes. It also says the truth about its backups, its kit and the restore itself
  afterwards (R14-191).

* **Integrations promises what the code does** (R14-175). A Neon or Supabase key was taken for features that did not exist; one that
  you gave is shown as not used, so revoke it. The GitHub App asks for the right to show deployments and no longer for your
  code. Bridge no longer calls recovery to a moment off for every database that has it (R14-176), and other answers in which
  it differed from root are the same now (R14-177).

* **Smaller things that were wrong.** `pctl domain verify` only looks; it had changed the server's domain (R14-172). `destroy` says when
  Git will bring the environment back (R14-173). `capacity`, the doctor and Situation give one date for a full disk (R14-174). A
  service without any backup says how it can be purged (R14-182). The Recovery page names no backup that does not exist, and
  `backup status` and `image-gc` speak in sentences (R14-183). Options may stand before a command's words (R14-188). What an
  analysis in Bridge proposes is checked before it goes into a file (R14-170). Commands and files that messages named and nobody
  had are gone, and about thirty places in the guides say what the platform does (R14-180, R14-181).

* **A tunnel that carries nothing is said to be down** (R14-121). With a `cloudflared` that could not start, or that ran without a
  connection to Cloudflare, every public address was gone and nothing said so. After three looks, a minute apart and also while
  Docker is down, the owner is told, and once it is back; `pctl doctor` says why and what to do, `pctl domain status` how many
  connections there are. Direct HTTPS is watched the same way ([domains.md](docs/domains.md#when-the-tunnel-carries-nothing)).

* **`pctl domain apply` keeps what others added to the tunnel** (R14-120): the remote MCP address, an upload address, a hostname from
  Cloudflare's dashboard. It wrote the whole list anew, for one more login e-mail. It leaves the address of private access
  alone, changes nothing the second time, not even the connector's connections, and its plan says who can no longer log in.
  `pctl mcp remote off` takes its route away. If your remote MCP address stopped answering after an `apply`:
  `pctl mcp remote on` puts it back.

* **`pctl access` says what is so** (R14-122). On a server whose kernel has no WireGuard, or where another program holds the port,
  `pctl access enable` answered "up". It says why it does not come up now, and leaves no firewall rule open behind it.
  After `pctl access disable`, removing a device switched private access on again and opened its port; it stays off, and
  `status` no longer calls it enabled. A server behind NAT is told that it needs `--endpoint-v4` before a device's key is
  made and lost. Another port or network takes the firewall rule and the listener with it, and one that does not
  work leaves the old one working.

* **An account that is limited to some apps sees nothing of the others** (R14-123). In Bridge's list of scheduled jobs the environment
  and the job were taken as they came, and with `../` in them the answer was the history of another app's jobs with what they had
  printed, another app's deploys, or the events of the whole server. A session with the read role could do the same with
  `pctl jobs history`. A name of an app or an environment is one directory now, whoever asks. **If you have limited accounts, or
  gave somebody the read role, look at what your jobs print.**

* **"Last restored as a test" is the day something was restored** (R14-124). A weekly proof that found no room for any restore,
  or `pctl recovery prove` with nothing due, was shown as a proof of that day in the answer to "is my data safe?". What
  failed last time and did not fit this time is still reported as failed.

* **An outage is over when it is over** (R14-125). `pctl net`, which only looks at this server, said "no findings" during one and told Bridge
  and the briefing that the network was back. After an outage it is asked again every ten minutes, not every hour; IPv4 is
  said to work again even while another finding stays; and one lost packet is tried again before anybody is told.

* **One public name has one owner, and every review says so** (R14-129). A second environment that asks for a name was refused by its
  deploy only: Bridge's review of a clone, of a changed setting, of a launch and of an import found nothing wrong, the change was
  committed, and `pctl validate`, which the failed deploy names as the next step, said "valid". All of them name the
  owner now. A Supabase plane, the web sign-in and the remote MCP address cannot be given an app's name any more; the app
  or they answered nowhere.

* **Moving from another platform: a disk is not left out without a word** (R14-130). `[mounts]` in a `fly.toml`, the older form of
  `[[mounts]]`, was read as nothing, and the app came over without its volume. What a deploy file says and the import does not
  read is listed now ("not read here: ..."), variables are named, and a file of an unexpected form is a sentence, not an error of Bridge.

* **A notification that cannot be delivered waits, and is sent when the address answers** (R14-132). Each was tried once, in the
  second of the event. "The tunnel is down" and "Unreachable from outside" come with a broken network, so the most urgent messages
  were the likeliest to be lost, and lost for good. The watchdog sends them again now, with the time they are from; more than
  three that waited arrive as one. While nothing gets through, `pctl notify` and the doctor say so: a webhook that somebody
  deleted was a line in the journal until now.

* **The owner hears it when the whole server is down** (R14-133). `pctl notify --alive URL` calls an address every five minutes
  after a pass of the watchdog that went through; healthchecks.io and others raise the alarm when the calls stop.

* **The owner is told who got in, and who tried** (R14-134). Twenty wrong attempts that closed the web sign-in, an AI client's token that was
  used twice, a new passkey, a new password, a new account, a new device: all of it was in the event log only. It is a
  notification now, sent by root within the minute, so that no sign-in waits for an address on the internet.

* **A stranger cannot close the sign-in for you** (R14-135). Twenty wrong passwords an hour, which anybody can send, closed the
  web sign-in for everybody, with the passkeys and the single sign-on that nobody can guess. They close passwords only now, and not for
  an address somebody signed in from in the last 30 days. An IPv6 line (/64) counts as one address.

* **A stranger cannot hold up your AI clients** (R14-136). With the remote MCP address on, one request that named a slow server
  as its client stopped every connected client's calls until that server was done; fifty opened sign-ins kept new clients out. The
  document is read beside the calls now and for ten seconds at most, and beyond the limits the oldest makes room.

* **Ask Bridge leaves a model room to think** (R14-137). An answer was allowed 300 tokens, and with models that think before
  they write nothing was left of them: "No answer was written". The provider's own words about an error are shown now, an
  answer that was cut off says so, and a provider that never finishes no longer keeps the assistant busy for everybody.
  **If you connected Gemini or ChatGPT and left the model empty, save the integration once more:** the newest one is picked by
  its version now, not by the date in its name.

* **Prometheus is told what is not there at all** (R14-138). The metrics described containers, so an app that had lost its
  containers, a data service that was down and a Docker that did not answer were only missing lines, and none of the rules on
  the documentation's page fired. New: `paas_app_up`, `paas_service_up`, `paas_docker_up` and `paas_edge_up`. **Take the new
  rules into your Prometheus** (docs/metrics-export.md); the old rule on `paas_container_healthy` never noticed these.

* **A request of the wrong shape is the sender's mistake, not an internal error** (R14-139). Anybody could write faults of the
  platform into the journal, with their trace, by one odd line: half a character, a token made of lists, JSON nested a
  thousand deep. The worst was `pctl mcp`: one call whose parameters were a word ended it, and the assistant had lost its
  server. Fourteen thousand requests at random found no other.

* **A server that builds in containers can be upgraded** (R14-140). The check before every upgrade took the build network's
  bridge for a network of somebody else in the platform's address range and refused. Up to 0.26 every upgrade of a server with
  `build_isolation = "container"` ended there; the check of the new release is the one that runs, so 0.27.0 installs on them.

* **Two that begin within one second keep out of each other's way.** Copies are named after the second they are made in. The
  second try of an upgrade wrote its copy of `/etc/paas` over the one from before the first try, and going back then kept
  the newer release's settings (R14-201); a second base backup failed on the first one's directory and took it away
  (R14-202). It takes a very fast machine or a clock that was set back; the release gate met the first one.

* **A git that was cut off no longer stops everything after it** (R14-205). Git leaves a lock file when it is killed or the
  server loses its power, and refuses to work in that repository until somebody deletes it. A power cut during a push to the
  state repository on this server had every later push refused. One during a fetch, or a repository too large for the five
  minutes a fetch had, was the last thing heard of that app's repository; so was one damaged file in the copy that is kept of
  it here. And an upgrade whose power went while git wrote the checkout could be run from there again only after `git` commands
  by hand. These lock files go by themselves now, a damaged copy is fetched anew, and the checkout is written again. A
  repository that did not come within five minutes gets fifteen, half an hour later or with `pctl autodeploy run APP --retry`.
* **The source of an app that is gone goes too** (R14-206). The copy this server keeps of an app's repository stayed on it for
  good after the app was removed or no longer deployed from there.
* **The restore drill runs on Debian 12** (R14-207). `poc/backup-drill.sh` read what the platform told it with `jq`, which a fresh
  Debian has not, and then said that no backup target was configured. Three measuring scripts of `host/` stopped on the same
  word. A test now looks for such tools in everything that is shipped for a server.

* **What an app writes while it is copied arrives whole, wherever it is copied to** (R14-209). Since 0.26 the nightly backup asks
  SQLite for a copy of its files, in volumes only. A SQLite file in a directory an app was given, on its way to the warm standby, in
  a new environment's `seed` or in an export was still copied like a photo. Of fifteen such copies of a database that is written
  fifty times a second fourteen were damaged, and nothing said so. All of these ask SQLite now, and name a file it could not
  copy. Valkey rewrites its log into new files, and one of twenty copies made for the standby meanwhile lacked a file that Valkey does not
  start without: its files are taken as they are at one moment. And 500 SQLite files have copies in each volume and directory, not on the
  whole server; the restore test compares the directories apps were given too, and says how many files its list had no room for.
* **A backup of the server before is not called foreign** (R14-208). Docker's directory is named after the user ids it gives the
  containers, which differ between two servers. On a new server `pctl backup restore-test` and the restore drill compared the paths
  with its own, and said of the platform's own backup that somebody had planted it. Root's record of that backup counts now.
* **A server that takes another one's place takes its Git too** (R14-213). When the standby, or the new server for a restore, had been
  set up before, it held on to the last commit of its own state repository. After the takeover the apps ran, and every deploy
  from Git was refused as a rewritten history; the doctor's advice was to destroy the apps. It goes on from the other server's
  last commit now, and keeps its own repository aside.
* **Whoever waited goes by the settings of now** (R14-214). A command reads `platform.toml` when it begins and then waits for its turn.
  When a takeover, `pctl domain apply` or an editor changed the file meanwhile, one pass more went by the old settings.
* **A file that is only being written is not one Bridge lacks** (R14-215). After a boot and every six hours the audit measures the
  disk on a file of its own, up to 256 MiB, beside the platform's records. When the hourly check of what Bridge can read came by just
  then, the doctor said "Bridge cannot reach files it needs" for an hour. That file has no name now, so no backup copies it and a
  measurement that is killed leaves nothing (what an older release left goes with the next one), and the check looks twice before it
  says that something is missing.
* **What a log says by the way is not told as the cause** (R14-216). nginx's own start script says at every start that it can not
  modify its configuration, "(read-only file system?)", and goes on. `pctl explain`, Bridge and the messages gave that as the cause,
  "with high confidence", of whatever went wrong with an nginx image. A line that calls itself information is passed over now, and what
  the health check itself said comes first where that is the whole reason: its program is not in the image, or the app answers 404.
* **The server's own image registry is looked after** (R14-217). `docker stop $(docker ps -q)` before some work on the server also stops
  the registry that `pctl setup` started, and nothing brought it back, not even the next start of the server: the apps served on, and
  every new release failed with "Registry unreachable". The watchdog starts it again within a minute now, makes it again on its volume
  when it was removed, and says so when it does not come back (`registry.down`, `pctl doctor`). An app whose image was removed as well
  (`docker system prune -a`) used to stay down until a person came; it is back in the minute in which the registry answers.
* **The rest of one restore is not the next one** (R14-218). A `pctl service restore` that was killed at its last steps, once the data was
  back, is brought to its end by the same command. Whoever ran it days later for a newer backup got that, too: an "ok", the first
  restore's last steps, and nothing put back. It says now what is unfinished and which backup is the last, and an answer that only
  ended something names it.
* **A restore that is cut off does not leave the database down** (R14-219). `pctl service restore NAME --replace` first moves aside what
  the service holds. An SSH connection that broke just then ended the command on the spot, and the database and its apps stayed down until
  somebody gave the same command again. Every command that has begun to change the server goes on without its terminal now, a deploy
  and a takeover by the standby too, as an upgrade always did; Ctrl-C still ends them. What a kill or a power cut leaves half done, the
  watchdog settles within a minute or two: it does the rest when the backup's data was whole, else it puts back what the service held
  before, starts it and tells you (`service.restore_undone`).
* **The way back can be cut off as well** (R14-220). When the way back from such a restore was cut off itself, between two files, the
  next run took what was back already for the half-filled restore and removed it.
* **Everything stopped by hand and the networks pruned: all of it comes back** (R14-221). Docker starts a container only on the network it
  was made with, and `docker network prune` takes the network of one that is stopped. After `docker stop $(docker ps -q)` and that, or
  when Docker had lost its own list of networks, every database and app stayed down: the watchdog said "restarted" three times, and took
  a healthy release back as one that crashes. A data service that was stopped on purpose could not be started either, and the next new
  service got its address. What Docker cannot start is made anew now, on its own data and in one pass. The address of a stopped service
  counts as taken, and one that shares an address already gets a free one when it is started (`service.moved`; the command says which
  apps to deploy again). A restart that Docker refused is no longer called done.
* **An app that nobody can reach is not called healthy for ever** (R14-222). Docker asks a container for its health from the inside. After
  `docker network disconnect` every visitor got 502, the status page said "healthy", and nothing changed that before the next deploy. The
  watchdog puts an app's or a data service's container back into the networks it was made for, without a restart
  (`network.rejoined`); the parts of an app whose own network was pruned after that are made anew. The larger case: Docker was started without its own list of networks while containers ran, which is what the
  usual advice for a daemon that does not start leads to (`network/files/local-kv.db` is removed). Every app answered 502, nothing could be
  started, and to start Docker again did not help, because its old firewall rules kept the new containers from each other. The watchdog
  stops the containers now, starts Docker again, removes what it no longer knows and makes everything anew: two minutes in the test
  (`host.docker_networks_lost`). Where somebody else's containers run as well, it tells you instead: `reboot` does the same.
* **The platform's own containers are not "unmanaged"** (R14-223). While a restore was tried on a throwaway engine, or a helper filled a
  volume for a few seconds, `pctl audit`, the doctor and Bridge named it as a container that nobody manages. Everything the platform
  starts carries a label of its own now, and only a container without one is named.
* **A public name moves from one app to another without a gap** (R14-224). The guide says to change both files in one commit. Whichever app
  came first by its own name was then deployed first. When that was the new owner, it was refused ("already owned by"), every channel was
  told of a failed deploy, and the name answered 404 until a later pass; the other way round it answered 404 until the new owner was up.
  Two apps that swapped their names were refused for good. The old owner answers now until the new one is live, and `pctl status` says
  whom it waits for. Of two that swap, the first one deployed answers on both names until the other is live, however long that one
  waits for an approval or fails (R14-229).
* **An app that gave a name away can go back** (R14-226). A rollback to a release from before that commit was refused, to a person and to the
  watchdog, because the older release asks for a name that is another app's by now. It answers on the names it has left, and the
  other one stays with its new owner.
* **A rollback takes no public name away** (R14-230). A name that had come with a newer release answered 404 after a rollback, also when
  the watchdog had gone back by itself a minute after a commit that gave the app a name in use. The names belong to the environment, as Git
  says: the older release goes on answering on them.
* **A rollback opens a private app to nobody** (R14-232). Whether visitors need the app's pass (`private = true`) came back with the older
  release: an app that its owner had closed was open to everybody after a rollback, the watchdog's own as well, and one that had been
  opened by now showed its visitors the private page. Who may open it belongs to the environment now, like its names, and the next deploy
  of what Git asks for decides again. `pctl status` marks a private environment, and one whose strategy is `canary` can be opened (until
  now that release failed three times).
* **A release that failed after it rewrote the data is not forgotten** (R14-237). A rollback asks what every release since then declared about
  the data, and only releases that had served were asked. One whose command had rewritten prices and that then failed its health check
  did not count: when the release before it crashed later, the watchdog went one further back, onto data that only the failed one
  understood. Whatever ran since counts now, with what it had declared, and the doctor names a failed release that had declared a
  destructive migration until another one serves.
* **An epoch is not forgotten because a later release said nothing** (R14-235, never in a release). With data at epoch 2, one release without
  `[data]` in between was enough for the watchdog to put code back that reads epoch 1. Nor because the environment was destroyed:
  code that does not read the data that stayed waits for a person there too (R14-239).
* **An app that was removed and put back starts anew** (R14-238), as the guide says. Its "previous release" was one of the app from before
  the removal: for `pctl rollback`, for the button in Bridge, and for the watchdog once the releases since then had failed. Such a
  release is a person's to name now (`--to`), and the history says where the old environment ended.
* **`pctl rollback --dry-run` asks for exactly what the rollback asks for** (R14-236). It looked at the database alone: past a release that
  declared a destructive migration and left the schema as it was it said "unchanged", and the rollback was then refused; past an
  expansion it asked for `--schema-changed-ok`, which nobody needs there. Bridge names the declared migration as the reason too.
* **One visitor's request cannot take an app down** (R14-247). A request that ended the process which served it got no answer, and the proxy sent
  it again for five seconds, to each copy in turn: all copies of an app went down, and everybody got 503. It is given up at once now and
  nobody else notices; measured on two copies with 60 such requests a second. Only a request that no copy took waits for one.
* **An app with copies is not down because another one is** (R14-246). The proxy kept its memory of failed copies for all apps with
  `replicas` together. While one of them was down, requests for the others waited five seconds and got 503. If you run two such apps on one
  server, this alone is a reason to upgrade.
* **A copy that hangs gets no requests** (R14-248), nor does one that was stopped or has just been started, while another one is well. It kept
  its share until Docker had started it again, and every request that went there waited for its whole time.
* **Copies that were lost come back into the traffic** (R14-243). Compose gives the container it makes for a missing one the next number, and
  the proxy looked for the old ones: after the last of them everybody got 502 from an app that was healthy by every account.
* **A firewall that takes Docker's rules out is noticed** (R14-244). `iptables -F`, another firewall, or `systemctl restart nftables` on Debian
  left every app at 502, or no longer kept apart from the others, until somebody happened to start Docker again. The watchdog does that now, within
  a minute and without stopping a container (`host.docker_rules_lost`). And it asks once a minute whether the proxy gets
  through to each app, which no health check does: where a rule of your own is in the way, or the program listens at another port, you are
  told (`app.unreached`), with the rule that is missing ([troubleshooting.md](docs/runbooks/troubleshooting.md#an-app-is-healthy-and-answers-502)).
* **A new release is asked before anybody is sent to it** (R14-278). The front door was switched first and the platform asked afterwards. A release that its
  own health check liked and that had only errors for visitors got all of them until it was refused: 111 of 168 requests failed within 11
  seconds, 362 of 421 within 37 where it hung, and again at its second and third try. Now each of its containers is asked for `health_path`
  from where the proxy stands, before the switch and before a canary gets its share: 1,970 requests in five ways of failing, and none failed. An
  app that says 503 until it is ready is waited for as long as `wait_timeout` lasts. Ghost could never go live for that.
* **An app may end until its database is there** (R14-271). `docker compose up --wait` gives up at the first end of a program, so such an app failed its first deploy
  within two seconds, and its database was stopped with it in the middle of its first setup. MySQL, MariaDB and PostgreSQL never take that up
  again: every later try failed too. Nothing is judged now while a part that the app may need is on its way, and a database that sets itself up
  is not stopped half way. What a deploy waits for has a section in [onboarding.md](docs/onboarding.md).
* **Docker Compose files as they are out there** (R14-261 to R14-267, R14-275, R14-276, R14-281). The files of 55 well-known projects were the measure. 15 could not be
  read before. Now one cannot, which is made of several files, and one asks which of its profiles is meant. Brought in to the end with their real images, these are live: BookStack, WordPress (two
  ways), Drupal, Joomla, MediaWiki, Redmine, Ghost, Listmonk, Miniflux, Mongo Express, DocuSeal, Uptime Kuma, Twenty.
  - Variables are filled in as Compose does, wherever they stand. `pctl import compose FILE --env-file .env`, or a second box in Bridge, takes the values.
  - A secret in a `command` or a health check is read from the encrypted secrets when it runs. It was left out, which left a Redis open, or
    stood in Git as plain text.
  - Each service gets its own secrets, and two may have different ones under one name: `secrets_env = { "web.PASSWORD" = "WEB_PASSWORD", … }`.
    A password that the file has twice stays one, and nothing is made up that only its provider can give.
  - The names by which the parts call each other stay: `container_name`, aliases, `hostname`. Nothing is replaced in web addresses any more.
  - A folder that two services share is one volume. The app's own address is its public one here, not `http://localhost:8080`.
  - An image with an init of its own (linuxserver.io's) starts. A first start may take three minutes, whatever the file's health check expects.
  - What is left out or means something else here is named in the review, each of it. A database without the password that its first start needs, or a file with
    nothing but databases, stops the import with the reason.
  - The official nginx and Apache images, and what is built on them (most front ends), come up (R14-284): the folders of root's that they write in before they
    listen are kept in memory.
  - An image made for root that keeps its data below `/root` (Ollama, Flowise, AFFiNE) reaches it (R14-286).
  - What a service's own health check asks for is what the platform asks before a release gets visitors (R14-288), instead of `/`, which an S3 server and many an API
    answer with an error. MinIO goes live from its own file.
* **An app that is still at work is not stopped** (R14-290). Metabase and others make their tables at the first start, for minutes on a small server, and their health check
  says no until then. The deploy ended in the middle of that, and with half of its tables a Metabase never comes up again. It goes on now until `wait_timeout`, as long as
  the app or its database use a processor; `pctl explain` says so when that was not enough.
* **An app that receives everybody with a sign-in page can be deployed** (R14-289), also when that page says 403 and sends the browser on, as the one of Jenkins does.
* **An app whose `/tmp` is full is told that** (R14-287), and not that the server's disk is. A container has 64 MB there, unless its `compose.yaml` says more.
* **A program at its own limit of memory is told apart from a container at its limit** (R14-291): Java uses a quarter of what its container may have, and Node.js sets
  itself a limit as well. `pctl explain` names the variable that gives it more, and the review of an import says which services run on Java.
* **A name stays in the app** (R14-260). Docker answers for a container's `hostname` in every network it is in. `hostname: pay.example.org` in one app took that name for
  every other app on the same database, and their requests went to a container of the first.
* **What an app may say in `compose.yaml` besides**: `networks: {default: {aliases: […]}}`, `ulimits: {nofile: …}`, `init: false`; variables may have
  lower-case names ([onboarding.md](docs/onboarding.md)).
* **A sign-in is an answer** (R14-273). An app that answers 401 at every address, because it asks for a password of its own, could not be deployed.
* **The cause that is told is the one that ended the deploy** (R14-272, R14-280). `pctl explain` looked for it in the logs of all containers together, and named what the
  database had said in passing. Bridge's launch page had its own way of guessing; it says what `pctl explain` says now.
* **A folder kept in memory can be written** (R14-284). `tmpfs: ["/var/cache/app"]` in an app's own `compose.yaml` had the owner of the image's folder, mostly root, and no app
  runs as root here. It belongs to the user of its service now, unless the line says to whom. An app that runs gets it with its next release or a
  `pctl restart`.
* **The port where an app does listen is named** (R14-285). A release whose health check found nobody at its port was told to "check the port". `pctl explain` and Bridge say now
  at which one the program listens, and what to write where. An app that wants to listen on IPv6, on a server that has none, is told that too.
* **"Waits for approval" says what for** (R14-282), in `pctl import` and `pctl explain` as in the plan and in Bridge.
* **Behind a company's proxy deploys work** (R14-279). With `http_proxy` set in root's shell the platform's own request to 127.0.0.1 left through it, and every deploy by
  hand failed at its last step.
* **Long texts in Bridge** (R14-269, R14-270). A Compose file near 64 KB, or a long one in Persian, was answered with 503. What was typed for an import that failed
  stays in the page until one is committed.
* **An environment without secrets deploys** (R14-268): a clone, or one whose last secret was removed, kept the names of `[defaults] secrets_env` and stopped at the first.
* **What an import leaves behind goes** (R14-283). One that failed or was never committed left its images in this server's registry for ever. They go after 30 days, or at
  once with `pctl image-gc --apply --repository import/APP/SERVICE --grace-days 0`.
* **A very long run of blanks costs no time** (R14-294). A `requirements.txt` with half a megabyte of empty lines, or a Compose file made for it, kept Bridge or
  the builds of all apps busy for up to half an hour.
* **A port that the firewall lets in is called open** (R14-295). `pctl audit` said "blocked by ufw" of a port that is open through a range (`8000:8100/tcp`), a list
  (`80,443/tcp`), a profile (`OpenSSH`) or `ufw default allow incoming`. The first audit after the upgrade may name such a port for the first time. An upgrade is not
  refused any more where SSH is let in through a list.
* **CI delivers to a small server, and never fills one** (R14-298). An upload began only with 10 GB free, whatever the size of the disk: a server
  of 40 GB took no image from three quarters on. An eighth of a disk below 80 GB is enough now, only what is new of the image counts, and so does
  what other uploads have still to send: four that began together could fill the disk of every app.
* **The first start after an upgrade is as short as any other** (R14-301). When the proxy's own file had changed, every app came back and was then away for about
  seven seconds more, until the new proxy was in the apps' networks. It is in them before it starts now. The same for `pctl edge up`.
* **A database is made without Docker Hub** (R14-303) when its image is on the server: `pctl service create` and `pctl service update` asked for it all the same.
* **A Git server with nothing but git and SSH** (R14-305) is read by the address that `git clone` takes: `ssh://git@HOST/srv/git/shop.git`, `git@HOST:shop.git`. The path
  was changed on the way, and the answer was that the repository was not found.
* **A Docker older than 25 is refused before anything changes** (R14-307), at an installation and at an upgrade, with the command that updates it. No app from a template
  or from the launch page could start on one.
* **Your own Docker settings stay** (R14-309). The installer and every upgrade put the platform's file in the place of `/etc/docker/daemon.json`. With `data-root` in it, Docker's data
  on a larger disk, all apps and databases were away after the next upgrade, and going back did not help. What you wrote there is kept now and the platform's settings are added;
  [upgrade.md](docs/upgrade.md#your-own-docker-settings) says which.
  How to move Docker's data to a larger disk is in the [runbook](docs/runbooks/troubleshooting.md#dockers-data-on-a-larger-disk).
* **A server that starts without Docker's disk waits for it** (R14-308). Docker began in an empty directory, and the platform helped it: a push of that time went live on an empty volume, and the
  backup of that night was called complete. Now Docker does not start without the disk that `/etc/fstab` names for it, the doctor says which one is missing, and nothing is deployed on empty data. When the
  disk is back everything goes on by itself. Is it gone for good, `pctl recovery files APP/ENV/VOLUME --put-back` and `pctl recovery images` bring back what the backups have
  ([disaster-recovery.md](docs/runbooks/disaster-recovery.md#dockers-data-is-gone)).
* **A backup without a volume that it should have is incomplete, and says so** (R14-308), and a deploy does not begin with an empty volume in the place of one that somebody removed.
* **A log that is made for it costs no minutes** (R14-310). Eight patterns that look for secrets and causes in what a program prints took four minutes for one megabyte of the right text.
* **A database is up as soon as it answers** (R14-312). Docker looked at it for the first time after ten seconds, and everything that is started after it waited: other databases, then the apps.
  `pctl service start` takes 2.3 s instead of 11.5.
* **A Docker that holds something of yours is not taken over** (R14-314). The installer called such a server ready, and afterwards your containers were stopped and in no list, because Docker works in another
  directory with the platform's settings. Now the check before it names them and nothing is changed; an empty Docker is used as it is, also with its own network up, which had been refused. A removal keeps what was
  there before the platform ([install.md](docs/install.md#a-server-that-has-docker-already)).
* **The system's security updates go on, and the doctor says when they do not** (R14-313). Beside a Docker from Docker's older instructions an installation wrote a second entry for its repository, and apt read none of its
  lists from then on, without a word. The next upgrade takes that entry away. The weekly Docker window no longer says "up to date" when apt could not answer
  ([patching.md](docs/runbooks/patching.md#when-the-systems-own-updates-stop)).
* **The installer does not shut a site of yours unasked** (R14-317). On a server without a firewall it switched `ufw` on with only SSH let in, with `--yes` without naming what that closes, and also when it
  refused the server right after. Now it says first what stands in the way, and names what would not answer from outside any more; with `--yes` it stops there. A port with a rule stays open
  ([install.md](docs/install.md#what-it-does-in-order)).
* **SSH that you keep to one network stays there** (R14-319). On a server whose `ufw` lets SSH in over Tailscale, WireGuard or from a few addresses, `install.sh --yes` added a rule for everybody, and no upgrade went ahead
  without one. A firewall that is on is left as it is now.
* **The check looks at all three ports of the platform** (R14-318): 8080, 7070 (Bridge) and 5000 (the image registry), and names the program that has one. What did not start is said at the end of an installation.
* **An installation waits for the system's own update** (R14-321). A new server often fetches its first updates while somebody installs the platform. The check called the package manager idle at all times, and the
  installation ended at `Could not get lock`. Now it says who has it, and goes on when that one has ended.
* **A server that speaks another language than English can be installed and upgraded** (R14-322). On one set to German, or for a German who came in by SSH, `ufw` says "Status: Aktiv": the installer and every
  upgrade refused the server, and the hourly audit reported that its firewall is off.
* **Apps keep their way out on a hardened server** (R14-325 to R14-327). The usual guides end with `net.ipv4.ip_forward = 0`. Docker undoes that when it starts and the next `sysctl --system` does it again: no app
  reached a payment provider, a mail server or another API any more, while the front door and all checks looked well. With the newer guides' second line, for new networks, that held for each new release and
  after each start of the server. The watchdog and the start of the server switch both on again and say so (`host.forwarding_off`), and the doctor names the file with the line before it does any harm.
  Where SSH hands no port on (`AllowTcpForwarding no`), the installer says how Bridge is reached all the same. A kernel that gives containers no users of their own
  (`user.max_user_namespaces = 0`) is named by the check, the doctor and `pctl explain`: Docker's words for it are those of a full disk.
* **A standby that gets nothing is told** (R14-328). On a server without `rsync` (a small Debian) `pctl standby pair` said "paired", and nothing was ever sent: each run ended with a traceback, and neither the doctor nor
  `pctl standby status` knew of it. Now `pair` names the package, a copy that finds none is a failed copy, and a pair that has sent nothing after five minutes is a finding.
* **Half a dump is not a backup** (R14-331). The Docker guard, through which every dump goes, cut each one after an hour, and when it was started anew (an update of the system does that by itself at night, see below) in the
  middle. Docker's client called that a success: the backup was stored, and said to be good. Now a dump that was cut off is made again, or the backup has failed, and there is no hour any more. Does the backup of one of your
  databases take longer than an hour? After the upgrade make a new one (`pctl service backup NAME`) and try it (`pctl service drill NAME`): the ones from before may end after that hour.
* **A migration goes on when its connection is cut off, and one that was stopped waits for you** (R14-332 to R14-336). A release command works in a container of its own. When Docker or its guard was started anew, or `pctl` was
  killed, the platform itself ended the command in the middle of its work and ran it again; when it was cut off right before its start, the release went live without it; and after Ctrl-C or a power cut it was run
  again by itself, half done as it was, although the guide says that this waits for you. Now it has the rest of its time, and the next deploy waits for its end. Is it stopped part way, by whatever it may be, the
  release is held and `pctl status` names the two answers. The same for scheduled jobs: none is ended by a lost connection, and the next run does not start beside one that works
  ([jobs.md](docs/jobs.md#release-command)).
* **A migration from Git has all of its `timeout`** (R14-338). Up to an hour is allowed, but the unit that deploys what Git says ended after half an hour and stopped it in the middle. The copy of a large database for a new
  environment never got further than that either. Whatever takes long asks for its time first now, and who waits for a deploy is no longer called failed.
* **So has every build of a long queue** (R14-339). The unit that builds images had four hours for the whole queue, and cut off the build that it was at.
* **A server that has no time does not take its apps down as well** (R14-341). When the provider gives a server's processors to other machines for some minutes, one program takes all of them, or the disk answers after
  seconds, no health check ends in its time. The watchdog started every app again for that, one after the other: apps that still answered everybody were away for 20 to 50 seconds each. It measures the server first now, starts
  nothing again that only waits, and says what is short and who takes it ([rollback.md](docs/rollback.md#when-the-server-itself-is-short-of-time)). An app that hangs on a well server is started again as before.
* **The start of such a server is no row of failed deploys** (R14-342). After a restart of the provider's machine every app came back within a minute, and each was called "Deploy failed", because no health check ended in
  time. What runs has come up now. What really did not is told as "An app did not start with this server", and so is a database, of which no message said a word before.
* **Log lines that are missing are said** (R14-343). All containers write into one journal, and it takes only so many lines of them together: beside an app in debug mode another one kept every fifth of its lines, and
  `pctl logs` and Bridge showed them as if nothing was missing. They say so between the lines now, and the doctor names who writes most, and says when the logs reach back a few hours only
  ([what to do](docs/runbooks/troubleshooting.md#log-lines-are-missing)).
* **A repository with large files can be added** (R14-345). The look at it before an app is added fetched every file whole, one after the other, and a site with some hundred photos ended in "internal error" after a minute.
* **A build has every file of the commit** (R14-344), also what `export-ignore` keeps out of a release's archive: up to 0.26 the tests of a check stage or the Dockerfile itself could be missing. What a commit does not have, the
  folder of a Git submodule and the contents of files in Git LFS, is named in the build's log, with a build that fails and before an app is added ([what to do](docs/autodeploy.md#builds-on-this-server)).
* **Projects without a Dockerfile are built, and start** (R14-346 to R14-354). Of 16 ordinary Node.js projects 5 came up before, and 16 do now: with Prisma, husky, patches and workspaces, with the lockfile of an
  older pnpm, and whatever their start command calls. So do Go and Rust apps with templates, Streamlit and Gradio, Python projects with `psycopg2`, `mysqlclient` or pins of two years ago, and apps that a function makes. A
  package.json beside Django, Flask, Go or Rust is taken for what it is there, the tool for the styles, and its build runs too. Laravel, Rails, Java, .NET, Hugo and Jekyll are told that they need a Dockerfile, instead of going live as a part of
  themselves ([recipes.md](docs/recipes.md)). **Is a site of files with a `.php` in it live on your server?** Its source could be read by anybody: the next build answers 404 for it.
* **The database's own migrations run** (R14-356). The page of the launch said so, and nothing did it. It proposes the command of the project's tool now (Prisma, Drizzle, Knex, Sequelize, TypeORM, Django, Flask-Migrate, Alembic, or a
  script of yours), which runs before each release, and a database of this server is chosen on the same page: nobody has to know its address ([onboarding.md](docs/onboarding.md#an-app-with-a-database)). Apps that are live already
  stay as they are: add `[release]` to their `paas.toml` ([jobs.md](docs/jobs.md#release-command)), and their image is built again with the tool in it.
* **A database of this server works with SQLAlchemy** (R14-361): the address of a new binding begins with `postgresql://`. An app that is live keeps the old spelling until its binding says `scheme = "postgresql"`
  ([services.md](docs/services.md)).
* **A whole backup is not called half** (R14-367) for a file that an app makes anew at every write, such as the journal of a busy SQLite database.
* **A question in the moment of a push is answered** (R14-365). It waits until the files are written.
* **An app that was removed can be launched again** (R14-363, R14-364): it starts, whatever became of the one that had its name, and where its database was made again too, its migrations run.
* **A build that fails says why** (R14-357), in one sentence with the next step, in Bridge and in the message, for the reasons that real projects had.
* **The look at a large repository finds its app** (R14-355), also behind thousands of files of documentation, and reads its lockfile, however large it is.
* **An imported command may begin with `NAME=value`** (R14-358): it runs in a shell then, as it did where it comes from.
* **An update of the system cuts nothing off** (R14-330). Ubuntu Server starts every service anew whose library was replaced, at once and in the middle of its work: requests to all apps ended with an error, and backups, jobs and
  deploys were cut off. The platform's services are left out of that and take the new library in a quiet moment ([patching.md](docs/runbooks/patching.md#what-an-update-of-libc-or-openssl-does-here)).
* **`pctl` means this server's Docker** (R14-329). In a shell with a `DOCKER_HOST` (a rootless Docker, a remote one) `pctl deploy` started the release there and said "deployed", while your visitors stayed on the one before.
* **Stay on Ubuntu 24.04** (R14-337). It offers 26.04 at every login now (`do-release-upgrade`), and the platform is not tried there: its own next upgrade would be refused. The guide says it
  ([install.md](docs/install.md#supported-systems)), and the doctor when somebody took it all the same.
* **Ubuntu's own Docker Compose, and older ones** (R14-370, R14-371). With Compose 2 a file with `env_file`, or with a memory limit from a variable, could not be imported. And with one before 2.35 the
  installation passed and no app could be deployed: the check says so now, and what to install.
* **An account that may use `sudo` and is not in the group `sudo`** (R14-366), as on Google Cloud: the installation ended half way. It goes on, and says
  how the account gets its role: `sudo usermod -aG paas-admin NAME`.
* **A Debian without `sudo`, and root after `su`** (R14-323, R14-324). Debian's installer leaves `sudo` out where root has a password: the installation ended half way at "sudoers file invalid". It adds the package now. After
  `su`, which leaves the sbin directories out of root's PATH, the check called the settings of SSH broken. Every script and command brings its own PATH, language and umask now.
* **An upgrade right after a restart of Docker leaves the proxy running** (R14-320). It made the proxy anew in the first ten seconds, and every app was away for half a second.
* **What you have set for logs and updates stays** (R14-315): the sizes of the audit log, how long the journal is kept, whether the server may start again by itself.
* **1 GB is a size** (R14-277). Bridge offers it for an app and a database, and the check behind the form refused it.
* **Sharing a database is not sharing a network** (R14-256). Every container of every app that uses a data service is in that service's Docker network, and
  there it reached all the others on every port, past the proxy: an app that only its owner may open, a cache without a password, production from its
  staging. A fence in the kernel lets each app through to the service and to its own containers. It is there before Docker starts, and `pctl audit` says
  when it is not ([services.md](docs/services.md#model)).
* **`http://web:8080` is the app's own `web`** (R14-257). In an environment with `egress = "none"` whose name comes after `paas-svc-` in the alphabet, Docker looked
  into the network of its data service first, and the `web` of another app there answered: production's, for the staging beside it. Such a release is
  started again once by the watchdog after the upgrade, where that was so.
* **A data service gets its address back** (R14-258). While its engine was stopped or being updated, a container that was started could be given its address, once
  eight others were in the network; the engine never came up again then ("Address already in use") until somebody found out who had it. Whoever has
  it gets another one now, and new services keep their addresses out of what Docker gives away.
* **An app may say itself what `/tmp` is** (R14-253). Its `tmpfs: /tmp`, which goes with a read-only root in most Compose files, or a volume there
  stood beside the platform's own, and Compose refuses two mounts in one place: such an app could not be deployed, and the reason given was
  "unclassified failure". Now its own holds (64 MB when it names no size). One that asked for more, as the ready-made Gitea does with 256 MB,
  had got 64. Where Compose refuses a project for another reason, its own words are the reason that is shown.
* **An app may have a part that does one thing and ends** (R14-255), such as a `migrate` that the web waits for (`depends_on` with `condition:
  service_completed_successfully`), as many Compose files have. It was started again whenever it ended, so the web never started: such an app could
  not be deployed, and nothing said why. It runs before the web at each start of the app now, is not missed when it has ended and sets no memory
  aside, and the import says which parts those are ([onboarding.md](docs/onboarding.md#a-part-that-does-one-thing-and-ends)).
* **One lost copy no longer takes the others down** (R14-254). After an upgrade that gives containers another setting, the watchdog made the copies
  and parts anew that still ran, all of them at once, when it had to bring back one.
* **An app that listens for itself only is told so** (R14-251). It is the commonest mistake of a new app: healthy inside its container, and nobody
  outside gets through. The deploy asked for almost two minutes, during which no other app could be deployed, and ended in "status=0" and
  "unclassified failure". It ends after some twenty seconds now, and `pctl explain` says at which address the program listens and what to
  change. What this server itself could not prepare (a binding to a service that is not there, a secret without its file) is told in its own words too.
* **Visitors who got no answer count** (R14-245). The proxy's own 502 named no release, so neither the figures of a release nor the comparison
  of a canary saw it. It carries `X-Paas-Unreached` now.
* **No 502 for a form sent after a pause** (R14-249). The proxy kept an idle connection longer than most apps do, and a POST that
  went out in the moment the app closed it was lost.
* **A database that was put back is not a changed one** (R14-240). PostgreSQL writes some rules in another way after a restore, `CHECK (state IN
  ('new', 'paid'))` for one, and every way back to a release from before the restore was then refused as "schema changed".
* **A restore says whose schema is older now** (R14-241), and what helps: the release command once more, `pctl restart` for an app that
  migrates when it starts, or a rollback. The doctor goes on saying it until the two agree. Never in a release.
* **The Storage of a Supabase plane has the memory it needs** (R14-250). Forty visitors with a file of 4 MB each were enough to have it killed.
  It has 256 MB, which come out of the plane's `memory`; a plane that exists gets them at its next start, and one that is too small
  for that goes on with what it had.
* **The comparison of two releases names everything** (R14-233). `pctl diff`, `pctl rollback --dry-run` and Bridge called two releases
  "identical" that differed in a variable, replicas, a job, a binding, the port or whether the app is private. The preview of a rollback says
  too what stays as it is, and what would refuse it now.
* **A canary may bring a new public name** (R14-225). Where `strategy = "canary"`, a release whose first name was new failed at every try
  ("failed at proxy-verify"): the edge was asked for the canary under a name that nothing answers on before the promotion.
* **The first look after an upgrade is the new release's own** (R14-227). What the doctor and Bridge measure is remembered for one to ten
  minutes, and the new release read what the old one had left, in that one's words and by its rules. Each release has its own now.
* **`pctl status` knows what a person has just done** (R14-228). For up to a minute after `pctl resume` it still said "held" and to type
  `pctl resume`; of a release whose canary a person had just started it said that it had failed.
* **And what Git asks for by now** (R14-234). After a rollback it named the release that was left, also when the commit had been taken back
  or a later one had failed.
* **The newest backup is the newest one** (R14-212). restic writes a snapshot's time with the offset of the server it ran on. Bridge
  and `pctl backup status` showed it hours wrong on a server that does not run on UTC, and where two servers in different time zones had
  written into one repository, the restore test could take an older snapshot for the last.

* **An app that serves is not "desired but not deployed"** (R14-204). The doctor, the status page and Bridge read the differences from
  Git every few minutes. A reading made while a deploy was going on was still shown when it had ended, with a step to take.

* **`host/ssh-access.sh confirm` sees the key login it waits for** (R14-141). On a server with a busy SSH log it said that there
  was none, and password login came back by itself. The same mistake in the installer's check overlooked, one time in ten, that
  another network already uses the platform's address range.

* **After a removal and a new installation the ways in are not forgotten** (R14-143). `host/uninstall.sh` keeps your data and closes
  direct HTTPS and the tunnel. Installed again, every app ran, and no visitor reached one: the installer said that nothing is
  deployed yet, and the doctor was content. The installer lists what starts everything again now, and a way in that has its
  settings here and is off is a finding.

* **A complete removal is complete** (R14-144). `host/uninstall.sh --purge-data` ended in the middle where `/var/lib/docker` is a disk
  of its own, and said nothing of what was left. Such a directory is emptied now, whatever cannot be deleted is named, a second run
  is no error, the proxy's and the tunnel's programs go too, and a backup repository you put elsewhere is named as what stays.

* **No alert for a data service that is back** (R14-145). The hourly check read an answer up to two minutes old. It asks again before it
  reports one as missing.

* **The warm standby works on installed servers** (R14-146 to R14-149). It had only ever run in a test, as one user on one machine.
  Set up by the documentation, its databases never followed, and nothing said so. A server that had been replaced went on
  serving beside the new one, because it could not write down that it was fenced. Now a standby follows within two
  minutes, names what does not and why, fetches the images ahead, and takes a server over whole: the granted directories, the
  volumes with their owners, the automation. The replaced server stops itself, its backups and jobs too, and
  [standby.md](docs/standby.md#after-a-takeover) says how it becomes the next standby. After five silent minutes of the
  primary you get a message, and both doctors and Bridge know of the pair. Two takeovers between two installed servers, there
  and back: the second took 65 seconds for six apps. It has not been tried between two separate machines. **If you have a
  standby, run `pctl standby status` on it after the upgrade.**

* **An app whose commit was refused is no longer called "unknown"** (R14-152). The first push of an app without a signature:
  `pctl deploy` answered "unknown app", `autodeploy run` "no [autodeploy] table in Git", and why the commit was not taken stood
  in the doctor only. Each now names the commit that was read, the one Git has, and why that one is not taken.
* **`pctl deploy` waits for the first image too** (R14-153). For an app that this server or CI still has to build it pulled the
  placeholder, recorded a failed release and alerted the owner. It says now that there is no image yet, and what builds it.
* **A build that cannot start is told** (R14-154). Where the server builds images itself and could not, because the setup of
  the builder failed or there was no memory or disk for a build, every push read "queued" for as long as that took, and nothing
  else said a word. `pctl autodeploy status` and Bridge give the reason now, and after a quarter of an hour the doctor does,
  and with it the alert. A failed setup is tried again every ten minutes, not every minute.
* **The databases go on being copied to the standby while a large volume is on its way** (R14-155). One copy ran after another, so
  the first copy of a large volume, or a large file in it that had changed, kept every write of the databases on the primary
  for hours, where the documentation says about two minutes. A copy that takes too long no longer ends the others, and a
  standby that is away is one event, not one a minute.
* **On Debian 12 the doctor names the real cause of a tunnel that is down** (R14-160). Its `journalctl` gives the first 60 lines of the last
  quarter of an hour where Ubuntu's gives the last 60: a token that is no longer valid was shown as "ICMP proxy feature is disabled".
* **Upgrading a pair of servers** (R14-161): the standby first. One that runs an older release than its primary says so, in its status, its
  doctor and the plan of a takeover, which would read with the older release what the newer one wrote.
* **A server that got another address is told so** (R14-159). Its standby takes its key from the old one only. The doctor said "it may have
  taken over" and to stop the apps, the only ones that served. Now it names both addresses and prints the command for the standby. A standby
  that cannot be reached is no longer to be "shipped to again": see that it runs, or pair with its new address.
* **One app's slow registry no longer holds the others up** (R14-158). A deploy fetched its images with the platform's one lock in its
  hand. Measured with a registry that stalls in the middle of a layer: a change of another app was live after 4 minutes 27 seconds,
  a rollback and the healing waited as long. Now they are fetched before anything of the deploy begins, the lock is free, and the
  others are looked after every minute: 55 seconds, and 6 for the rollback. An image may take 15 minutes instead of 5, and when it
  does not come the message names it instead of a command line.
* **Nor does an app that is rehearsed before each deploy** (R14-162, `before_deploy = true`). Its data was copied and three instances
  started with that same lock in hand. It ends after fifteen minutes now, says so, and the deploy goes on by the other rules.
* **A server that is installed and not set up yet is told so** (R14-163). `pctl doctor` said that its background jobs were stopped by
  hand and to start their timers; `pctl reconcile` asked GitHub for the repository that the settings file only has as an example, and
  ended with ssh's words; the briefing could not read the disk. All of them name `pctl guide` now, the one next step.
* **A new release reaches the standby with the next minute's copy** (R14-156), its image first. It took up to a quarter of an hour,
  the writes of its databases two minutes: a takeover in between served the new data with the code before the last migration.
* **A registry that hangs holds no takeover up** (R14-157), nor a restore, nor the databases that follow on a standby: an image that
  does not arrive in its time is named, that registry is not asked again for the next one, and the rest goes on.
* **After a start of the server the proxy is there at once** (R14-151). It failed at its first try, because the directory it needs was
  made only after Docker had started, and every app waited for the next one.

* **What was refused or does not verify ends with exit status 1** (R14-131): `pctl vault connect` and `integrations connect` with
  a token the provider does not accept, `integrations check`, `vault check` and `ingress --check`. They printed the reason and
  ended with 0, so a script went on. A file name mistyped on the command line is one sentence now, not a traceback.

* **A slip of the hand is answered as one** (R14-127). `pctl resume shop prodution` said "nothing was held back",
  `pctl plan` "no app in the state repository", and `pctl destroy` "destroyed", as if the environment were there. Every command and
  every AI tool names the environments there are now, a missing word is answered with the command's form, and Ctrl-C or
  an unanswered question ends without a traceback. Also said only when it is so: an integration was disconnected, a
  session was ended, an app is deployed from Git by itself.

* **A new signing key leaves Bridge its keys** (R14-128). After `pctl setup --apply --move-signer`, Bridge could not reach any
  key in `/etc/paas/keys` (deploy keys, the tunnel, integrations, accounts) until the next upgrade or
  `sudo pctl broker-access apply`. **If you moved the signer and the doctor says that Bridge cannot reach its files, run that
  command.**

* **At a terminal, words instead of JSON** (R14-126): `pctl plan`, `releases`, `drift`, `audit`, `validate`, `capacity`, `automation`,
  `backup status` and `jobs history`. A pipe, a file and `--json` get exactly what they got, and `--json` may stand behind the
  command. `pctl events` names the device, the job, the person and the setting an event is about, and who did it;
  `--since` there is an answer, not ignored.

* **Answers after an unusual end** (R14-119). `pctl explain` says why a canary was taken back and what to do after a release command
  that was cut off (it said "unclassified failure"), `pctl plan` names an app whose file cannot be read and a release that
  waits for approval, `pctl status` drops what a deploy by hand has overtaken, and `pctl approve` takes the short id that
  `pctl status` prints.

* **[A directory of this server inside an app](docs/host-directories.md) has a page**, and one that the app's own user cannot
  write to is named by the deploy and the doctor, with the command that mends it (R14-115).

* **After `pctl access web unlock` used codes stay used** (R14-113), and the doctor no longer says that Bridge cannot reach the file
  it was written to.

* **A single sign-on provider that hangs stops nobody else** (R14-111). It was asked under the lock every sign-in takes: while it
  said nothing, passkeys and passwords waited too, and twenty tries closed web sign-in for an hour. It is asked outside that
  lock now, the page says what else works, and only a wrong answer counts as a failed sign-in. An answer that is opened a
  second time says so, and no longer speaks of a passkey.

* **Upgrades, faults and a lost server are proven on Debian 12 too.** The release gate made these on Ubuntu 24.04 only: the upgrade
  under load, killed half way, with the power cut, and back again; Docker, containerd and the proxy restarted under traffic;
  the reboot; and a server that is lost and comes back from its recovery kit and its backups. It makes them on both systems
  now.

* **Dialogs that hold a form are dialogs for screen readers.** Four of them said both things at once, which some readers
  resolve as "form" and then do not say that the page behind is out of reach.

### Cheaper

What the platform takes while nothing happens, as a share of one CPU core, measured on the same machine (`tools/bench/routine.py`):

| | 0.26.0 | 0.27.0 |
| --- | --- | --- |
| one app | 5.1 % | 2.3 % |
| 26 environments | about 20 % | 3.8 % |

CPU seconds of one run with 24 to 26 environments:

| | 0.26.0 | 0.27.0 |
| --- | --- | --- |
| `reconcile` with nothing to do | 3.52 | 0.38 |
| the watchdog's pass | 3.67 | 0.44 |
| metrics | 1.66 | 0.41 |
| audit | 2.42 | 0.79 |

* **What Compose made of an app's `compose.yaml` is kept** until that file or Compose itself changes (`composecache.py`; below
  `/run`, root's alone, gone with a restart). Before, every reconcile started Compose once for each environment.
* **The platform asks Docker over its socket instead of with a process for each question** (`engineapi.py`), through the
  Docker guard like everything else. Only questions, and only the forms whose answer is known to be the same as the
  command's (compared on a real engine); whatever else comes back, the command is asked.
* **The watchdog, the routes and the status ask one question for all environments** (`fleet.py`). A test holds the
  number of questions for 20 environments to that for 3.
* Which tree a path is in is asked about ten times cheaper, and a path with two slashes at its front is the same path.
* **The release gate has a CPU budget** beside the one for memory (`release/routine-budget.json`): a timer's command that
  got more expensive, or a new timer that nobody gave a limit, fails it.
* **The release gate attacks the platform from inside.** Every root unit of the installed server runs for real beside
  configuration files, programs and Python modules that the platform's other users have planted wherever they can write,
  and the installer runs over links they have set in its way. None of it may be used, and none of root's files may change
  (`tests/realistic/hostile_units_e2e.py`, `hostile_install_e2e.py`; B-ENV, B-INSTALL).
* **A deploy, the start of a command, the Docker guard and a point-in-time restore have a limit in the gate too**, and every
  figure is held to the last release's evidence: more than 15 % worse fails, also where the limit would still allow it.
  A deploy is timed until the new version answers. Up to 0.26 the tool looked for it only when the old one was gone, about 1.5 s
  later; the comparison with an older release still uses that moment.

### How a release is made

* **Main takes only a commit whose checks passed** (REL-PROTECTED). The commit runs the `tests` and `codeql` workflows on
  `candidate/VERSION` first; `tools/release/rulesets.py passed` says which check did not pass, and `publish.sh` refuses
  a repository whose ruleset does not ask for them. The owner applies the ruleset once (docs/governance.md).

### For whoever reads the code

* About 500 notes of reviews (`R7-2`, `review L3`) are gone from comments: the sentence beside them says why the code is as
  it is, and the numbers are in the register and in Git. No statement changed: the parsed code is the same before and after.
* Tests that were named after a review have the name of their subject. `host/migrate-id.sh`, for installations from before
  0.13 under another name, is gone; `v0.25.0` still has it (docs/upgrade.md).
* A deploy is a transaction of named steps in a module of its own (`rollout.py`), where it was one function of 292 lines.
  The Compose import (342 lines), a takeover (255), the doctor's judgement, the onboarding proposal and the command
  line (1,424) are cut the same way. Each was compared with the function it replaces: 15,000 random Compose files,
  6,000 random states for the doctor, 26,000 for the proposal, every command's help, and the deploy model's crash at
  every effect; no difference.
* The largest circle of modules that import one another is 6 (0.25: 24, 0.26: 12). The longest function has a limit in a
  test, which is only ever lowered.
* `pctl.py` is 2,100 lines (0.24.0: 7,735, 0.26.0: 6,783). Its 17 subjects are modules: an app's files and the policy (`manifest`),
  a release and its secrets (`releasespec`, `storedrelease`, `appsecrets`), what happens to it (`transitions`), the proxy
  (`routing`), the server's start and the watchdog's pass (`hostboot`, `healing`), and what is read (`overview`, `readmodels`,
  `exposure`, `backupstate`, `hostfacts`, `signers`), and four small ones. A tool moved them and compared every function's
  parsed code with what it was. No module is over 2,500 lines.
* A deliberate error whose area names no tests is refused by the mutation runner instead of being counted as missed.
* **The unit suite leaves the server it runs on alone, and says which test does not** (R14-200). Run as root on an installed
  server, 49 tests changed something of it: one ended the pairing of a primary with its standby, one gave the image
  intake a list of apps that do not exist, one removed the container of a build in progress. The runner now sees every file
  of the platform that a test writes or removes and every unit or container it touches, and fails by name.
* The gate's upgrade on Debian 12 brings git first, as docs/install.md now says for a checkout of your own: Debian's cloud image
  has none, and all 33 steps failed on that one word (R14-203). Steps without an installation to work on are not run and say so.
* What an AI client sees is a module of its own (`mcptools.py`), and a test speaks to `pctl mcp` as a client does: every
  tool has to answer. A second one reads all modules for a name that a function reads before it has given it a value.

## 0.26.0

A first-principles reassessment of the released 0.25.0 found 89 things that were wrong, missing or said too well
(docs/threat-model.md, "Review #14"; docs/register.md). This release closes them, each reproduced on a real engine or an
unmodified tree first. Most had one thing in common: a second step (after a rollback, a rejected image, a failed dump, a
cut-off upgrade, a lost server) that did not know what the first one had decided, or that showed "not known" as "fine".

### Before you upgrade: what behaves differently

- **Your rollback holds until you end it.** Reconcile no longer deploys the release you rolled back from. The next
  change in Git deploys as usual; `pctl resume APP ENV` (or picking it under Releases in Bridge) deploys that same one.
  A script that ran `pctl rollback` twice to go there and back names the release now: `pctl rollback APP ENV --to R`.
- **Apps whose data the platform cannot read wait for you.** SQLite or files in a volume, an external database, a
  release command with no declared migration: after a crash loop the watchdog no longer goes back by itself, it holds
  and tells you. To let it, declare what a release does to its data (`[data]`, or `[migration] kind = "none"`), or set
  `recovery = "availability"` for the environment (docs/rollback.md). The doctor names the environments this is about.
- **A backup run with a part missing fails.** `pctl backup run` exits 1, `paas-backup.service` fails and the doctor
  says which part. If a database has not been dumping for a while, you will hear about it on the first night.
- **Your recovery kit does not count until you confirm it.** Make a new one after the upgrade (`pctl recovery-kit`), put
  it away from this server, and type the code that is inside it (`--confirm CODE`). Without it readiness is not full.
- **Backups are bigger the first night and are thinned from then on.** Images, stored releases, the ledger and the state
  repository are in them now, and database dumps are stored uncompressed so that restic can share what did not change.
  Kept: 8 days, 5 weeks, 12 months (`backup_keep_*` in platform.toml; 0 days keeps everything).
- **Once a week a backup is restored and compared** (`paas-proof.timer`), beside everything and with its own limits.
- **A standby that took over fences the old primary** by its answer to the next heartbeat, whether a lease is set or
  not; `pctl standby unfence` asks the standby, or takes `--standby-is-gone --confirm STANDBY-IS-GONE`.
- **Copy the new `ship.py` into the repositories that deploy through GitHub Actions** (`templates/github/ship.py` to
  `.github/deploy/ship.py`). With it GitHub's signature covers the image itself, and nobody between the job and root can
  put another in its place. The old file keeps working; the doctor names the apps that still have it.
- **The program lies in a directory of its own for each release** (`/usr/local/lib/<id>/releases/`, `current`). A script
  that ran a file from `/usr/local/lib/<id>/` takes it from `current/pctl/`.
- **`pctl reconcile` exits 1 only for what is new.** What failed in the pass before is `standing`, what waits on purpose is
  `waiting`; both stay in the doctor's list. A typed `sudo pctl reconcile` uses the server's deploy key, as the timer does.
- **`pctl destroy` and `host/uninstall.sh` want a `--yes` where nobody is there to ask**, and `--purge-data` wants
  `--confirm HOSTNAME`.

### New

* **A lost server comes back with one command.** `pctl recovery restore` on a fresh machine takes the kit and the
  backup repository and puts back keys, state, services with their logins and contents, volumes, images and apps, checks
  every database against what was recorded, and says what is not whole; cut off, it goes on where it was. `pctl recovery
  list` shows what can be restored, `prove` tries it beside everything. docs/runbooks/disaster-recovery.md.
* **One service comes back with one command**, from the newest dump, a moment, a snapshot or the volume it kept: `pctl
  service restore NAME`. Up to 0.25 there was no way but by hand, and none for Valkey.
* **Engine updates.** `pctl service update NAME` moves PostgreSQL, Valkey and pooler to this release's builds, with a dump
  before, a check after and a way back; the doctor says when one is due. docs/services.md.
* **Data epochs.** A release can say which version of its data it writes and which it reads (`[data] writes = 2, reads =
  "1..2"`); no older code goes back on data it does not read, by anybody's hand, and a canary does not write beside a
  release that would misread it. docs/rollback.md.
* **The way back can be tried on a copy.** `pctl rehearse APP ENV` copies the data, lets the next release work on it, puts the
  release that serves back on the same copy and compares what it answers with what it answers today. One that no longer
  works holds every later way back until a person says otherwise; with `[rehearsal] before_deploy = true` each deploy
  tries it first. Volumes with SQLite, PostgreSQL and Valkey; no way out of its network. docs/rollback.md, "Rehearsal".
* **Upgrades that come through a power cut**, and go back in one command without a network (`install.sh --rollback`,
  `--repair`). A journal and a unit finish or undo an upgrade nobody watches; each release keeps its own tools; an
  older release, or one that does not know the state on disk, is refused by name. The doctor and Bridge say when a newer
  release is out (`release_check`; nothing about the server is sent). docs/upgrade.md.
* **`pctl explain`, `status`, the doctor and Bridge give one account of an environment**: what serves, what Git asks for,
  why they differ, and what happens next without anybody. An app that never served is in the list ("Not live"), with its
  own last words; `pctl logs --release` has the rest of them. The doctor answers with Docker down.
* **A server without a domain can be tried in one command.** `install.sh --trial` makes a name of its address, installs with
  desired state on the server, automation and direct HTTPS, and serves a first app; `pctl setup --domain example.com`
  moves the platform and every app to your own domain in one commit. docs/install.md, "Try it first".
* **Build caches have a limit together** (`pctl build cache`), and no build starts on a disk that is nearly full.
* **Settings that do nothing are named** by `pctl validate`, `pctl plan` and the doctor, with the nearest one there is.
* `pctl help VERB`, `pctl release-step APP ENV rerun` in either order, `--after-restore`, `pctl data`.

### Fixed

* **One decision about what Git asks for (`pctl/decide.py`, `holds.py`).**
  * A person's rollback was undone by the next reconcile within a minute, or by the watchdog.
  * The order of `[autodeploy] envs` counts for reconcile too: an image staging rejected does not reach production.
  * A failed release is tried again by itself, twice, where a try costs nothing (nothing changed the data, the old release
    keeps serving); a fault of the network or the edge, or a full disk, never
    counts against the release: with room again it is deployed by itself.
  * "Rolled back automatically" is said after the rollback, not before.
* **Nothing is removed on a file that cannot be read.** One bad line in paas.toml removed all of an app's live previews
  with their data; an unreadable app counted as gone. The preview limit no longer removes live previews.
* **"Not compared" is never "unchanged".** Every way back asks one rule, which counts what an app can write to and the
  platform does not read.
* **An environment that ends leaves nothing that speaks for the next one.** Destroyed and put back with the same files, an
  app stayed out because of an old failure or a canary's old record; a pull request that was opened again came back on an
  empty database, because its migrations counted as done. What of its data could not be deleted is named, and tried again.
  A removal that was cut off was never gone on with, and every environment that ended kept a network: a server has 256,
  and then nothing can be deployed on it. The first reconcile after the upgrade takes away what earlier versions left.
* **A backup is whole or it says what is missing (`pctl/backuprun.py`).** Every part is tried and judged by itself. SQLite
  files are copied by SQLite, not while they change. A Valkey dump no longer kills the engine; the engine's own database
  (`postgres`) and extensions are in; a dump that breaks off leaves no snapshot; one lock does not fail the night.
* **Point-in-time recovery archives what was written.** An idle database archived about 22 GiB a day; segments are
  compressed, pruned with their base, and a hole is named with the times that can be reached.
* **A restore of a data service that was cut off after its data was back is ended by the same command.** It said the
  volume was there already, and the apps' release commands stayed marked as done; the doctor names it until it has ended.
* **A new environment starts on a whole copy of another one's data, or not at all.** A first deploy that was cut off while it
  copied (`seed = "production"`) left half of the files or an empty database, and the next one took that for the
  environment's own data. A copy is made again until it is whole now, and counts once it is on the disk: until now a power
  cut a moment later left files that were there and empty, after a restore of a server too.
* **A data service that was cut off in the middle ends.** A killed `pctl service create` blocked its name for good; a killed
  drill, import or point-in-time restore left an engine running on a full copy of the data. The same command goes on, or
  the next reconcile takes it away (`pctl/making.py`).
* **A database that should run is started again.** Cut off while its container was made anew (an update, point-in-time
  recovery switched on), it stayed down until somebody looked. The watchdog starts it, three times an hour at most.
* **A database whose volume was lost is not started on an empty one.** Docker makes a volume that is missing; the engine
  never came up on it, the doctor said to start it again, and the restore refused because the volume was there. The start
  and the doctor name the restore now, and it works.
* **A Supabase plane's backup has what your project added to Supabase's own schemas.** The dump follows Supabase's CLI,
  which leaves the definitions of `auth` and `storage` out: the policies that say who may read which file, and the trigger
  that makes a new user's profile. The drill compared the rest and said "identical"; after a restore or an import every
  private file was refused and new users had no profile. They are carried and compared now, with event triggers, grants and
  the settings of the API's roles. **If you imported a hosted project with an earlier version, compare its policies and
  triggers on `storage` and `auth` with the original once.** docs/services.md, "Backups".
* **A sound backup is not called different.** PostgreSQL writes some expressions in another way after a dump and a restore:
  a `CHECK (status IN (...))` on a varchar column was enough for a drill that failed each time.
* **Edge Functions come back with their plane**, and one that asks for a token is no longer reported as "not started" after
  each deploy. An import works before the server's first backup, and on the first night of a month.
* **A database put back to an earlier moment does not skip its migrations.** The ledger marks what ran after that moment,
  and the next deploy asks.
* **Warm standby**: a standby that had not taken over could stop a healthy primary; a promotion with the primary alive now
  needs its lease run out or a fence that was checked. A volume it cannot take, or a disk that is full, is said.
* **The state repository**: a changed `repo_url` is followed when the history goes on, locks a killed git left are cleared,
  a checkout that a full disk cut off is finished before anything is deployed from it, and a refused commit is named once,
  with the way out.
* **A power cut no longer damages the state repository.** Git answers a push before what it wrote is on the disk; a server
  that lost its power within about ten seconds of one had empty objects in it afterwards, and deployed nothing from then
  on. Git waits for the disk here now, a damaged working copy is made again by itself, and a damaged repository is named
  with the way back (docs/runbooks/troubleshooting.md). The clone root works from shared its files with that repository until
  0.25, so what emptied one emptied both; they are its own now.
* **Bridge reads the records root decides by and no longer writes them.** What serves, what a person left or approved, which
  releases failed: until 0.25 the console's broker, a web-facing process, could write every one of those files. It writes
  only its own directories in the state tree now, an approval in Bridge is a root action like a rollback, and
  `pctl broker-access check` names whatever it could still write. docs/architecture.md, "What the broker does not run".
* **With Docker down Bridge says that it does not know what runs.** It said "nothing running" for every app, which may all
  be serving, beside the one finding that was true.
* Bridge offered a way back to a release that had only been a canary; root refused it.
* **A release that waits for approval can be approved in Bridge, whatever it came from.** Only an app with a repository of
  its own had the button; "Review" led everybody else to a page with nothing to press, and the reasons were never shown.
* The Situation page named a change that came before a failure as its "most likely cause". Nearness is all it knows; it
  says which change to look at first.
* What only root can see (an upgrade that did not finish, data a way back left ahead) is in Bridge's list of findings too.
  Until now `sudo pctl doctor` said it and Bridge showed a healthy server.
* **A rollback that failed says what is true.** It promised to be tried again by itself, which nothing does, and a second try
  went, without a word, to the release before the one that had failed through no fault of its own.
* **A lost connection to Docker.** On a busy server the guard in front of Docker could end a connection that had nothing to
  do with the one it was closing; a deploy or a rollback then failed on `EOF`.
* **Direct HTTPS is on when it answers.** `pctl ingress --apply` said so for a proxy that had already ended; `--check` trusts
  the server's own authority where that is the one configured, and asks for all names at the same time.
* **Scheduled jobs** make up the last slot an outage took (once), go by the right hour after the clock was put back, and a
  job that never ran is no longer "ok".
* **An upgrade that was cut off can be run again**, also when `pctl` no longer starts. The preflight, the copy of
  /etc/paas and the check of its free space come before the first change. One that was killed on its very last steps no
  longer leaves the timers (watchdog, backups, jobs) off until the next boot.
* **The uninstaller** ran `docker compose down` on every Compose project of the server. It removes what carries the
  platform's labels, shows it first (`--dry-run`), and an installation on kept data starts its services and apps again; it
  asks for 5 GB of free disk, not 20, because what fills the disk is what comes back.
* **One app's broken paas.toml stops that app only.** A table written twice, a byte that is not UTF-8 or a value of the wrong
  kind (`env = 1`, `hosts = "a.example.com"`) ended every autodeploy run and Bridge's Deployments page for all apps. The
  error names the app, the file and the line now, and the doctor and Bridge say it until it is right; before, reconcile
  said it once. A broken preview file no longer holds up the app's production either, and a slip in platform.toml is one
  sentence with its line, where every `pctl` command ended in a traceback.
* **A Supabase plane that lost its Vault key, files, functions or certificate is not started on empty ones**, after which no
  secret could be read again. `pctl service restore NAME` brings back only what is gone and leaves the database as it is.
  Each backup looks for every file of Storage that the database lists, and the doctor names those that are not there. Where
  no backup has the key, `--accept-differences` starts with a new one, and its sealed copy is written in the same step.
* **A state file that cannot be read is no longer taken for "none".** A power cut or an edit by hand can
  damage one. If it was the one that says what serves, reconcile removed the running app; if it was a database's record, the
  database was left out of the nightly backup, the doctor and the list, without a word. What serves is told from the
  history or the last route now, a stored release is written again from Git, a database's record has a second copy, and
  where nobody can tell, nothing is removed and the doctor says so. The accounts of the web sign-in are never written over
  by an empty list. docs/runbooks/troubleshooting.md, "A record cannot be read".
* **A Docker daemon that hangs is said within seconds.** One that is there and never answers kept `pctl status`, the doctor
  and a reconcile (with the platform's lock) waiting for a quarter of an hour, without a word. A question to Docker waits a
  minute now, the next ones five seconds, and the status is told from the records meanwhile.
* **Apps go on serving when the Docker daemon is down or hangs for longer than a minute.** What they print goes to the daemon
  through a pipe of 64 KiB, and an app that prints a line for each request stood still after 1,162 of them. Each has 8 MiB
  now, and the watchdog starts a daemon that has not answered for five minutes again (`docker_restart_after` in
  platform.toml; 0: never). The containers stay up meanwhile; one that somebody stopped stays stopped.
* **A rollback no longer waits for every other app's deploy.** One reconcile kept the platform's lock for its whole pass: with
  24 releases that did not become healthy, a rollback of another app waited until each of them had been given up after 90
  seconds, and nothing was healed meanwhile. It has its turn after the one that is starting now, and is told for whom it waits.
* **A Git server that hangs holds nobody up.** With a state repository on another server, reconcile waited five minutes for
  one that took the connection and never answered, held the platform's lock meanwhile, so a rollback waited too, and ended in
  a traceback. It asks before it takes the lock now, for 45 seconds at most, and goes on with the last commit. Autodeploy
  asks such a server once in a run, so the apps that live elsewhere are not kept waiting.
* **Many clients at once no longer take the front door down.** The proxy every app is reached through had 128 MiB, and an open
  connection costs it about 130 KB: with a thousand clients it was killed for its memory, started again and killed again,
  and every app was gone meanwhile. It holds the 2,000 connections its relay lets in now, also when nobody reads what they
  asked for; the next one is turned away. Direct HTTPS and the tunnel got limits that fit too. A proxy that runs gets its
  new limit in the upgrade without being started again; the relay's own from the next restart of the server on.
* **Nor do clients that do not read, or that send what nobody takes.** Linux counts what waits in a connection as the memory of
  the program that holds it. In the release gate's own virtual machine 2,500 slow clients had the relay in front of every app
  killed; the proxy was close to it, and a Supabase plane's gateway needed no more than about a hundred. Each keeps little in a
  connection now and has the memory for all it lets in: 2,000 at the front door, 400 at a plane's gateway (it was 1,000 on
  paper), about 140 at its own HTTPS end. One client is served as fast as before (R14-93).
* **A Supabase plane's data API is not taken down by one large request.** Up to now 4 to 10 MB to `/rest/v1/` had PostgREST
  killed for its memory. More than 2 MB from the internet, or more than 5 MB from an app on the server, is answered with 413
  (R14-94). Send large batches in parts, and files to Storage. An old curl that speaks HTTP/2 (7.88, Debian 12) shows a
  stream error in place of that answer.
* **An app called `task-management-dashboard` keeps its name.** What looks like a key is taken out of everything the platform
  says, and "sk-" with twenty more letters looked like one: that app was "ta[REDACTED]" in Bridge, in `pctl --json` and in the
  event log, its page could not be opened, and the audit reported a secret. Any long name with "task-", "desk-", "disk-" or
  "risk-" in it did that. For the same reason about one in 12,000 sign-ins, invitations, API keys and passkeys arrived
  damaged; they are made again now before anybody sees them (R14-96).
* **A copy of a database that stops half way ends at once.** Filling a preview's or a rehearsal's database waited half an hour
  after psql had stopped at an error; it says now which side failed and why. And a dump that ends without an error and without
  a byte is no longer taken for a backup.
* **Logs are there whatever the service is called.** `pctl logs`, Bridge's Logs and the AI tools showed an empty log for an app
  whose service is not called `web`. They take the one visitors reach now, and Bridge has a list of all of them (R14-97).
* **The proxy comes back with every app behind it.** Removed by a cleanup, or by an upgrade that was killed while it made the
  proxy anew, it was started without the apps' networks: every app was down until somebody ran `pctl edge up`, while `pctl
  status` said that the proxy runs. One that hung was left alone. The watchdog puts both right within two minutes, writes
  down that it did, and tells you when the proxy does not come back (`edge.down`).
* **The weekly Docker upgrade waits for what runs.** It took a deploy, a dump or a job that was running for none at all and
  replaced Docker under it. It waits now, up to ten minutes, keeps new ones out while it works, or leaves Docker for the next
  window and says so in the doctor. Killed half way, it no longer leaves the platform's timers off.
* **Nobody can close Bridge by sending slowly.** Eighty clients that sent a byte every few seconds, without a sign-in, kept all of
  its workers, and the owner got no page; sixteen did the same to the intake CI delivers to. The one that has waited longest
  makes room for the next now.
* **A Supabase plane's gateway is no longer killed for its memory.** Each start of the plane, by the platform or by you, changed one
  unused value in the gateway's configuration, and it kept the old one beside the new for ten minutes: nine starts in that
  time, fewer on a server with many cores, and it was killed, for a second without an answer. With many clients the
  gateway, its HTTPS end and the Data API behind it were killed in turn. They hold what they let in now. A plane that exists gets
  the first part at its next start, the rest when these parts are made again (`pctl service configure`, or a delete and `--kept`).
* **A file written while the backup reads it is named on Debian 12 and Ubuntu 24.04 too** when both writes fall within one tick
  of the kernel's timer (4 ms).
* **You are told when something runs out of its memory.** The kernel stops a process that wants more than its container's
  limit. When that was an app's worker or a database session, nothing said so. The watchdog reads the kernel's own counts
  now: a notification with what to do, once in six hours for each, and a finding in `pctl doctor` for a day. The same for a
  part of the platform that is no container, and for a server that has no memory left at all. A database or
  a part of the platform that Docker starts again and again is told too.
* **A backup target that does not answer is a failed backup, at once and on record.** One that took the connection and said
  nothing ended the night's run without a word in `pctl backup status`: the run before it stayed the last one. One that
  went away during the run was waited for again by every database and by the files, a quarter of an hour each. The run is
  started again by itself after one, two and four hours, so an outage of an hour does not cost a day of your data.
* **You are told before a disk has no room for more files.** It then says "No space left on device" with half of its space free;
  many small files, as in images of Node apps, get it there. The doctor counts them now, with what frees them.
* **You are told when the server's disk takes nothing more.** A disk that reports errors becomes read-only. The apps go on,
  every pass of the watchdog ended at its first write, and that was a line in the journal: the alert itself ended at the
  event log. An alert is sent now whether the log can be written or not, the watchdog says it once in six hours, and the
  doctor has it as critical.
* **A server clock that was wrong for a while does no lasting harm.** With the clock ahead (a bad hardware clock after a
  start, `date -s`) every base backup of a database but the newest was too old and went with its archive, so did the last
  days' backups and every preview. After the correction a backup of that hour counted as the newest and as fresh, an alert
  stayed quiet and a sign-in code was refused until real time had caught up. Nothing is deleted for its age by a clock that
  went forward by more than a day until a time server confirms it, and a time that lies ahead is neither fresh nor the
  newest.
* **A canary's retreat that was cut off sends nobody to containers that are gone.** The next reconcile removed them before
  the proxy knew, and the canary's share of the visitors got a 502 until the watchdog came. The proxy is told first now,
  and what the platform writes down as the proxy's configuration is what the proxy took.
* **A taken-over image intake could deploy an image of its own.** Root took GitHub's keys from the copy the intake keeps,
  and the token it checked named the commit and not the image. Now the job says which image it delivers, GitHub signs
  that, and root checks it with keys it fetched itself (R14-88).
* On a new server the deploy job could wait for its end for ever, and `build_env` could give the build no variables: root
  had published both where the intake could not read them (R14-89).
* On a server whose image has no `python3-cryptography`, every upload from GitHub Actions was answered with an internal
  error. The intake needs no package now (R14-90).
* **The first account invited over SSH can be opened.** `pctl users invite`, the way the documents begin with accounts, left
  a lock file that Bridge's own user could not open when nobody had used accounts before. From then on every invitation,
  passkey sign-in and change of an account was answered with "console back end unavailable" (0.23 to 0.25, until
  `pctl broker-access apply` or the next upgrade; R14-91). And who joined with a password could sign out and be refused with
  right codes for up to a minute (R14-92).
* **Bridge shows the builds of a server that turned them on after its install.** `pctl build setup` made the directories of the
  queue, the results and the logs for root alone, so Bridge's page said that nothing had been built (0.23 to 0.25, until
  `pctl broker-access apply` or the next upgrade; R14-99).
* Host control, the Docker guard and Bridge's broker that an install or an upgrade stops are stopped for systemd, not failed
  (R14-100).
* The doctor said how to delete the credentials of a deleted database whose volume was kept: the only way into its data.
* The doctor went on for ten minutes about a damaged installation that had been repaired.
* **A server that was uninstalled with its data can be installed again at once**, not only after a restart.
* One container that ended while Docker was asked about several no longer makes the answer "nothing runs".
* A deploy cut off in its last seconds is in the history; a switch that a full disk fails keeps the release the edge
  points at; readiness no longer counts a cancelled timer, an undelivered alert or an unconfirmed kit as done.

### For whoever checks this release

* A test reads every call from one of the platform's modules to another and refuses one that does not fit.
* The gate runs every suite on both distributions again, refuses one that skipped a test it had not announced, records what
  each VM ran (image, kernel, packages, engines) and takes the previous release from its signed tag. The upgrade suite kills
  and unplugs an upgrade at every step, and pctl in the middle of deploys, canaries, removals and restores; it takes the
  VM's power away three times while it deploys; CI runs it for every change. `tools/release/publish.sh` publishes only what the
  sealed evidence names, and reads back what protects the repository.
* The unit tests no longer read or write the platform of the machine they run on. Thirteen of them named its settings with a
  variable that nothing reads, so on a server the programs they started used that server's own state and backup settings.
* 521 deliberate errors in the paths that must not be wrong (`tools/mutation/`); a test notices them, or the run fails.
* The largest circle of modules is 12 (24 in 0.25.0), what decides is tested with every combination of facts, and
  docs/adr/0009 says what keeps the control plane readable now that it is not small.
* The documentation of recovery, upgrades, operations and the installation by hand was written again; every command, link
  and measured number in it is checked against the program, the pages and the sealed evidence.

Known and open: docs/register.md. Nobody outside the project has audited the platform or run it in a beta; automatic
failover, more than one server and arm64 are not offered.

## 0.25.0

Review #12 (docs/threat-model.md, R11-56 to R11-58), after 0.24.0 went live: the live server's registry was not the
one 0.24 looked for, the standby's fencing is now model-checked and counts on its own boot clock, and the console can
no longer reach an app's secrets through Docker (R4-1's residual). And an independent review of 0.24.0 (six
observations, all reproduced, R11-59 to R11-64): a scheduled slot that could run twice, a held canary replaced by a
release that was not admitted, a fence confirmed without its restart policy, evidence for a release command
removed, a promotion that said more than it knew, and release evidence judged too leniently.
Upgrading: nothing to run first. On a server installed by the proof-of-concept path the upgrade recreates
`poc-registry` once on its volume (seconds) so that it refuses deletes; image-gc then collects on it. A warm standby
restarts its wait once after the upgrade (its old note has no boot clock), so a takeover is not offered until a full
silence has passed on the standby's own clock. Make a new recovery kit after the upgrade if you have not since 0.24.

* **Independent review of 0.24.0 (R11-59 to R11-64; docs/threat-model.md).**
  * A scheduled slot never runs twice because a note was lost (R11-59, high): teardown and GC keep a job's container
    when the note that it is being retired cannot be written (`job.evidence_kept`), and a run is `not_started`
    (retried) only on affirmative evidence: its container made and never started, or its image not on the host
    (Compose is then not run). A container gone with nothing recording why is `uncertain`. The jobs model explores
    the lost note, and explores the same states on every run.
  * A release command's container whose outcome cannot be checked against its witnesses is kept (R11-60).
  * A held canary is never replaced by a newer release (R11-61, high): the newer release must be admitted first, and
    the canary retreats only under the rule of every retreat; otherwise the release waits (`deploy.waits_for_canary`,
    autodeploy `held`). A previous release with no readable spec is "could not be compared".
  * A fence is confirmed only with every restart policy read back as `no` (R11-62, high); a pairing that cannot be
    read is an unknown fence state. A promotion says what its fence step recorded (R11-63).
  * Release evidence: `release/gate-suites.json` lists every suite's required steps; counts must agree with the
    names, a bool is not a count, duplicates count once (R11-64).
  * **Migration declarations and one admission rule for code and data (R11-67).** `[migration] kind = "none" |
    "expand" | "forward" | "destructive" | "irreversible" | "unknown"` in paas.toml: destructive and irreversible
    releases wait for approval and are never run as a canary; going back across them needs a person even on an
    unchanged schema; `none` and `expand` are checked against the database after the release command
    (`deploy.migration_contradicted`), schema items now compared one by one so a rename beside an addition shows.
    A point-in-time restore that replaces a live database is refused when the running release ran on another schema
    (`--schema-changed-ok`); recovery says when it undid a deploy after its migration ran
    (`deploy.recovered_on_migration`). docs/rollback.md, "Migration declarations" and "Restores".
  * Root keeps its own copy of what each release's database looked like when it went live (R11-68): a release
    history changed by someone else makes a retreat "could not compare", never "same". Every Bridge root action is
    recorded by root, durably, before it acts; one it cannot record is refused (R11-69).
  * A container kept as evidence is named by the doctor (R11-66, high finding after ten minutes) until a teardown or
    GC can let it go; root keeps the list in `state/evidence-kept.json`.
  * `register.py check --previous-tree` refuses an item verified in the previous release that went back to partial or
    open without a `reopened` note; the release gate runs it against its previous tree (R11-65).
  * **A failed switch says when the edge was not put back (R11-70, medium).** A deploy, a recovery or a canary
    start that could not put the edge back to the serving release suppressed that failure and still said "previous
    release keeps serving". Now an urgent `edge.routes_not_restored` event, the error in the message and the history
    record; the reconcile timer puts it back. Found by reviewing every broad exception handler (docs/error-handling.md).
  * **Resources closed on every path; a warnings policy (Q-RESOURCES).** The samples database, files read for the
    environment report and the OS mirror, and the test suite's servers, sockets and directories are closed when
    something fails too. CI runs the unit suite through `tools/unittest_clean.py`, which fails on any
    `ResourceWarning`; `tools/excepts.py` keeps the count of silent broad handlers per module from growing. A
    point-in-time restore names a database it could not count, a promotion says when its first base backup failed.
  * **Backup protection levels (B-BACKUP-LEVELS).** `pctl backup status` and Bridge's Recovery page say how well
    the backups are protected, each level only on root's record: local, remote, remote with verified retention (a
    delete refused this month), independently immutable (not verifiable yet: it reads "not verified"), and whether
    a restore was proven in the last 35 days. docs/runbooks/backup-restore.md.
  * **One source for engineering status (REL-ONESOURCE).** docs/assessment.md's counts and docs/benchmarks.md's gate
    timings are generated from the register and the release evidence, and `register.py check` refuses them stale;
    it also refuses a verified item that depends on an unverified one (it found three, now on V-VMGATE-0.24) and an
    acceptance criterion moved without a reason. docs/governance.md lists what protects the repository and the
    releases, with the exact GitHub rulesets the owner applies (REL-PROTECTED stays blocked on the owner).
  * **First module out of pctl.py (A-MODULES).** The host's samples (root's minutely collection, where they are
    kept, the forecasts and the CPU-throttle reading) are `pctl/samples.py`, the doctor's findings on what waits for
    a person `pctl/attention.py`; pctl.py is 7,404 lines and tests/unit/test_architecture.py keeps it from growing,
    keeps modules from importing pctl when they load, and refuses load-time import cycles. docs/architecture.md,
    "Module layout and its checks".
  * **The doctor names what waits for a person (O-ATTENTION).** A canary held because the database does not allow a
    retreat, a release command cut off half way (its deploy waits), an unreadable release-command ledger, a migration
    that contradicted its declaration and a deploy undone by recovery after its migration ran were each recorded but
    named by no doctor finding; now each is, with the command that resolves it. docs/runbooks/troubleshooting.md,
    "What waits for a person". The console and the intake also close their listeners when they leave on an idle exit.
  * **One run, one id (O-CORRELATION).** Every event carries `run`: in a root unit (a Bridge action, a timer) the
    unit's invocation id, the one its `bridge.root_action` event names and journald keeps, so a person's action and
    everything the root unit did for it can be listed together with `pctl events --run ID`. docs/audit.md.
* **Bridge, redesigned.** The overview leads with what needs you, each item with its one-click answer and Undo. The
  server's readings and every app share one 30-minute clock: point at any chart and the whole page shows that minute.
  Every environment sits in one table with filters, a quick look sheet, and activity since your last visit. The
  sidebar shows page names, counts and every app live; the command menu (Ctrl K) says what an action will do to
  visitors, and how to undo it, before it runs. New screenshots in the README.
* **The live server's registry (R11-56, medium).** A server installed by the proof-of-concept path runs its registry
  as `poc-registry`; 0.24 knew only `paas-registry`, so on such a server the upgrade did not make the registry refuse
  deletes (R11-27), image-gc collected nothing and the standby did not ship the registry. The name is now found on
  the server; a registry left with its old settings is a doctor finding.
* **Fencing model-checked (R11-57, medium).** `tools/model/fencing_model.py` drives the primary's lease and the
  standby's promote decision through every order of ships, lost heartbeats, reboots and clock steps. It found that
  the standby counted the primary's silence on its wall clock and took the first heartbeat at its word: a clock step
  or a primary whose clock ran behind could let it promote while the primary still wrote. The standby now counts on
  its own boot clock; after the upgrade a standby restarts its wait once (its old note has no boot clock).
* **The console no longer reaches an app's secrets through Docker (R11-58, medium; R4-1's residual).** The Docker guard
  reads who connects: a client other than root cannot exec, attach, copy, export, read the logs of or commit an app's
  container, cannot mount the rendered secrets, and sees an app's environment values hidden in an inspect.

## 0.24.0

The 0.23.0 gate's leftovers and three more internal reviews (docs/threat-model.md, R11-17 to R11-55): root checks a
stored release against its own id, the registry refuses deletes,
images no release needs are collected, sessions can no longer make lasting ways in, Bridge keeps no key to the
backups' bucket, the warm standby works on an installed server, and the P0 hardening review of 2026-12-18 (fencing
that says whether it worked, a canary held on a changed schema, a run identity for scheduled jobs, release evidence
judged from its fields). High among them: R11-47 (found on the live server: Bridge could not reach host control
after an upgrade from 0.22), R11-50 and R11-53.
Upgrading: nothing to run first. The upgrade seals the releases stored by older versions once (`pctl
release-integrity seal-legacy`), recreates the image registry once on its volume (seconds) and moves root's metric
samples. An app whose `database` names another app's database stops at its next deploy: check `pg_database` owners
before upgrading. A key Bridge kept for R2 is named by the doctor until it is removed; lock rules made before 0.24
need `pctl backup lock-rules` again. Make a new recovery kit after the upgrade.

* **P0 hardening review of 2026-12-18 (R11-50 to R11-55; docs/threat-model.md).**
  * A fence says whether it worked (R11-50, high): requested, attempted, confirmed or failed, from a second
    listing after the kill; a failed listing is never "nothing running"; promote reports `stonith-unconfirmed` or
    `stonith-failed` when the provider's check did not confirm, records a forced promote's overrides
    (`standby.unsafe_override`); `fenced_now` fails closed.
  * A canary on a changed schema is held, not retreated (R11-51): `deploy.canary_held` until a person retreats with
    `pctl canary abort --schema-changed-ok` (Bridge: a checkbox in Retreat) or promotes; the same admission rule as
    rollback (`datastate.retreat_decision`).
  * Teardown and GC keep a release command's container until its outcome is written (R11-52).
  * Scheduled jobs have a durable run identity and each slot runs once (R11-53): `started` before the container,
    no `--rm`, settled from the container's exit code or `uncertain` (`job.uncertain`), only `not_started` is
    retried; `tools/model/jobs_model.py` checks it.
  * Release evidence is judged from its fields; a skipped acceptance test fails it (R11-54). T35, T37 and T40 had
    been sealed as passed in the 0.19.0 to 0.23.0 evidence while the gate VM had no console; the gate now runs them.
  * Root checks a request an agent prepared before running it; every root action leaves `bridge.root_action`; a
    root command started by Bridge gets no working directory (R11-55).
  * Found by this version's first release gate: a job whose release teardown or GC retired was recorded
    `not_started` and would have run again (its container was gone); it is `interrupted`. Bridge's doctor no longer
    opens root's image record (root publishes the last collection's outcome for it); Bridge names the image
    collection timer and draws "–", not "0/min", until a stream's traffic has arrived; the hourly audit says when
    it could not make the doctor's alerts. Two tests of R11-47 failed on GitHub's runner (no paas-broker group;
    sudo gives pctl the runner's role) and act as root and the broker's group of their own now.

* **An upgrade leaves the console broker its access, and the proxy the new version's configuration (R11-46,
  medium).** Found on the live server after its upgrade to 0.23.0: the upgrade recorded the installation after
  bootstrap had set the broker's entries, so its `install -d -m 0755` set the state tree's ACL mask to r-x and the new
  `install.json` had no write entry (the doctor said the broker lacked rw on both, until `sudo pctl broker-access
  apply`); and nothing rendered the proxy's configuration again until a deploy changed a route, so 0.23.0's access
  log mode stayed unapplied ("proxy: on-disk config differs from rendered routes"). The record now makes the tree only
  where it is missing and is followed by `pctl broker-access apply` (the upgrade, its way back and the installer); the
  watchdog applies the routes again when the configuration on disk is not what this version renders. Neither could
  fail the gate's upgrade suite, which failed only on high findings: it now fails on any finding of medium or more
  the previous release did not report that is still there four minutes after the upgrade. `tests/unit/test_upgrade.py`
  and `tests/unit/test_deploy_recovery.py` (4 of 6 new fail without it). After an upgrade to 0.23.0: `sudo pctl
  broker-access apply` once ([docs/upgrade.md](docs/upgrade.md)).
* **After an upgrade from 0.22, Bridge reaches host control again (R11-47, high).** Found on the live server after
  its upgrade from 0.22.0 to 0.23.0: systemd makes a socket's directory once per boot, and 0.22 had made
  `/run/paas-hostctl` 0700, so the broker's own user could not pass through it to the socket 0.23 made for its group.
  Until the next boot every systemctl, systemd-run and log read of Bridge's failed: its doctor, readiness and drift,
  the apps' logs, and what root's units do for it (a rollback, a backup run); the remote MCP's readiness,
  platform_context and drift_report (and at times its doctor) answered "internal error (see the server journal)"
  with nothing in the journal. `pctl broker-access apply`, which bootstrap, the upgrade and the installer run, now
  gives that directory (and the Docker guard's, kept 0700 the same way) the socket unit's mode (0711); its check and the doctor walk the socket's path as the broker's
  group and the doctor calls it high; an apply writes the doctor's record again at once (it went on naming for up to
  an hour what it had set right); a failing MCP tool is written to the journal with its trace; the gate's upgrade
  suite connects to host control as the broker's user. `tests/unit/test_broker_access.py` and
  `tests/unit/test_mcp_remote.py` (4 of 5 new fail without it). After an upgrade from 0.22 to 0.23.0: `sudo chmod
  0711 /run/paas-hostctl /run/paas-guard` once, or a reboot ([docs/upgrade.md](docs/upgrade.md)).
* **A failed upgrade goes back to what ran, also from a checkout moved to the new tag (R11-48, medium).** The
  upgrade took the commit to go back to from the checkout's HEAD: one moved to the new tag first (`git checkout
  v0.23.0`, as on the live server, whose upgrade recorded from = to) would have gone "back" to the release that had
  failed. When the checkout is not the version that runs, it is now that version's signed tag, verified against the
  server's release keys; without one the upgrade stops before changing anything and asks for `--from`.
  `tests/unit/test_upgrade.py` (3 new, all fail without it).
* **New build logs stay readable to Bridge (R11-49, low).** A build chmod'ed its new log 0600 after making it in a
  directory that hands down the broker's read, which set the log's ACL mask to nothing (the live server's doctor named
  the two logs of its next deploys); the VM builder's setup did the same to the records and logs directories. Both
  keep the broker's read now, as the container setup did. `tests/unit/test_builder.py` (2 new, both fail without it).
* **Root's search for a signer's key no longer reads through links in users' homes (R11-44, low).** To tell the
  doctor and readiness whether an allowed signer's private key is on this host, root globbed every home under /home
  and read each `*.pub` by name: a local user's link had root read a root-only file and keep its second word in the
  cache Bridge reads, and a file holding an allowed signer's public key beside any file made root report that
  signer's key as on this host and sign its own commits (automatic deploys, launches, imports) with the user's file.
  Each key file is now reached without a link and must hold a well-formed public key; a key in a user's home is still
  reported but root signs only with a key in its own directories; a home of more than 200,000 entries is cut and the
  check shown as unknown. `tests/unit/test_signer_scan.py` (4 of 9 fail without it). Needs a shell account on the
  server.
* **The sudo door measured with a hostile caller (B-ENV).** `tests/realistic/hostile_env_e2e.py` gives a user in
  paas-ops 111 hostile variables (PYTHON*, LD_*, GIT_*, DOCKER_*, SSH_*, proxies, every PAAS_* pctl reads,
  SUDO_UID=0), a planted home and a hostile working directory, and traces root's pctl and every program it starts:
  sudo refused -E, --preserve-env and each variable, root's process had root's HOME and the caller's uid, and no
  program it started got a variable or touched the bait. It found R11-44. Root's git and findmnt now run from /
  rather than the caller's directory (findmnt resolved this sandbox's mount source against it; git would look for a
  repository there, which its own ownership check refuses). The release gate runs it on the installed guest;
  `tests/unit/test_sudo_boundary.py` keeps the sudoers rules it measured.
* **The doctor names a local backup repository the console broker can delete (B-BACKUP).** A RESTIC_REPOSITORY below
  the state or run tree, or below any directory whose entries the broker's own user can change (its own, its
  group's, a named-group entry with write, or anyone's without the sticky bit), is removed by whoever takes the broker
  over with one rename (measured with the real broker user: `mv` of root's 0700 repository succeeded). Root's record
  of the backups now says so, Bridge lists it first among what the backups do not protect against, and the doctor
  reports it (high) with the way out: a directory only root writes, or R2. `tests/unit/test_backup_exposure.py`
  (5 of 7 fail without it).
* **A takeover measured: RPO and RTO between two servers (X-STANDBY-PREP).** `tools/dr/dr.py` writes through the
  primary (each write with a token of its own, acknowledged only once PostgreSQL committed it), makes the failure
  (power off, cut the link, pause), promotes the standby, keeps writing through both, and reports the acknowledged
  writes the standby does not hold and the window they span, holes, seconds to the standby's first write and first
  answer (and through the public name after a DNS or tunnel switch), and writes the old primary still took once
  the standby had: a split brain, or "not exclusive" when no fence is configured. A trial that measured nothing is
  an error, never a pass. `poc/dr.sh` runs crash, partition and pause trials between two disposable VMs joined by a
  private link; on two real servers it is X-STANDBY-2HOST (docs/dr-test.md). `tests/unit/test_dr.py` runs whole
  trials against a fake pair whose losses are known. Not run between servers yet: no RPO or RTO figure exists.
* **A warm standby works on an installed server (R11-30, medium).** The installer runs Docker with
  userns-remap, so the recovering engine's postgres (uid 70 in the image) is uid 100070 on the host; warm gave
  the engine's archive and data volumes, and each WAL file it copied, host uid 70. The engine could not remove the
  base backup it had unpacked, warm failed at every run, and promote refused for want of a recovering engine: on
  any real installation the standby never became warm. The test between two Docker daemons had used daemons
  without remapping. Ownership now follows Docker's remapped uid of postgres. Measured between two remapped
  daemons (`tests/realistic/standby_e2e.py`): 0.23 fails at warm; now every check passes. No live server has a
  standby.
* **Bridge keeps no key to the backups' bucket (B-BACKUP).** Up to 0.23 Bridge's R2 connection asked for the
  bucket-scoped key and kept it in the integration store, which the console's broker decrypts: a broker taken over
  could write the bucket and delete every object no lock rule covered (measured on the S3 mock: an older month's
  pack deleted, 204; this month's refused by its rule). The backups' key is in `backup.env` alone, root's file;
  Bridge's R2 card shows root's record of the backups (bucket, month, root's own lock proof), and "Verify deletion
  protection" asks root to prove the month's lock with that key in its own unit, then adds whether Bridge's
  Cloudflare token could change the lock rules. Connecting R2 in Bridge is refused with where the key goes.
  **Upgrade note:** a key Bridge kept before 0.24 is named by the doctor and on the R2 card (Remove the old key,
  or `sudo pctl integrations disconnect r2`) until it is removed; revoke it in Cloudflare unless `backup.env` uses
  the same one.
* **An old session can no longer make any lasting way in (R11-40, medium).** Beyond a passkey, an admin's web
  session of any age could invite an account or reset one and be handed the link, point single sign-on at a
  provider of its choosing whose people then joined as admin, give an account more access, or make an MCP
  connection key (deploy, up to a year); a deploy session could let an MCP client in (a refresh token that each
  use renews). Each of these now needs a web sign-in less than 10 minutes old, and Bridge offers to sign in again
  and comes back to the same page; lowering, turning off, removing and declining never wait (measured: a
  half-hour-old admin session and a three-hour-old deploy session did all six, the admin it invited signed in
  later; now each is refused and a fresh sign-in still may).
* **A session can no longer add a passkey of its own (R11-39, medium; R11-38, low).** Any web session could
  register a passkey on its account for as long as it lasted (1 to 12 hours), so whoever got hold of one (an
  unlocked browser, a token read out of the page) added a passkey of their own and signed in as that person
  afterwards, whenever they liked. Adding a passkey now needs a sign-in less than 10 minutes old. And removing a
  passkey or changing the password ended no session: the session the removed passkey had opened went on until it
  expired, and an account below admin had no way to end its other sessions. Both now end every other session of
  the account, and Your account has "Sign out other sessions" (measured: a half-hour-old admin session added a
  passkey that signed in, and a removed passkey's session and a changed password's other session kept working;
  now refused, and both sessions end).
* **"Backups cannot be deleted from this host" is said only of the backups themselves (R11-37, medium).** The
  off-server layout the runbook documents, a repository per month below `RESTIC_REPOSITORY_BASE`
  (`RESTIC_EPOCH=monthly`), was known to the backup alone: root's record, Bridge's readiness and recovery views, the
  doctor and the recovery kit read `RESTIC_REPOSITORY`, called that setup "a local directory on this host" ("Backups
  never leave this host", medium), and the kit a person opens after losing the server named it as the backup target.
  And deletion protection counted as verified whenever Bridge's R2 connection had seen a delete refused in
  `lockprobe/` of its bucket: with the backups in a local directory, in another bucket, nowhere at all, or in a month
  whose lock rules had run out (measured: verified in all six cases, true in one). Every reader of `backup.env` now
  takes the month's repository; the claim holds only for this month's repository in the bucket the backups write to,
  proven by a delete refused in that month's own `lockprobe`, which root checks after each backup with the backups'
  own key (`sudo pctl backup verify-lock` does it at once) or Bridge's "Verify deletion protection". The kit says how
  to find the month's repository, and both backup findings of the doctor now say to write `backup.env`: connecting R2
  in Bridge checks a bucket and never decided where the backups go. **Upgrade note:** lock rules made before 0.24
  lock no month's probe; run `pctl backup lock-rules` again and apply its output, or the readiness item stays open.
* **Root judges the backups from its own record (R11-36, low).** The doctor took the age of the last backup from
  the event log, and the recovery kit's key digests, the last check and restore test from `backup/status.json`,
  both in the state tree the console broker writes. A broker taken over could keep it from saying "Restore keys
  changed since the last recovery kit" or "Last backup is N h old" (both high), and set the backup metric (measured:
  no finding on the old tree, both now). Root's record is now in its ledger directory, Bridge gets a copy, and the
  age also comes from the newest snapshot restic lists. The first write after the upgrade takes over the kit, restore
  test and drill once; runs and checks start again from the next backup.
* **A takeover keeps the volumes' files usable when the two servers' remapped ids differ (R11-35, low).** Under
  userns-remap a container's uid N is host uid base+N, and promote copied each volume with the primary's numbers.
  The bases differ whenever `/etc/subuid` gave Docker another range (useradd gives the first ordinary user 100000,
  dockremap then 165536): the restored files then belonged to nobody in the containers, and an app could not
  write its own uploads (measured between two daemons with 100000 and 231072: "Permission denied" before, written
  after). The primary now says its base with every heartbeat, and promote gives each restored volume's files the
  same ids in this server's range, links never followed, set-id bits kept. A primary before 0.24 does not say: the
  plan tells you to compare `/etc/subuid` on both servers.
* **Every program root starts is reviewed for what it reads (B-ENV).** The 39 programs pctl starts by name each
  have a reviewed line saying what they read besides their arguments (configuration under /etc, files in $HOME,
  variables) and why none of it is the broker's to write; a new program fails `tests/unit/test_root_programs.py`
  until someone has looked at it, and curl is always started with -q.
* **The release gate records each platform unit's memory peak, and how long a deploy takes.** systemd 255 and
  later log a unit's memory peak when it stops; the install test now keeps those of every `paas-*` service over the
  whole run (`tools/bench/unit_memory.py`), so the root timers' memory limit, still unset, can be set from measured
  figures (Debian 12's systemd, 252, logs none, and the file says so). It also times five deploys of the reference
  app from a signed commit pushed to the new version answering (`tools/bench/deploy_latency.py`). Both are sealed
  with the other measurements, measured and not judged.
* **A promotion soon after a shipment no longer drops WAL that had reached the standby (R11-28, low).** The
  recovering engine restores only its own archive, which `paas-standby-warm.timer` fills once a minute; promote
  ended recovery without the segments that had arrived since, so `pctl standby promote --force` within that minute
  of a shipment lost up to a minute of the primary's committed writes that were already on the standby (measured:
  420 of 421 rows). Promote now copies everything that arrived first. A promotion without `--force` waits three
  minutes after the last heartbeat, by which time warm had copied everything; it lost nothing before either.
* **A promotion or `pctl setup` no longer takes the registry's volume for its container (R11-29, low).** `docker
  inspect paas-registry` answers for any object of that name: on a standby without a registry container, whose
  shipped volume the promotion had put in place, promote ran `docker start paas-registry`, failed, and stopped at
  that step on every rerun; `pctl setup` did the same on a server whose registry container had been removed. Every
  existence check by name now asks for a container. docs/standby.md now says what the design allows: up to about
  two minutes of writes (a segment closes within 60 s and ships within the next minute), not one.
* `poc/soak.sh start` wrote no ssh configuration for its fresh VM and could not reach it; it uses
  `poc/vm/ssh-config.sh` now, as `poc/dr.sh` does.
* **A soak test, ready to run (V-SOAK).** `tools/soak/soak.py` sends traffic through the front door, has the
  reconcile timer deploy a new release every hour, samples the platform's memory per unit, its record files, the
  disk and the registry every five minutes, and judges the run: 72 hours, memory within 5 % of the first hour,
  every record under the code's own bound, at most 1 % failed requests over the run and in its worst hour, every
  deploy active. `poc/soak.sh` runs it in a disposable VM of its own (docs/soak.md). `tests/unit/test_soak.py`
  shows the judge fails each criterion on a run that breaks it. Not run yet: no soak result exists.
* **Beta programme (X-BETA-PREP): what a report holds and what a tester agrees to, and a checklist.**
  docs/beta.md now lists every field of `pctl report` (a test fails when the report gains one the page does not
  name), says that Patuvra has no telemetry, and says what posting a report means: the issue is public, it is
  counted by its number and read only to fix problems, and it is edited or deleted on request. The Beta report
  form asks for that consent before it can be sent. docs/beta-checklist.md gives each of the eight scenarios its
  steps, what "done" means and what to paste when it fails. Nobody outside the project has used them yet.
* **The image registry refuses deletes; the intake could remove any app's images (R11-27, low).** registry:3's
  own configuration allows deletes, `pctl setup` started the registry with it, and the registry fence lets the
  intake's uid in for its uploads: a client of that uid deleted another app's manifest (202, then gone), after
  which a rollback to that release, a standby or a recreated container could not pull it. The registry now runs
  with `REGISTRY_STORAGE_DELETE_ENABLED=false` (deletes answer 405; cancelling an upload still works); one started
  before 0.24 is created again on its volume, with its images, by bootstrap (`pctl image-gc --settle`) or the next
  collection; root's image collection removes in the registry's storage. Acceptance T43 checks the 405.
  `tests/realistic/registry_fence_e2e.py` (`intake_delete`) fails on 0.22.0 and on the code before; 14 of
  `tests/unit/test_image_gc.py`'s 36 cases fail there. Live 0.22.0 and 0.23.0 have it (the intake taken over first).
* **Images no release needs leave the registry and Docker's store (B-GC).** Nothing removed an image: every
  upload, build, import and ready-made app stayed in the loopback registry and every pull in Docker's store, so a
  server that deploys often filled its disk (100 deploys of a small app: 34 MB and 100 images, growing linearly).
  `paas-image-gc.timer` now runs `pctl image-gc --apply` daily: it keeps every image a stored release, root's own
  record of what ran (which the console broker cannot write), the desired state, the catalog, a container or an
  upload in progress needs, and anything first seen less than `image_gc_grace_days` (7) ago, then deletes the rest
  through the registry's API, runs the registry's own collector, removes the empty directories it leaves and
  restarts the registry (a running one keeps answering for layers it just removed, measured), and removes the
  matching images from Docker's store. Every push holds a shared lock the collector waits for, and the intake
  checks at commit that each layer it said was here still is. The same 100 deploys stay at 4.2 MB and 8 images.
  `prune_releases` no longer deletes the release an interrupted deploy, a canary or an approval is on its way to,
  and a destroyed preview's release directories go with it. `pctl image-gc` alone shows what would go and why the
  rest stays; docs/image-gc.md. Acceptance T43. `tests/unit/test_image_gc.py`: 29 cases fail on the code before;
  `tests/realistic/image_gc_e2e.py` against the real registry: 9 of 9 pass, 2 of 2 fail before.
* **Root's minutely samples are kept where only root writes (R11-23, medium).** `pctl metrics collect` opened
  `state/metrics.db` through sqlite, by name, in the state tree the console broker writes, and sqlite follows a
  link there: a broker taken over could have root create a database file anywhere, or write one into any empty
  file, every minute. The samples are now in `/var/lib/paas-metrics` (root's, the broker reads them for Bridge's
  charts); every reader opens them read-only; the old samples are taken once, as data only, without following a
  link, and the old file is removed. Acceptance T42. `tests/unit/test_metrics_home.py`: 13 cases fail on the code
  before. Live 0.22.0 and 0.23.0 have it (a broker takeover first).
* **Root uses a stored release only if it is the one its id names (B-SPECS, R11-18, medium).** Release
  directories live in the state tree the console broker writes. Root re-checked a stored release's Compose file
  and environment against policy but took the rest as found: a broker taken over that edited a release's bindings,
  hosts, jobs or secrets file had root, at a rollback, a boot or a watchdog revive, give the app another app's
  database credentials, seed a new database from any database of the service, route hostnames it named to the app,
  decrypt secrets of its choosing into it, or run an edited job. A release id is the digest of what the release is,
  so root now checks a stored release against its own id (and its secrets file against the digest the release
  names, and each binding's role against the environment's own) before it uses any of it, everywhere it reads one;
  a refused release is not revived, rolled back to or given secrets, and `pctl doctor` reports a running one
  (high). `pctl release-integrity check` lists every stored release root would refuse. Releases written by an
  older version under ids computed from other fields are recorded once, at this upgrade (`pctl release-integrity
  seal-legacy`, run by bootstrap); a standby takes the primary's record over when it is promoted.
  `tests/unit/test_release_integrity.py`: 13 cases fail on 0.23.0. Live 0.22.0 has it (a broker takeover first).
* **Release keys (REL-KEYROTATE): rotation and revocation exercised on test releases; verify.sh judges a key when
  the release was made (R11-17).** `tests/unit/test_key_rotation.py` takes a server through a rotation with
  throwaway keys: the new key is learnt only from a release the old one signed, a tag the retired key signed after
  its end is refused, anything a removed key signed is refused, and verify.sh accepts the new key's releases.
  verify.sh judged `valid-before` at the time it ran, so after a rotation no release the old key had signed would
  have verified (no rotation has happened yet); it now uses the time the release's provenance names. The standby
  key that docs/release-keys.md calls for does not exist yet: the page now says so (REL-STANDBY-KEY).
* **External validation (X-AUDIT-PREP): a brief for an independent security review.** `docs/audit-brief.md` says
  what to look for, the six footholds to assume (the console broker, an app container, the build VM, the intake, a
  repository, an AI client), the trusted core, where the project itself thinks the weak points are, a severity
  scale, the rules of engagement and how to rebuild the disposable machines and rerun every adversarial test.
  Corrected: the two reviews of 2026-12-01 were called independent in SECURITY.md and the threat model; they were
  done for the project, like every review since, and are now named Review #1 and #2. No independent review has
  been done.

## 0.23.0

Two more reviews of the trusted core with the console broker assumed taken over (docs/threat-model.md, Reviews #10
and #11): R10-1 to R10-8, R11-1 to R11-16 and R11-19, each reproduced on the code before it and covered by a test
that fails there, six of them high (R10-5, R10-8, R11-4, R11-10, R11-14, R11-19). R11-19 needed no broker: one app's
own paas.toml could reach another app's databases on a shared PostgreSQL service. The release gate's first round
found three more on installed servers (R11-20 to R11-22), one of them high: Bridge answered 500 on its main pages;
its second round three more (R11-24 to R11-26), one of them high: the deployments page answered 500; its third
round four more (R11-31 to R11-34), one of them high: a settings change stopped Bridge from starting, and private
access over WireGuard never worked; its fourth round three low ones (R11-41 to R11-43); its fifth round one more low one (R11-45). The console broker no longer runs as root (its own user, no capability, reaching root's files only through the ACL entries root sets); Bridge's
changes to what runs, its backups and the vault's push are made in root's units; every realistic test runs in the
release gate or says why it cannot; the deploy and the release-command ledger are model-checked on their real code.
Upgrading: nothing to run first. After the upgrade, make a new recovery kit (`sudo pctl recovery-kit --to <your
key>`): it carries the integration store's new key and the backups' new restore steps. If you use the vault, write
down its manifest signer (`pctl vault status`); scripts that call `vault_restore.py` need `--signer`. Going back to
an older release now needs `--allow-older`. The first backup may rebuild restic's cache (it follows root's new home
unless `backup.env` sets `RESTIC_CACHE_DIR`).

* **An app binds only its own databases (R11-19, high).** A binding's database is `<database>_<env>`, and `database`
  is whatever the app's paas.toml says: root granted the binding's role an existing database of that name whoever
  owned it, and seeded a new database from another of that name whoever owned it. Whoever could change one app's
  paas.toml (its repository, or a person limited to that app) could start its preview as a copy of another app's
  production database, or connect to another app's databases; no broker takeover was needed. Measured on PostgreSQL 17
  against the first 0.23.0 candidate. Root now asks PostgreSQL who owns a database before it grants or seeds: an
  existing database goes only to the role that owns it, a seed comes only from one of the same app's environments, and
  a point-in-time copy back goes to the database's owner. A database owned by another role (made by hand, say) stops
  that binding's next deploy with the reason. `tests/unit/test_binding_owner.py` (5 cases fail without the fix) and
  `tests/realistic/binding_owner_e2e.py` (2 of 4 without it). Live 0.22.0 has it.
* **The unit tests pass under sudo too (found by the public checks after the gate's round 7).** GitHub's runner runs
  the unit tests as root through sudo, where pctl takes the caller's role from `SUDO_UID`: eight tests new in 0.23 ran
  pctl as that caller instead of as root (refused, 77), or had another user import a module from a home it cannot
  enter. They now run pctl as root itself, as the installed host and the release gate do, skip when not root, and
  copy the module where the other user can read it. No change to the platform.
* **Found by the release gate (round 5), fixed before release (R11-45).** Bridge's request rate for an app was its
  last complete minute alone, so a visit showed there only once its minute had ended, up to a minute later: right
  after 60 requests the app's stream read 0/min (R11-45, low). The rate is now the last 60 seconds, the minute in
  progress included; the per-minute series stay complete minutes. `test_pctl.py` (1 new test and 1 changed, both
  fail on the round-5 tree). The round's other failures were the gate's own: the ready-made app the browser launched
  (384 MB) was still running when the Compose import asked for 512 MB more, and Bridge rightly refused it for want
  of memory in the test VM's 1.5 GB; the release switch and the timers' deploys after it had no room for a second
  copy either. Each browser launch is now taken off again once its journey has checked it, the Compose import asks
  for 128 MB a service, and `poc/realistic.sh` removes any launch a journey left before the switch. The switch test
  now fails when the switch command fails or no request reached the new release, and says what the command said;
  the timers test says why a reconcile did not apply a commit, and counts only units that failed during its own
  manual operations.
* **Found by the release gate (round 4), fixed before release (R11-41 to R11-43).** A CI upload whose connection
  dropped in the middle of a part could not carry on: the intake answers a part sent again from the old offset with
  where it has got to (409), but it refused the part before reading it and closed the connection with it unread, so
  the client's send failed before it saw the answer, at every try (R11-41, low; the install test's unit suite met it
  as a broken pipe on a two-byte part). A refused part of a signed-in upload is now read before the answer (up to a
  whole part, 95 MiB, within 60 s; anyone else's up to 64 KiB, within 5 s). `test_intake.py` (2 new tests, both fail
  on the round-4 tree). Bridge's live traffic picture was empty for a frame each time the overview drew it again
  (when traffic data arrives, and every 10 s): it now starts from the width it was last drawn at (R11-42, low). The
  overview transferred 127.4 KB against its budget of 120 KB, unnoticed because the browser check counted the font
  only when it had arrived before it looked (R11-43, low): the Deployments, Activity, Doctor, Access and AI client
  pages come with the pages loaded on demand (`pages.js`), and the overview now transfers 115.8 KB.
  `test_console_ui_regressions.py` (2 new tests, both fail on the round-4 tree) sums what Bridge serves for the
  overview, the way it serves it, and `tests/browser/ui_regressions.js` counts the empty frames (4 in 11 s before, none
  after). The browser journeys start a new launch for the ready-made app and the Compose import, and the gate's
  realistic suite runs the release switch and the timers whenever the wizard's launch went live.
* **Found by the release gate (round 3), fixed before release (R11-31 to R11-34).** The broker's own user reads
  /etc/paas through the entries bootstrap sets there, and a file root replaces is a new file without them: after
  `pctl notify --set` or `pctl ingress --apply` rewrote platform.toml, the broker, which reads it at every start,
  could not start (Bridge down until the next upgrade); `pctl access enable` made /etc/paas/access and its state
  unreadable to it, so private access over WireGuard failed (421 for the Bridge name, 403 "origin not verifiable": 4 of
  the gate's 9 private-access checks); web sign-in's state likewise (R11-31, high: availability). Root now gives each
  file it writes there, and a directory of the plan made after bootstrap, the entries bootstrap gives them; enabling
  WireGuard access restarts Bridge, as web sign-in does, so a running broker learns the name; an unreadable access
  state turns private access off instead of stopping the broker. `tests/unit/test_broker_etc_rewrite.py` (5 of 7 fail
  on the round-3 tree, with the real broker user). `pctl events export` failed on Debian 12, whose journalctl (systemd
  252) refuses an ISO time: it now passes "@seconds", resolves relative times ("30 days ago") with systemd-analyze
  and cuts the journal and the file by the same window (R11-32, low; 4 new tests in `test_auditlog.py`, all fail on
  the round-3 tree). A new install has no backup target until its owner sets one, and the nightly backup failed every
  night: the doctor called it a failed job (high) and the owner's alerts said so (R11-33, low; the Debian install met
  it when the timer fired during the run). The nightly unit now does nothing and succeeds until a target exists, and
  the doctor says "Backups are not configured" (medium); `pctl backup run` by hand still refuses
  (`test_backup_unconfigured.py`, 4 of 5 fail). Bridge: "g a" opened Ask instead of Activity, the overview's live
  traffic map was marked as an image while it holds a link per app (screen readers announced none; axe:
  nested-interactive), and the scheduled jobs' timer was listed by its id (R11-34, low; `test_console_ui_regressions.py`,
  3 of 4 fail). The browser journeys' checks follow four elements renamed or added since 0.20, and the install test no
  longer needs jq, which a fresh Debian 12 lacks.
* **Found by the release gate (round 2), fixed before release (R11-24 to R11-26).** The broker's own user met two
  more of root's trees on the gate's installed server that the sandbox did not have. Bridge's deployments page asked
  whether root's feed for the image intake exists (root's, for the intake's group only): Python refuses to answer
  that for anyone else, and the page answered 500 on every installation (R11-24, high: availability). It now reads
  what root's autodeploy run records each minute: whether the feed is published, and each intake app's last upload,
  without its token. Ready-made apps already fetched showed as "not fetched": the registry answers root and the
  intake only (R11-25, low); Bridge now reads root's record of its verified fetch (a launch is still checked by root,
  against the registry). The setup guide counted a standalone server's desired state wrong: the broker could not open
  root's own state repository (R11-26, low); it now has a read entry on it (it reads the clone root makes of it
  already) and git names it safe. The crypto posture's tunnel line no longer runs `pgrep -a`, which looked into
  every process's descriptors (refused for root's; harmless). `tests/unit/test_installed_reads.py` (13 tests, 12 fail
  on the round-2 tree); the broker-user test binds scratch copies of these trees too (5 of 8 checks on the round-2
  tree, 8 of 8 now).
* **Found by the release gate (round 1), fixed before release (R11-20 to R11-22).** On installed servers the
  console broker's own user could not open root's state repository, below root's 0700 git home: Bridge's overview,
  deployments, doctor and app settings answered 500 on every installation (R11-20, high: availability). The broker
  read it as root up to 0.23, and the sandbox's broker-user test had no git home. The broker now reads the state
  repository and traverses the git home above it, nothing else there; root clones into a directory that already
  carries that entry, and an upgrade's bootstrap gives it to an existing clone. A second bootstrap run set 7 of the
  broker's entries again each time, because its chmods set the ACL's mask (R11-21, low): it keeps the mask now.
  metrics.db, made by sqlite 0644, gave the broker read only where it is given read and write (R11-22, low): root
  makes it first. `tests/unit/test_installed_layout.py` (12 tests, all fail on the round-1 tree); the broker-user test
  now builds root's trees as an installer does (3 of 8 checks fail without the fix). The gate's own harness: the
  realistic tests on the installed host run with the host's timers paused (its watchdog removed the tests' containers
  as belonging to no release of its own, mid-test: jobs_e2e and replicas_e2e; reproduced here with that clean-up
  running beside them), the broker-user test runs where /etc/paas exists (in its own mount namespace), the boundary
  test no longer counts the fixture's own health check as a teardown hook, T39 prints "no" for a refused write (dash
  ended the shell first) and T01 and T39 log what changed or what is missing.
* **Security (R11-16): a repository or mirror cannot take a server back to an older signed release.** git verifies
  a tag's signature, not that the signed tag is the one its name says: a newer tag name moved onto an older release's
  signed tag verified, and `install.sh --upgrade` and `get.sh` installed the older release; a mirror that dropped its
  newest tags made an older release the newest. Now a signed tag must name itself and its release's version, the
  upgrade refuses a release older than the one running and `get.sh` one older than the release it comes from, unless
  `--allow-older` (a moved name is refused even then). `get.sh` also runs again after an earlier run refused its
  release (it reported "local changes" in its own clone). `tests/unit/test_release_rollback.py`. Upgrade note: going
  back on purpose (`install.sh --upgrade --to vOLD`) now needs `--allow-older`.
* **Console broker (A-BROKER-UID step 3b): it runs as its own user, with no capability.** The unit runs as
  `paas-broker` with an empty capability bounding set (0.22.0: root with CAP_CHOWN, CAP_DAC_OVERRIDE,
  CAP_DAC_READ_SEARCH, CAP_FOWNER and CAP_KILL), so outside what `pctl broker-access` gives it, file permissions apply
  to it like to any user. Host control and the Docker guard listen for its group (`root:paas-broker 0660`; bootstrap
  makes a changed socket again and restarts the broker after its ACLs are set), and host control accepts root and
  that user only. An app's logs come through host control, which runs one journalctl shape and has root redact the
  running release's secret values before the answer leaves; nothing is shown if it cannot. The repository parser
  always runs in a transient unit as nobody; drift, the offsite copy's status, the count of encrypted files and
  WireGuard's peers are root's records (WireGuard's peers need CAP_NET_ADMIN, which the 0.22 broker lacked too); the
  direct-HTTPS check reads listeners by uid. The proxy writes its access log 0640 so Bridge's traffic view can read
  it. The doctor reports what root's hourly `broker-access check` finds. `tests/realistic/broker_user_e2e.py` runs
  Bridge's requests as root with 0.22's capabilities and as the new user with none (8 of 8 checks; 5 of 8 on the tree
  before), `edge_log_mode_probe.py` checks the pinned Caddy's log mode; both run in the gate. Acceptance T40 checks the
  running unit on the gate VM. Upgrade note: an access log the proxy made 0600 before is opened to the broker by
  `pctl broker-access apply`, which the upgrade runs.
* **Security (R11-15): importing a build costs root what an image costs.** The build worker read the build VM's
  image archive index whole, followed any number of nested manifests and read QEMU's monitor lines to their end: a
  build VM whose guest was taken over could run it out of memory. Indexes and monitor lines are now at most 1 MiB, an
  archive names at most 256 manifests and holds at most 100,000 entries. `tests/unit/test_build_archive_cost.py`.
* **Security (R11-14): root's units have a home of their own.** Thirteen root units ran with HOME=/var/lib/paas,
  the state tree the broker writes, and the tools they run read their settings from $HOME: a `.pth` file left in
  `~/.local` ran as root at the hourly audit (ufw is a Python program), `~/.curlrc` made the build worker write any
  file, `~/.popt` made the standby shipper's rsync run a command, `~/.gitconfig` ran one through git. Root's units,
  Bridge's root commands and the scheduled jobs now run with HOME=/var/lib/paas-home (root's, 0700) and
  PYTHONNOUSERSITE=1, curl reads no `.curlrc`, and the doctor reports such files left in the state tree.
  `tests/unit/test_root_home.py` fails on the old code; acceptance T41 checks it on the gate VM. Needs a broker taken
  over first; live 0.22.0 has the old units. Upgrade note: restic's cache follows $HOME unless backup.env sets
  RESTIC_CACHE_DIR, so the first backup after the upgrade rebuilds it; an old one in /var/lib/paas/.cache stays
  until removed.
* **Security (R11-13): what root's readers parse costs what they return.** Root's readers of the broker's records
  were bounded in bytes, not in parse cost: 64 MB of short lines planted in a history cost the root process that
  read it 2.7 GB and 26 s, and a deeply nested line stopped the audit export. Line records are now read from their
  end, a strict reader refuses a file with more lines than root writes, a JSON file over 1 MiB that could make more
  than 2 million values is refused before parsing (`safefs.load_json`, `pctl.read_json`), and nesting too deep is a
  ValueError (`safefs.loads`). The same history now costs 8 MB and 0.03 s. `tests/unit/test_record_parse_cost.py`
  fails on the old code. Needs a broker taken over first; live 0.22.0 has the old code.
* **Security (R11-12): root no longer reads through a link in the broker's trees.** Root read its state files by
  name, so a link the broker left at one had root read a file the broker cannot read; the autodeploy timer then
  merged it into the record it wrote after a failed check, which put the registry token (hidden from the broker) in
  the state tree. Every read below the broker's trees now opens its directory without following a link and refuses
  a link, a FIFO or a device (`safefs.open_read`, behind `pctl.read_json` and 183 former reads by name);
  `tests/unit/test_no_raw_reads.py` lists the rest with their reasons. Needs a broker taken over first; live 0.21.0
  and 0.22.0 have the old code.
* **Security (R11-11): root no longer chmods or chowns through a link in the broker's trees.** Root made
  directories there with `mkdir(exist_ok=True)` and then `os.chmod` / `os.chown` by name, which follow a link: a
  broker taken over that left one had the autodeploy timer chmod its target 0700 within a minute (`/usr` or `/etc`
  among them, which stops every service not running as root), every boot chown it to the proxy's uid, a service's
  creation chmod it and write the sealed password into it. The `/etc/paas` directories the broker writes were not
  treated as its at all. Every such change is now made on a descriptor reached without following a link
  (`safefs.ensure_dir`, `set_file`), those `/etc/paas` directories are registered with the state and run trees, the
  temporary import login moved to `/run/paas-import`, and `tests/unit/test_no_raw_chmods.py` lists every remaining
  chmod or chown by name with its reason. Needs a broker taken over first; live 0.21.0 and 0.22.0 have the old code.
* **Security (R11-10, high): root parses Compose files where nothing of the broker's reaches.** Every deploy rendered
  an app's `compose.yaml` in a fresh directory below `/run/paas-sandbox`, which the console broker's unit lets it
  write: a broker taken over could swap the file between root's copy and the parser's read (20 of 20 runs with the
  real Docker CLI), so root deployed a Compose file nobody signed for an app with its secrets, or leave links there
  that root wrote and chmodded through. Root now parses in `/run/paas-parse`, its own; the broker in its unit's
  RuntimeDirectory. The Supabase drill and key generation no longer make temporary directories in the broker's trees.
  `tests/realistic/parse_swap_e2e.py` runs in the gate. Needs a broker taken over first; live 0.21.0 and 0.22.0 have
  the old code.
* **Console broker (A-BROKER-UID step 3a): a user of its own, given root's files by ACL.** Bootstrap makes the system
  user `paas-broker`, and `pctl broker-access apply` gives it what Bridge uses of the state, run and build trees and
  of `/etc/paas` with POSIX ACLs (default ACLs carry them to what root makes later); `pctl broker-access check` lists
  what is missing or too narrow. The proxy's admin socket, the apps' secret values and the services' runtime files are
  kept from it; the proxy's route files and default pages it reads, never writes. New files in a shared tree get their group bits (the ACL's mask) only
  where an ACL is there to hold them. Acceptance T39 checks the user on the gate VM.
* **Security (R11-9):** root's `pctl console` made and chmodded `/run/paas/console` by name: with a link left there by
  a broker taken over, an admin minting a sign-in link chmodded any directory 0700 (and on 0.21.0 wrote the session
  list into it). Now reached and written without following links. Live 0.21.0 has the old code.
* **Console broker (A-BROKER-UID step 2, R11-7): what it can read is a list.** Its unit hid named files and left it,
  as root with CAP_DAC_READ_SEARCH, every other secret of the host: the password hashes, the SSH host keys, the
  private keys of the Bridge certificate and of the direct-HTTPS proxy with its ACME account, the registry login,
  WireGuard's keys, the standby's key, and the build VM's SSH key and QEMU monitor socket. `/etc/paas/keys` is now an
  empty directory in its namespace with only the nine entries Bridge uses bound into it, and those secrets are hidden
  by name. Bridge reads the public half where it asked whether a private key exists, and the SSH posture is root's
  reading of `sshd -T` from the last two hours (`pctl metrics collect` records it). `tests/unit/test_broker_view.py`
  keeps the list and the code in step; acceptance T35 plants a key, a file beside the build key and a listening socket
  beside the monitor, and checks the running broker sees none of them. Needs a broker taken over first; live 0.21.0
  and 0.22.0 have the old unit.
* **Measurement (R11-8):** `tools/arch/reach.py` now follows a module a method hands back; Bridge's integration routes
  were counted at a few lines each, and every figure for the broker's routes together was about 230 lines low
  (`release/evidence/apex3/reach-accessors.txt`).
* **Release gate (V-REALISTIC-GATE): every realistic test runs in the gate, or says why it cannot.**
  `tests/realistic/manifest.json` gives each file in `tests/realistic/` a place: 24 run as steps of their own in the
  install test on Ubuntu 24.04 and Debian 12, against the installed host's systemd, journald and its own dockerd
  (userns-remap); 4 run on the acceptance VM after the reboot (`poc/install-test.sh --realistic`: the browser launch,
  the release switch under live traffic, the timers, the vault, private access); 2 are left out with the reason and
  what covers them instead. `tests/realistic/run_gate.py` runs each with a timeout and judges it: it passes only when
  it exits 0, prints JSON, no line says `"ok": false` and none says it skipped. The gate seals each machine's results
  into the evidence, and `tools/release/evidence.py check` refuses evidence in which a placed test did not run or
  failed. The docker guard test is now one of those steps. A re-run of the gate in the same results directory no
  longer passes an earlier seal to the new one as a suite, and takes the measurements of this run only.
* **Fixed: two realistic results that proved nothing (R11-5, R11-6).** `backup_manifest_e2e.py` (the restore test
  against a broker that writes the manifest) had failed 3 of 5 cases since 0.23's foreign-path check, for a reason
  in the harness, and nothing ran it. `vault_ps1_signer.py` (Restore-Vault.ps1 against a forged manifest) printed its
  three runs with no verdict: it now checks each (0.22.0: 1 of 3; this tree: 3 of 3) and refuses to run without
  PowerShell or age 1.3+. `poc/realistic.sh` never read `switch_test.py`'s `"ok": false`: it does now.

* **Security (A-BROKER-UID step 1): the console broker no longer holds the host's age identity.** That identity
  decrypts every app's secrets and every service's admin password, and the broker read it for three things. The
  integration store now has its own key (`/etc/paas/keys/integrations.agekey`, made by bootstrap, which moves an older
  store to it once with `pctl integrations rekey`; after that the host's key never opens anything in the store, the
  broker writes that directory). Log redaction in Bridge takes the values root wrote for the running release on
  tmpfs. A Valkey service's health in Bridge shows root's reading from the last minute (`pctl metrics collect`), and
  says when there is none. The broker's unit hides `host.agekey`. **After upgrading, make a new recovery kit**
  (`pctl recovery-kit --to <your key>`): it carries the store's new key, and Bridge shows the old kit as out of date.

* **Fix (R11-2, medium): root wrote the integration store through a link the broker could leave.** Root's
  `age -o /etc/paas/integrations/<id>.tmp`, chmod and rename followed a link at that name in a directory the broker
  writes, so a broker taken over could make the next `pctl integrations connect` or `check` (or `pctl notify
  telegram`) run as root overwrite any file with a ciphertext and make it 0600. The ciphertext now comes back on
  age's standard output and is written with safefs; reads do not follow links either.

* **Fix (R11-4, high): root wrote by name in the `/etc/paas` directories the console broker writes.** The deploy
  keys' `known_hosts` was rewritten through `known_hosts.tmp` with every line the broker had put in it, so a link the
  broker left there made an admin's `pctl repo trust` or `pctl repo connect` write the broker's command into root's
  shell start-up file (reproduced: the next shell ran it); autodeploy does the same write every minute when a built-in
  host is missing. The tunnel token, the web accounts' lock file and a new deploy key had the same flaw. All of them
  now write with safefs and read without following links, and the unit test that lists root's writes by name checks
  that no write it calls root-only is in a directory the broker can write (two of its reasons were wrong).

* **Fix (R11-3, medium): root's tools wrote their outputs in the build tree through links.** ssh-keygen (the build
  keys), curl (the cloud image), qemu-img (the base and the builds' disks) and cloud-localds wrote by name in
  directories the build VM's user and the console broker write, so a link there made root create or truncate
  another file and give the disks to the build user. Each tool now writes into a fresh directory only root can write
  and the file moves into place; the guest's console is read without following a link; and the broker's unit no
  longer writes `/var/lib/paas-build` at all (Bridge only reads it).

* **Security (A-CONSOLIDATE step 3): Bridge no longer signs the desired state in the broker.** An app's settings, an
  environment's clone, a Compose import and a launch from a repository, and the reviews before them, run as root
  units (`paas-bridge-settings-apply-*` and so on, through host control), with the request on the unit's standard
  input; root proposes again and checks everything again before it commits. The broker's unit hides
  `/etc/paas/keys/state-signing`, the key reconcile trusts: up to 0.22.0 a broker taken over could sign any commit
  with it, here or anywhere it copied the key to. Every POST route of the broker together now reaches 4,214 lines of
  `pctl/` (11,642 on 0.22.0), 2,354 without the analysis of a repository, which stays in the broker because it parses
  untrusted input. Acceptance T35 drives a settings review and apply through the real broker.

* **Fix (R11-1, low): a Compose file of more than about 4 KB can be imported from Bridge.** The import routes'
  schema took a 64 KB file, but the front and the broker refused any body over the 4 KB default with 413 "body too
  large". Each route with a long field now takes a body of twice that field plus room for its options.

* **Performance (P-MEM-1): every command starts from cached bytecode; the 0.22 "memory regression" explained.**
  0.22.0's evidence showed the platform's memory without Docker 51 % above 0.21.0's (Ubuntu 116.7 to 176.3 MB). The
  code did not grow: the gate's round 2 added a request to Bridge (the R9-8 check) just before the measurement, and
  the console front and broker it started, 59.7 MB, had never been running when earlier gates measured. Looking
  into it found two real costs. Python never caches the bytecode of the file it runs, and the installed commands
  were links to the modules themselves: every `pctl` command and timer run compiled pctl.py's 6,000 lines, and so
  did each start of the broker, the Docker guard and hostctl. Every command now starts from `pctl/entry.py`, which
  loads its module from the bytecode the installer writes (`compileall --invalidation-mode checked-hash`, checked
  against the source's hash). Measured on one machine (`tools/bench/startup.py`, 0.22.0 against now): a command's
  peak 42.7 to 22.7 MB and its CPU 0.18 to 0.11 s; the Docker guard and hostctl 68.4 to 28.2 MB; the console front
  and broker 56.6 to 30.6 MB (0.21.0: 42.2 MB, 67.6, 56.3). And the footprint never counted the Docker guard, which every timer's docker call keeps running,
  nor hostctl or the metrics export: `tools/bench/footprint.py` now counts every resident `paas-*` unit, names each,
  and the gate measures two states (at rest, Bridge open) against `release/footprint-budget.json`; a figure over its
  limit fails the gate (docs/footprint.md). `pctl doctor` says when the bytecode is missing or stale. The unprivileged
  front, intake and metrics export still import the standard library alone, and `import pctl` in a run is the running
  module, no longer a second copy beside it. Upgrading: nothing to do; the installer writes the bytecode and relinks
  the commands, and `host/uninstall.sh` now removes all five links.
* **Architecture (A-CONSOLIDATE): Bridge's changes to what runs are made by root, not inside the console broker.**
  A rollback, a canary's promote or abort, and a request an agent prepared and a person confirmed used to run the
  whole deploy engine inside the broker's process. Each now runs as its own transient root unit,
  `paas-bridge-<action>-<id>.service`, started through host control (`pctl --json bridge ...`, one fixed shape per
  action, `pctl/rootcall.py`); the broker checks the person, their role and the typed confirmation and reads the
  answer back. Measured on a static call graph (`tools/arch/reach.py`): the code these three routes can reach in the
  broker went from 3,351 lines to 204, and no function of the console's modules reaches the deploy engine any more
  (`tests/unit/test_arch_reach.py` keeps it so). Bridge shows the same answers, including the database comparison
  of a held rollback; the run's log lines are in the broker's journal, and `journalctl -u 'paas-bridge-*'`
  shows when each ran. On a host without systemd (`pctl serve` on a
  development machine) Bridge cannot make these changes; `sudo pctl rollback` still can.
  The same now holds for Bridge's backup run and check, a stateful service's creation, backup and restore drill, and
  the vault's push: restic, `pg_dump` and the containers they start run in root's unit, under the same locks as
  before, for up to 59 minutes. Those five routes went from 4,050 lines to 1,099, every POST route together from
  9,910 to 7,175 (0.22.0: 11,642). The acceptance suite checks a backup check through the real broker.
* **Reliability (R10-6): a deploy cut off in its switch could leave an app serving a failing release, or nothing.**
  Found by model-checking the deploy journal on the real code (`tools/model/deploy_model.py`: a deploy cut off before
  each of its effects, then the watchdog, a reconcile or boot). A deploy killed or cut off by a power loss after the
  new release started was finished when its containers were healthy to Docker, but a release without a health check
  of its own is healthy whatever it answers: one that answered 500 became active, which the deploy's own check
  through the edge would have refused (1,650 of 10,808 runs on 0.22.0). And a recovery while the proxy was down left
  its route on a release it had just torn down (or moved it to one), until something else applied the routes: the
  app answered 502. Now an interrupted switch is committed only when the edge answers 200 from the new
  release, checked again; without that evidence it is undone and the next reconcile deploys it again. Recovery writes
  the routes whatever the proxy's state, and the watchdog puts any live route back on the release `active.json`
  names (`routes.converged` event). Upgrading: nothing to do.
* **Reliability (R10-7, low): two failures after a power loss could leave an app down until someone ran
  `pctl boot`.** Secret files live on tmpfs; docker.service writes them again before Docker starts the containers,
  and when that fails (it may: it never keeps Docker down) Docker cannot start a container whose secret file is
  missing (measured: `release/evidence/review10/docker_tmpfs_secret-sandbox.txt`), and the watchdog's restarts
  cannot either. Only boot brought it back, and boot stopped at its first error, the edge proxy, before any app,
  and ran once. Now boot starts the data services and apps even when the edge does not start, writes the routes
  for when it does, and fails, so systemd runs it again (`Restart=on-failure`, bounded); the watchdog starts a
  release whose secret files are missing with its files written again. New event and notification:
  `boot.edge_failed`. Upgrading: nothing to do (the upgrade installs the new unit).
* **Security (R10-8, high): a vault restore could take a vault the console broker wrote, recovery kit included.**
  A restore took the newest manifest it could open, signed by any key or by none, unless `--signer` was given; and
  the broker could read the key that signs the server's manifests, so even `--signer` took one it signed. The kit in
  a manifest holds the restic password, the host's keys and the steps a new machine follows: a broker taken over,
  which can decrypt the bot token and knows the owner's public key, could hand the next machine a vault of its own
  (reproduced on 0.22.0 with the real age, restic and ssh-keygen: `tests/realistic/vault_plant_e2e.py`). Now the
  broker's unit hides the signing key (Bridge still shows its fingerprint), an unsigned manifest is always refused,
  and every restore names its signer: `vault_restore.py fetch|folder|mirror` refuse to start without
  `--signer SHA256:...`, or `--any-signer`, which prints the key that signed before anything else
  (`Restore-Vault.ps1`: `-Signer` or `-AnySigner`). The recovery kit's `RECOVERY.md` records the signer.
  Upgrading: write down the manifest signer from `pctl vault status` (or Bridge > Recovery) if you use the vault,
  and make a new recovery kit (`sudo pctl recovery-kit ...`) so it records it; scripts that call `vault_restore.py` need
  `--signer`.
* **Security (R10-5): the console broker could plant a backup snapshot that a recovery restores as root.** The
  broker could read the backups' password and the repository's credentials (`/etc/paas/keys/restic.pass`,
  `/etc/paas/backup.env`, and root's copies of `/etc/paas`). With them anyone can write a snapshot of any path, and
  it becomes the newest; the recovery kit restored the newest snapshot whole onto `/` of the new machine, so a
  broker taken over could leave a cron file for the machine that replaces the one it was caught on, and the restore
  test called a forged snapshot proven (reproduced on 0.22.0 with the real restic:
  `release/evidence/review10/backup_plant_e2e-0.22.0.jsonl`). The broker's unit now hides these files, the upgrade
  moves the copies 0.21.0 and older left in `/var/lib/paas/upgrades` to `/var/lib/paas-upgrades/legacy` (nothing is
  deleted), and Bridge shows root's record of the backups (`pctl backup facts`, refreshed after every backup, check
  and restore test and hourly). `pctl backup restore-test` refuses a snapshot holding paths the backup never takes,
  and the kit's steps restore only `/var/lib/paas` and `/etc/paas` of a snapshot that holds only the platform's
  paths. Upgrading: nothing to do; if a recovery kit is printed or stored, make a new one (`pctl recovery-kit`) for the
  new steps. With R2 connected the broker can still delete the bucket's objects: the bucket lock protects them.
* **Security (R10-4, found before release): the ledger's journal witness believed any local sender.** Every process
  on the host can write to the systemd journal. The first version of the witnesses (unreleased) took a `done` record
  from anyone who sent one with the right fields, so a process of the console's front, the build user or a parser
  sandbox (nobody), or the broker, could make the next deploy skip a release command that never ran (reproduced with
  a real journald: `release/evidence/review10/ledger_witness_e2e-d59b3d2.jsonl`). A journal record now counts only
  when journald stored uid 0 and a unit other than the broker's for it, and the ledger is no longer written inside
  the broker at all.
* **Security (R10-2, closes most of R9-6's residual): the release-command ledger is witnessed where the console
  cannot write.** The ledger is in the state tree, which the console broker writes: a broker taken over could delete
  it with the release history, or rewrite its last line, and a finished migration ran again on the next deploy or
  rollback (reproduced on 0.22.0 with a real journald: 6 of 6 tampering cases). Every transition now also goes to
  root's mirror, `/var/lib/paas-ledger/<app>/<env>.jsonl`, and to the systemd journal (`SYSLOG_IDENTIFIER=paas-ledger`,
  with its sender). A witness that says the command finished skips it whatever the file says; one that disagrees with
  the file, or cannot be read, holds the deploy for a person (`pctl release-step APP ENV rerun|done --release ID`).
  The witnesses never make a command run, and a start root's mirror cannot record is refused (docs/jobs.md).
  Nothing to run on upgrade; records from before it are the file's alone.
* **Verification: the release-command ledger is model-checked on its real code.** `tools/model/ledger_model.py`
  explores every sequence of deploy outcomes, crashes, container exits, garbage collection, a person's decisions,
  tampering, journal rotation and forged journal records up to a bound (296 639 states at 7 events) and checks
  that a finished command is never run again, a cut-off one never before a person decided, and one that never
  finished is never skipped as finished. It found two bugs in the first versions of the witnesses before release
  (R10-3: a person's decision was accepted while the command still ran; R10-4: a forged record was believed);
  depth 5 runs with the unit tests.
* **Uninstall (R10-1): `--purge-data` deletes every directory of the platform.** Up to 0.22.0 it left the root-only
  directories beside `/var/lib/paas`, among them `/var/lib/paas-upgrades`, which holds copies of `/etc/paas` with its
  keys, and `/var/lib/paas-git`. It now removes `/var/lib/paas-*`, `/var/lib/private/paas-*` and `/run/paas-*` too.

## 0.22.0

A fourth review of the trusted core with the console broker assumed taken over (docs/threat-model.md, Review #9):
seven findings, each reproduced on 0.21.0 and covered by a test that fails there, two of them high (root's scripts
and root's locks below the broker's trees). Alongside: canary objectives, `pctl export`, a journald copy of the audit
events, TLS measured from the server's side, and the first benchmarks (docs/benchmarks.md).
Upgrading: nothing to run first. After the upgrade, only root and the intake reach the image registry on
127.0.0.1:5000 (anything else that pulled from it directly now gets a refused connection); the first restore test
reports "not verified" until the next backup; copies of `/etc/paas` and network-change records made by earlier
upgrades stay in `/var/lib/paas/upgrades/` and `/var/lib/paas/net-changes/`, are no longer read, and hold old secrets:
delete them once you no longer need them; the journal copy of events starts with the first event after the upgrade.
The upgrade's second half is the new version's own, so this upgrade already holds the platform's timers while it
replaces the control plane (a scheduled job due in those seconds is recorded as missed) and goes back if Bridge
answered before and does not after.

* **Security (R9-1, closes R3-3 for every account but the intake): the image registry answers root and the intake
  only.** The registry on 127.0.0.1:5000 has no accounts, and on 0.21.0 every account on the host reached it: the
  read-only agent account, cloudflared and the ingress proxy could list every app's repositories, pull every image
  and start blob uploads (reproduced with real Docker; with Docker's defaults, containers on the default bridge
  too). An nftables table now refuses new connections to that port on loopback and into the default bridge for
  every uid but root and `paas-intake`. It loads before Docker starts (`paas-registry-fence.service`), again at boot
  and before `pctl setup` starts the registry; `pctl registry-fence status` shows it and `pctl audit` reports a
  registry running unfenced. The intake keeps access to every app's repositories (docs/threat-model.md, Review #9).
* **Backups (R9-2): the restore test checks the manifest made with the snapshot, not the live one.** 0.21.0 compared
  the restored files with the manifest in the state tree, which the console broker can write: emptied, it made the
  test report a proven restore that checked nothing; pointed at a path with `..`, it read a file outside the
  restore. Each snapshot now carries root's SHA-256 of its manifest as a tag; the test restores that snapshot, uses
  its manifest only when the digest matches and only for files inside its volumes. Upgrading: the first restore
  test after the upgrade reports "not verified" until the next `pctl backup run` (the nightly one at the latest).
* **Jobs (R9-3): a run stopped because its release was retired is `interrupted`, not `failed`.** A deploy, teardown
  or GC that retires a release stops the scheduled jobs still running on it; 0.21.0 recorded those runs as failures
  and raised `job.failed`. They are now recorded as interrupted with the reason, raise `job.interrupted`, and are
  not run again. GC now also settles a release command's outcome before it removes the container (R8-4 did this for
  teardown only).
* **Security (R9-4): the upgrade, the installer and the maintenance window no longer trust the state tree.** The
  console broker can write `/var/lib/paas`, and 0.21.0's scripts used it as root's own: a failed upgrade put back
  whatever copy of `/etc/paas` it found there (a replaced one chose the trusted release keys), the pruning of old
  copies split names on spaces (a planted name deleted a directory in the folder the upgrade was started from), and
  `install.json`, `maintenance.json` and bootstrap's `chmod` followed planted links, `net-safe-apply.sh` kept the
  netplan file its rollback installs there, and a FIFO in place of `automation.json` made every upgrade's bootstrap
  wait for ever. Copies of `/etc/paas` now live in `/var/lib/paas-upgrades` (root's only) and are put back only with
  the digest they had when made; network-change records live in `/var/lib/paas-net-changes`; every record is written
  to a fresh name and renamed, and state JSON is read without following links or waiting on FIFOs. Upgrading: copies
  made by earlier upgrades stay in `/var/lib/paas/upgrades/` (and `/var/lib/paas/net-changes/`) and are no longer
  read or pruned; they hold old secrets, so delete them once you no longer need them
  (`sudo rm -r /var/lib/paas/upgrades /var/lib/paas/net-changes`).

* **Security (R9-5): root's locks, appends and scratch files below the broker's trees.** The minutely autodeploy
  opened its lock in the run tree with `"w"` by name: a link there made it truncate any file root may write,
  database files in Docker's volumes included. The hourly host self-test wrote 16 and 64 MiB through fixed names in
  the state tree, opened with `O_TRUNC`. The job runner, the route switch and the signals cache followed links to
  create their locks, and a FIFO where root appends events or takes a lock made the watchdog, reconcile and every
  deploy wait for ever. Locks and appends now go through safefs (no links, regular files only, never blocking on
  a FIFO), the self-test makes fresh files, and the remaining small state reads are bounded. A unit test now parses
  every module and fails on a new open for writing that is not listed with a reason. Nothing to run on upgrade.
* **Safety (R9-6): an unreadable release-command ledger is no longer read as empty.** A ledger past the reader's
  bound, or a FIFO or directory in its place, read as "never ran", so a finished release command (a migration) could
  run again on a re-deploy or rollback; an unreadable release history did the same. Both now hold the step for a
  person. The ledger is compacted (newest entry per release, decisions unchanged) instead of growing for ever;
  record rotation reads only the end of a file and never through a link; the backup manifest and job histories are
  read the same way; backup, drill and import records are cut at 4 MiB. Nothing to run on upgrade.
* **Recovery (R9-7): point-in-time base backups finish on a database that keeps writing.** 0.21.0 took them with
  `pg_basebackup -X fetch`, which collects the WAL of the backup at its end; a checkpoint meanwhile could remove it,
  and the backup failed (measured from 192 MiB with steady writes, and at 1.3 GiB in the restore benchmark). Nothing
  was lost, but the nightly base stopped renewing. Base backups now stream their WAL through a temporary slot
  (`-X stream`); restore and the standby unpack it with the base, which stays usable without the archive. Nothing to
  run on upgrade; bases made by 0.21.0 and older still restore.
* **Canary: an objective of the release's own.** `canary_slo_error_rate` and `canary_slo_p95_ms` set an absolute
  5xx rate and p95 latency that a canary must keep, even when the previous release was just as bad. A breach needs
  evidence (an exact binomial test, held to p < 0.001 per look so that a canary exactly at its objective is stopped in
  under 1 % of runs, measured by `tools/bench/canary_sim.py --objective`) and retreats as a regression does. Without
  these settings nothing changes (docs/canary.md).
* **Export: `pctl export --to DIR`.** One directory with every app's configuration (the state repository as a git
  bundle, each environment's applied release), every PostgreSQL database as plain SQL with its roles, Valkey as RDB
  and every backed-up volume as tar, a manifest with SHA-256 for every file, and a statement of where this server's
  data lives and where copies go. Secrets stay encrypted; the keys are only in the recovery kit (docs/export.md).
* **Audit: every event also goes to the systemd journal, and `pctl events export` reads it back with its sender.**
  events.jsonl is in the tree the console broker can write; journald adds the sending process, user and unit, which
  a sender cannot set. The export (admin) lists each event with its source and reports events only the file has
  (added afterwards) and events only the journal has (removed from the file) (docs/audit.md). Nothing to run on
  upgrade; the journal copy starts with the first event after it.
* **Benchmarks: the Docker guard's cost and point-in-time restore times.** `tools/bench/guard_overhead.py` and
  `tools/bench/pitr_restore.py`, with their method and first numbers in docs/benchmarks.md (taken in a sandbox, not
  on a production server).
* **Crypto posture: TLS is measured from the server's side.** `pctl crypto` used the host's own `openssl s_client`,
  which describes that client (Ubuntu 24.04's OpenSSL 3.0 never offers a post-quantum group). It now sends the
  ClientHello a current browser sends and reads the group Bridge picks (`pctl/tlsprobe.py`, no cryptography of its
  own). Measured: Bridge's unchanged TLS code agrees on X25519 on Ubuntu 24.04 and on X25519MLKEM768 on Ubuntu
  26.04; the pinned Caddy agrees on X25519MLKEM768. docs/crypto.md has a post-quantum migration plan per channel.
* **Found by the release gate (round 1), fixed before release (R9-8, R9-9).** The freeze imported `safefs` at the
  top of `console.py`, and Bridge's front, which its unit runs as `python3 -I` from a link, could not start on any
  installation; a test now runs every such entry point the way its unit does, the install test asks Bridge for its
  page, and an upgrade goes back if Bridge stops answering. The upgrade replaced pctl's modules one by one while the
  minutely timers kept firing, so a run in between mixed two versions (a `paas-jobs` run failed); the upgrade now
  holds the timers until it ends. A unit test of the TLS probe used a server setting that Debian 12's Python 3.11
  does not have; it now uses that Python's defaults, which are the same classical server.

## 0.21.0

A third adversarial review of the trusted core with the broker assumed taken over (docs/threat-model.md, Review #8),
and the recovery paths (release command, rollback, point-in-time restore, standby promotion) made to act only on
what they can prove. Fifteen findings, each reproduced on 0.20.0 and covered by a test that fails there.
Upgrading: nothing to run first. The first reconcile after the upgrade clones the state repository again into
`/var/lib/paas-git/repo`; the old checkout `/var/lib/paas/repo` is no longer used (an info finding says it can be
removed).

* **Security, critical (R8-11): root no longer runs git in repositories the broker can write.** Reconcile, the
  build worker and autodeploy ran git in `/var/lib/paas/repo`, `/var/lib/paas/autodeploy/src` and temporary clones
  under `/run/paas`. git runs programs a repository's own config names (`core.fsmonitor`,
  `core.alternateRefsCommand`, `gpg.ssh.program`, `core.askPass`): one line written by a taken-over broker ran a
  program as root outside every sandbox (reproduced: `tests/realistic/git_trust_e2e.py`, 0/4 on 0.20). Root's
  repositories now live in `/var/lib/paas-git`, root's git refuses any repository or local remote below a tree the
  broker can write, and temporary clones use root's own `/tmp`. (pctl/gittrust.py)
* **Security, critical (R8-1): job and release-command overrides.** Their per-run Compose override was written to
  `/run/paas/jobs` and read back by name; a broker that swapped it in between (it won 10 of 10 real races) chose the
  job's mounts and entrypoint. Overrides are rendered into root's private staging folder, and Compose run as root
  refuses any file outside one. (`tests/realistic/apex_boundary_e2e.py`)
* **Security: teardown without Compose (R8-2).** `docker compose down` ran lifecycle hooks from a broker-writable
  `compose.json`, and a hook may be privileged. Releases are now retired by label: stop, remove, then networks.
* **Security: the Docker guard pins what it checked (R8-3).** A request is forwarded to the container id the guard
  inspected, so a container renamed in between is never reached; a missing container is refused (404).
* **Security: writes in broker trees without following links, race-free (R8-12).** Each directory is opened from the
  last with `O_NOFOLLOW`; the build tree `/var/lib/paas-build`, which had no check, is covered: records, logs,
  archives, known_hosts, the worker lock. (pctl/safefs.py)
* **Security: signature checks count only an SSH signature in the commit header (R8-13).** A PGP-signed commit with
  the SSH marker in its message was "allowed signer" once its key sat in the broker-writable keyring. Only
  ssh-keygen's verdict naming an allowed principal counts now.
* **Security: root's own record of the applied commit (R8-14).** It was read from the state tree, so a broker could
  mark an unsigned head "already applied" and reconcile skipped its signature check. Root keeps it below
  `/var/lib/paas-git`; the first run after the upgrade checks the head's signature once.
* **Root's readers neither hang nor crash on planted state (R8-15).** A FIFO or a device link where root reads its
  state blocked the watchdog forever, and deeply nested JSON crashed it; files are now opened without blocking,
  must be regular and at most 64 MiB, and too deep counts as unreadable. Every Python entry point runs isolated and
  every unit with its home in the state tree points Docker's client at `/etc/paas/docker`.
* **Release command outcome before removal (R8-4).** Exit code, out of memory and time-out reach the ledger before
  the container is removed; time-out, OOM, 137 and 143 are "interrupted" and hold for a person instead of counting
  as a failure a redeploy would repeat. (docs/jobs.md)
* **Rollback: unknown is not none (R8-5).** A database binding the target release had that cannot be measured now
  is "unknown" (held, or confirmed by a person), no longer "no database". (docs/rollback.md)
* **Point-in-time restore (R8-6).** No copy-back while an earlier replace is pending or unsettled; journals are
  created exclusively and fsynced. On 0.20 a second restore replaced the live database and lost the first journal.
  (docs/pitr.md)
* **Standby (R8-7 .. R8-10).** Promote restarts a recovering engine that vanished (instead of pointing at `warm`,
  which refuses), reports four readiness levels and says "promoted" only when applications are up, never starts a
  second engine on a data volume another container mounts, and supports fencing: a fence command (STONITH, run
  first, failure stops promote) and a lease that makes a primary cut off from its standby fence itself. Neither is
  proof of exclusive writes against a frozen primary; docs/standby.md says what each covers.
* **Engineering register.** `release/register.json` lists every item of the 1.0 programme with its status and
  evidence; `tools/register.py check` refuses a register that drops an item or marks one verified without evidence,
  and the release gate runs it.

## 0.20.0

A second adversarial review of the trusted core, assuming the Bridge broker is taken over (docs/threat-model.md,
Review #7), and every recovery path made to prove its postconditions. Upgrading servers: run
`pctl docker-guard check` and `pctl service check` first; both list what the stricter rules would refuse.

* **Security, critical (R7-1): root no longer runs release files the broker can write.** The watchdog's revive,
  boot and the job runner ran `docker compose` with `compose.json` and `override.json` from the release folder,
  which the broker can write, and trusted the stored list of host folders. A taken-over broker could make the next
  revive start an app privileged, in the host's PID namespace, with `/` mounted (reproduced on Docker 29.9). Root
  now renders both files itself from the checked release into a root-only folder (`/run/paas-exec`) and re-derives
  host mounts from policy; a release that asks for more than policy grants is not revived and says why.
  (`tests/realistic/broker_tamper_e2e.py`)
* **Root writes no file through a link (R7-2)** in `/var/lib/paas` or `/run/paas`.
* **Service records are checked, not trusted (R7-3).** A record whose image, address, names or limits differ from
  what pctl would have written is refused. New: `pctl service check`. (docs/services.md)
* **Point-in-time resume reports what the catalog shows (R7-4).** It reads the catalog back after acting and keeps
  an "unsettled" journal (critical finding) instead of reporting success; a journal naming another service's
  database is refused; `resume --discard-journal`; settled journals are kept. (docs/pitr.md)
* **Release command (R7-5).** `rerun`/`done` are decided under the lock and refused while the command runs; each run
  records its container, pid and boot, and the container's exit code settles a run whose pctl was killed (the
  container is no longer started with `--rm`, which lost it). (docs/jobs.md)
* **Environment clone reseals secrets (R7-6).** `--secrets copy` produced a file the new environment refused to
  open; secrets are now resealed to the new environment and checked by decryption, live-looking credentials are
  named in the review, and `--drop-secret KEY` leaves keys out. (docs/environments.md)
* **Standby promotion is journaled and resumable (R7-7).** After a promotion the warm timer could start a second
  PostgreSQL on the promoted data; promote now turns it off, holds its lock, and warm refuses. A promotion that
  stops half way resumes from the first step not done; a database counts as promoted only when it says so.
  (docs/standby.md)
* **Canary statistics measured.** `tools/bench/canary_sim.py` simulates canaries through the real test: false
  alarms stay under 1 % despite the repeated looks, so the test is unchanged; results in docs/canary.md.
* **Release gate.** The differential signature tests are required (a missing reference implementation fails).

## 0.19.0

An adversarial review of the trusted core (docs/threat-model.md, Review #6). Upgrading servers: run
`pctl docker-guard check` first; it lists any existing container the stricter guard would refuse.

* **Security, critical (R6-1): the Docker guard reads a body the way Docker does.** Docker matches JSON keys without
  regard to case; the guard did not, so `"hostconfig": {"privileged": true}` slipped past it. Reaching this needed
  a process allowed to use the guard (the Bridge broker) to be taken over first. Bodies of create, update, exec,
  volume and network requests are now rebuilt into one canonical form, checked, and only that form reaches dockerd;
  two spellings of one field, non-ASCII keys and unknown fields with a value are refused. (docs/docker-guard.md)
* **Docker guard: links, existing containers, strict heads.** A bind source with a symbolic link anywhere in its path
  is refused (R6-2). Start, exec, attach, copying files and export are checked against the container they name, so
  a container made outside the policy cannot be started or entered through the guard (R6-3). Request heads must be
  strict HTTP/1.x (no bare LF), inspect errors refuse, remote build contexts and URL imports are refused, and at most
  192 connections are relayed at once. New: `pctl docker-guard check`.
* **A release's command runs once (R6-5).** A ledger records each release command: a rollback, a redeploy or
  reconcile never runs a finished migration again, and one cut off while running holds the deploy until a person
  says `pctl release-step APP ENV rerun` or `done`. (docs/jobs.md)
* **Automatic rollbacks are integrity first (R6-7).** When the database state cannot be compared, the watchdog now
  holds instead of rolling back, and says why. `recovery = "availability"` in an environment keeps the old rule.
  A person's rollback is unchanged. (docs/rollback.md)
* **Canary releases and the database (R6-6).** A promoted canary records the database state, so later rollbacks
  can compare; a retreat reports when the canary's migrations changed the schema the previous release now uses.
* **Canary errors judged by an exact test (R6-8).** The 5xx rule is a one-sided binomial test against the previous
  release (p < 0.01) and works at any traffic size: 10 failures in 10 requests is a regression, no longer "too few
  requests". (docs/canary.md)
* **Point-in-time replace survives a crash (R6-9).** `pitr restore --replace` keeps a durable journal; a replace cut
  off midway is finished or undone by the next watchdog run, and Doctor reports one it cannot settle.
  `pctl service pitr NAME resume`. (docs/pitr.md)
* **Warm standby: no split brain the standby can see (R6-10).** The heartbeat's age no longer trusts the primary's
  clock alone; promote refuses while the primary's public names still answer with a Patuvra release; promote
  revokes the primary's shipping key, and the old primary reports that as a critical Doctor finding.
  (docs/standby.md)
* **Crypto verified against outside vectors (R6-11).** The passkey and sign-in verifiers pass 1,732 Project Wycheproof
  vectors (ECDSA P-256, Ed25519, RSA 2048-4096) with no mismatch, agree with pyca/cryptography on random and mutated
  inputs, and the CBOR decoder survives a fuzzer; all three now run in the unit suite. (docs/crypto.md)
* **Release gate.** The VM gate now also runs the guard's adversarial checks against the test server's real dockerd
  under systemd, and `pctl docker-guard check` on a fresh install.
* Docker guard: the files a Supabase-compatible stack mounts from `/run/paas/svc/<name>` are allowed. 0.18.0
  refused to re-create such a stack (its gateway, auth, REST, storage and TLS parts); servers on 0.18.0 can add
  `bind_roots = ["/run/paas/svc"]` under `[docker_guard]` in platform.toml until they upgrade.
* Release files made on Windows are now byte for byte the ones made on Linux (`tools/release/attest.py`: LF line
  ends in SHA256SUMS, "/" paths in the SBOM).

## 0.18.0 (2026-12-11)

* **Warm standby.** `pctl standby pair` on this server and `pctl standby accept` on a second one: every minute the
  databases' WAL, every 15 minutes the app volumes, images, configuration and state go over SSH to a write-only
  endpoint (pinned host key, pinned source address). The standby keeps each PostgreSQL service replaying, read-only,
  and `pctl standby promote --confirm PROMOTE` takes over in minutes with at most about a minute of writes lost. It
  refuses while the primary is still heard from. Doctor reports a standby that falls behind. (docs/standby.md)
* **Point-in-time recovery for PostgreSQL.** `pctl service pitr main on` archives every WAL segment (at most about a
  minute behind) and takes nightly base backups into a volume of its own that also rides the nightly host backup.
  `pctl service pitr main restore --to 2026-12-11T20:15:00Z` rebuilds the service as it was at that second in a
  throw-away engine with no network, proves it, and only when asked copies one database back, beside the live one
  or in its place with the current one kept. Bridge shows the window. (docs/pitr.md)
* **Clone an environment.** `pctl env clone shop production staging [--data] [--secrets copy]`, or Settings > Clone
  environment in Bridge: a new environment with the same settings, private by default under its own host name, its own
  databases and roles. Secrets only when asked (the same ciphertext, nothing decrypted). With `--data` its databases
  and volumes start as copies of the source's, once, when its first release creates them; a seed never writes into
  existing data and switches the copy's database schedules off. A signed commit on a standalone server, otherwise the
  files and diff to commit. (docs/environments.md)
* **Bring an app over from Fly.io, Render, Heroku, Dokku, Kamal, Railway or Netlify.** Launch reads the deploy file
  the repository already has (fly.toml, render.yaml, app.json + Procfile, config/deploy.yml, railway.json/toml,
  netlify.toml) and carries over the port, health check, start, build and release commands, workers, cron jobs,
  instance counts, memory, volumes, domains, plain variables, secret names and databases (as bound services). It
  shows what carries over, what changes and what is left out before anything is written. `pctl convert PATH`.
  (docs/migrate.md)
* **Replicas.** `replicas = 3` in an environment runs three copies of the routed service behind the edge (least
  connections, a copy that refuses connections is skipped for 10 s, requests retried on another copy). Deploys,
  canaries, capacity admission, the watchdog and Doctor count every copy; the live route files keep switches and
  re-addressing reload-free. (docs/replicas.md)
* **Release command.** `[release] command = ["npx", "prisma", "migrate", "deploy"]` runs once for every new release,
  on its own image with its secrets and limits, after the images are on the host and before anything starts or
  traffic moves. A failure starts nothing, keeps the previous release serving and marks the release failed, with the
  output in its history. (docs/jobs.md, "Release command")
* **Workers on the same image.** `[autodeploy] also = ["worker"]` puts each new image into the other services that run
  it (a Procfile's worker, a queue consumer), in the same signed state commit and in previews.
* **Per-app access.** An account can be limited to some apps, each with its own role (`pctl users apps
  kim@example.com shop=deploy blog=read`, or Access > People > Limit to some apps). A limited account sees its apps
  and nothing else of the server; the broker checks the limit on every request and refuses anything not on a short
  list of app pages and actions. (docs/team.md)
* **Prometheus / OpenMetrics export.** A snapshot every minute: host, every live release and container, the edge's
  golden signals per release, deploys, jobs, canaries, the Docker guard, backups and Doctor. It is served on
  127.0.0.1:9464 by an unprivileged socket-activated server (opt-in), copied to node_exporter's textfile directory
  if asked, or printed by `pctl metrics export`. Starter alert rules in docs/metrics-export.md.
* **Canary releases judged on evidence.** `strategy = "canary"` sends a sticky share of real traffic to a new
  release (`canary_steps = [10, 50]`), compares it every 30 seconds with the release it would replace (5xx rate and
  p95 from the edge's own access log) and steps up, promotes, or retreats on its own. A regression or unhealthy
  containers retreat at once; thin evidence is marked as such; every step's evidence stays in the history.
  `pctl canary status|promote|abort`, a canary card in Bridge, `paas_canary=always` to opt in. (docs/canary.md)
* **Docker guard.** Every Docker request of the platform now passes a policy proxy with a fixed floor that no
  configuration, signed state or Bridge action can lower: no privileged containers, host namespaces, devices,
  unconfined security profiles, host paths outside the directories the platform renders or platform.toml grants,
  bind-backed volumes, ports published beyond loopback, swarm, plugins or BuildKit sessions. Refusals answer 403
  with the reason and Doctor reports them as high. `pctl docker-guard status`. (docs/docker-guard.md)
* **The Bridge broker can no longer reach host root.** Its unit mounts the guard over `/run/docker.sock`, hides
  containerd and systemd's bus, and runs with `ProtectSystem=strict`; its systemctl and systemd-run calls go
  through `paas-hostctl`, which runs only a short list (threat model R4-1).
* **Scheduled jobs.** `[jobs.NAME]` in an app's `paas.toml` runs a command on a cron schedule (five fields or
  `@daily` and friends, any IANA time zone), in the environments it names, never in previews. Jobs are part of the
  release: signed and reviewed with it, run on the live release's image digest with its secrets, network and limits,
  and brought back by a rollback. The command is a list of arguments and no shell interprets it. A run that is
  still going is never started twice (`skipped`), a run past its `timeout` is stopped, and every slot is recorded:
  ok, failed, timeout, skipped, or missed while the server was down (`catch_up = true` runs the newest missed slot
  once). `job.failed` and `job.missed` reach notifications. `pctl jobs list|history|run`, Bridge > an environment >
  Jobs (with Run now for deploy sessions, the job's name typed), `GET /api/jobs`, `POST /api/jobs/run`.
  `paas-jobs.timer` ticks every minute and starts each run as its own systemd unit. docs/jobs.md.
* A job's container carries its release's labels but is not one of its services: health, container counts,
  revival and drift ignore it (`containers(..., jobs=False)`); tearing a release down stops its jobs.
* Single sign-on: `--allow-unverified-email` now only lets an address open the invitation sent to it. Linking an
  existing account or joining by domain needs the provider's own `email_verified` (or Entra's `xms_edov`), so a
  self-service directory cannot take over the owner's account by registering its address.
* Rollbacks: a migration ledger with the same number of entries but different contents is reported as "rewritten",
  no longer as "applied since: 0", and a ledger table that disappeared is reported as a change.
* The README and docs/product.md quote the measured memory (267 MB with the Docker engine, 115 MB without, Ubuntu
  24.04, one app, release evidence 0.17.0) instead of an estimate.
* Timer memory: each platform timer records the memory peak of its own run from its cgroup before systemd drops
  the unit's accounting, so `tools/bench/footprint.py` and the release evidence report them (they were empty in
  0.17.0). docs/footprint.md.
* Fixed: `tools/release/attest.py` on Windows computed another tree digest for an exported tree (paths with
  `\`), so it refused the release evidence; paths are now always written with "/".

## 0.17.0 (2026-12-11)
* **Builds without a Dockerfile.** A server build of a commit with no Dockerfile is built from a recipe: Next.js,
  Nuxt, SvelteKit, Astro, React Router and Remix, NestJS, Angular, Vite and other Node.js apps (npm, pnpm, Yarn,
  Bun), Django, FastAPI, Flask and other Python apps (uv, Poetry, pip), Go, Rust and static sites. The recipe reads
  files and never runs them, and writes an ordinary Dockerfile: every base image pinned by digest, dependencies
  installed from the lockfile in frozen mode, development dependencies left behind, the app run as uid 10001 with
  a health probe that works in its image. The Dockerfile is in the build log, in Bridge > Launch and in
  `pctl build recipe APP`; `--eject DIR` writes it for the repository to take over. `builder = "auto"` (the
  default) keeps building a repository's own Dockerfile; `[autodeploy.recipe]` sets the start or build command.
  docs/recipes.md.
* Bridge > Launch proposes a build on this server for a public repository without a Dockerfile, and shows the
  recipe, its evidence and the Dockerfile it writes. `pctl init` writes that Dockerfile into the repository
  instead of the old, unpinned templates, which are gone.
* `tools/recipes/pins.py` shows which pinned base images and tools are behind (`--write` updates them).
* **Repositories on any Git host.** `[autodeploy] repo` takes a repository on GitLab, Gitea, Forgejo, Codeberg,
  Bitbucket or any Git server: public over https, private over SSH with a read-only ed25519 deploy key that belongs
  to that one app. `pctl repo connect APP URL` (and Bridge > Launch) makes the key, says where to add it on that
  host, and pins the host's SSH key in a list of its own: the published keys of GitHub, GitLab and Bitbucket ship
  with Patuvra, Codeberg's are checked against its published fingerprints, and any other host is trusted only
  after an admin compares its fingerprint. Every fetch uses only that key and those host keys, without an agent or
  user SSH config. `pctl repo key|check|trust|forget-key` manage them. Links in Bridge go to the right host.
  docs/repositories.md.
* Bridge > Launch reads public repositories from any host (still only public addresses, now also without
  following redirects) and private ones over SSH, and builds them on this server.

* **Team accounts.** Bridge has accounts with their own role (read, deploy, admin), invitations by link, and three
  ways to sign in: passkeys (WebAuthn, phishing-resistant, up to 10 per person), single sign-on with any OpenID
  Connect provider (Google Workspace, Microsoft Entra ID, Okta, Keycloak, Authentik, Zitadel and others), and a
  password with a one-time code. Access > People invites, changes roles, resets a lost sign-in, turns accounts
  off and removes them; Access > Your account adds passkeys and changes the password; sessions show who holds them
  and every change is an event. `pctl users` does the same on the server. docs/team.md.
* Single sign-on uses the authorization code flow with PKCE, a nonce and state bound to one sign-in, and ID tokens
  checked against the provider's keys (RS256, ES256, EdDSA). An identity opens an account only when it is already
  linked, follows an invitation, or has a verified address at one of the organisation's domains (for Google, a
  Workspace account of that domain); `--join-role` lets the organisation's people join without an invitation. An
  address alone never takes over an account that signs in another way.
* Passkeys, signatures, CBOR and the QR code for authenticator apps are implemented with the Python standard library
  and checked against OpenSSL and a software authenticator in the tests. Every kind of sign-in shares the existing
  limits per address and overall.
* The owner's password and code from earlier versions keep working: that sign-in becomes the account `owner`, with
  the email address set by `pctl users set owner --email ...`.
* Bitbucket's SSH host moved to `ssh.bitbucket.org` on 2026-12-10 (same host keys); `git@bitbucket.org:` addresses
  are rewritten to it.

* **Rollbacks know your database.** Each deploy records the schema of every PostgreSQL database it is bound to and
  the migration ledgers it finds (Prisma, Django, Alembic, Rails, golang-migrate, Knex, Drizzle, Flyway, Sequelize,
  TypeORM, `pctl service migrate`). A rollback to a release that ran on another schema names what changed and
  waits for a person (`--schema-changed-ok`, or the box in Bridge); the watchdog holds instead of rolling back on
  its own and alerts (`rollback.held`). A release that fails after migrating is reported (`deploy.schema_changed`).
  docs/rollback.md.
* **Security: the console's broker no longer takes the front's word for where a request came from.** The
  unprivileged front passes the visitor's connection itself; the broker reads the listener and the WireGuard peer
  address from the kernel. Before, a front that had been taken over could have claimed an admin device's address.
  docs/threat-model.md, review #3.
* Who may run which `pctl` command, action and flag is decided in one table before anything runs; anything not
  listed needs admin (`pctl mcp` treated unknown subcommands as read).
* Fixed: an upgrade that failed and went back left `/etc/paas` as the newer version had changed it. Going back now
  restores it exactly as it was before the upgrade; what the failed version left is kept beside the copy.
* **A release gate on real machines.** `poc/release-gate.sh` runs, on fresh VMs against one exact tree: the
  installation on Ubuntu 24.04 and Debian 12, the acceptance suite (now T01-T38), the fault matrix judged against
  what each failure is promised, a reboot, and an upgrade from the previous release of a server in use, under load,
  including a failed upgrade that has to go back. The outcome is `release/evidence/<version>.json`, bound to the tree
  by a digest; the publication check refuses a release without it. docs/release-gate.md.
* `tools/bench/footprint.py` measures the platform's own memory (PSS per component: Docker, the proxy, the
  platform's services; apps reported apart), the same way every time; the release gate records it on a fresh
  install. docs/footprint.md.
* `pctl report` prints what a bug or beta report needs to know about a server (system, kernel, virtualisation,
  memory, Docker, build and edge setup, counts of apps, services and findings) and nothing that identifies it.
  The beta programme and its "Beta report" issue form: docs/beta.md.
* The command line moved from pctl.py into cli.py and the table of who may run what into roles.py; every name
  stays available from pctl.py and the commands, options and help texts are unchanged.
* **Signed, reproducible release files.** `tools/release/attest.py` makes, from a signed tag and without the network,
  the source archive, a CycloneDX SBOM of everything an installation runs or fetches (each pinned image with its
  digest, restic and age with their SHA-256, the unpinned system packages marked as such), the release gate's
  evidence and an in-toto/SLSA provenance statement, byte for byte the same on any machine; the maintainer signs
  their checksums with the release key and `tools/release/verify.sh` checks them. Release keys may carry
  `valid-after`/`valid-before`; the rotation policy, a standby key and the steps after a compromise are in
  docs/release-keys.md.
* The documentation was checked against the code: docs/architecture.md describes the platform as it is now, and a
  test keeps every link working and every `pctl` command a page names real.
* **What 1.0 will promise.** docs/interfaces.md now says what "stable", "additive", "experimental" and "internal"
  each guarantee, which upgrade paths are tested, that everything Patuvra writes stays readable across 1.x, and what
  is not covered. The 0.17 interfaces are listed, and a test keeps every row's stability one the promise defines.
* Fixed (found by the release gate): stopping Docker also stopped `paas-routes`, and starting Docker did not bring
  it back, so a container that restarted on a new address kept a stale route until the next watchdog pass. The
  watcher now stays up and reconnects to Docker by itself.
* Fixed: `tools/release/attest.py` needed Python 3.11.4 or later; it now unpacks with the same refusals on Debian 12's
  Python 3.11.2 (found by the release gate).
* Fixed: when no terminal reads stderr (scripts, CI, agents), a refused command's JSON error line now carries its
  hint, such as `--schema-changed-ok` for a held rollback.
* Fixed (found by the release gate): a restic process that died while holding a lock blocked every later backup,
  restore and drill until someone ran `restic unlock` by hand. The nightly backup now clears such stale locks first
  (never a live one), and every restic command Patuvra runs waits up to 5 minutes for another one's lock instead of
  failing at once.
* While Docker is stopped (not restarted), an app that writes to stdout pauses once its 64 KB log pipe is full and
  resumes when Docker is back, a documented limit of Docker's live-restore. The fault matrix now promises exactly
  that for a stopped daemon (the proxy loses nothing), and docs/architecture.md says so.
* `pctl guide` and the installer's last message give the exact command that switches automation on, with the
  directory the server was installed from; `install.sh --finish` says which command fixes what it refuses.

## 0.16.5 (2026-12-11)
* Fixed: after a reboot, an app whose `/` answers with a 4xx status through the front door (a media server, an
  API) was reported as "not serving" in the boot story, although it was up. The check read the release header
  from successful answers only; it now reads it from every answer the app itself gives.

## 0.16.4 (2026-12-11)
* Fixed: `pctl plan` listed an environment switched off in Git (`enabled = false`) as a deploy, although reconcile
  skips it. It now shows `none` with `skipped: switched off`.
* The unit tests pass without root again, as the README says (11 failed as an ordinary user): a parser sandbox
  outside `/run` for non-root callers, the signing-key scan looks blind only when it would search `/root`, and the
  two tests that need root to mean anything skip without it.

## 0.16.3 (2026-12-11)
* **`pctl setup --move-signer`.** A server that signs its desired state with another key on the host (a test key,
  an earlier setup) moves to the standalone key `/etc/paas/keys/state-signing` (`platform-host`): one commit signed
  by the new key records the change, then the old key leaves `allowed_signers` (the previous file is kept as
  `allowed_signers.before-move`). Nothing else in the setup runs.
* Doctor: the standalone setup's own key is no longer a medium finding. When the repository and its key are this
  server's by choice, Doctor says so once, as information, with the trade-off; any other key on the host stays a
  medium finding and now names the command that fixes it. Readiness still lists signing off the host as missing.

## 0.16.2 (2026-12-11)
* **Turn remote MCP on and off from Bridge.** Access > AI clients has **Turn on** (host name, at most read or
  read and propose) and **Turn off** for admins, doing what `pctl mcp remote on/off` does, including the tunnel
  route when Cloudflare is connected. The sign-in address is the Bridge address you use, and must be one this
  console answers on. The console picks up the new host at once, without a restart.
* Fixed: the connection key form's fields were unstyled.

## 0.16.1 (2026-12-10), the first public release
* **`pctl mcp remote on` routes the MCP host itself** when the Cloudflare integration is connected and the
  tunnel runs from its token: the name goes into the tunnel just before the rule that would otherwise answer for
  it, every other rule and setting is kept, and a proxied DNS record is created only when neither a record nor a
  wildcard already points at the tunnel. Everything is checked before the first write; a name routed elsewhere
  is refused. `remote off` removes the route; `--no-route` leaves it to you.
* **One-command install:** `curl -fsSL https://psychevus.com/patuvra/get.sh | sudo bash -s -- --domain example.com`.
  `get.sh` clones the repository, picks the newest release, verifies its signature against the release keys it
  carries and runs `install.sh` from that tag; an unverified release is refused. docs/install.md.
* README with screenshots of Bridge, rendered from demo fixtures (`tests/browser/fixtures/demo`, apps shop, status
  and blog on example.com; `tests/browser/demo_fixtures.py` fills in live traffic, resource history and the clock).
  `mock_console.js --now` fixes the page's clock.
* Repository checks for the public repository: unit tests, hygiene, shell scripts and every Bridge page
  (`.github/workflows/tests.yml`), CodeQL, issue forms, CODEOWNERS, SUPPORT.md, Dependabot for the actions.
  Social preview and a dark-background mark in `docs/brand/`.
* **New identity: the deployable p.** A bold p with a diagonal seam and a live lime module replaces the keystone
  arch: mark, lockups, app icon and favicon in `docs/brand/assets/`, the brand guide in docs/brand/patuvra.md.
  Bridge follows it: night and off-white with live lime for what is live, primary or selected (dark olive in the
  light theme), Inter as `bridge-sans.woff2` in place of Geist, the new mark in the rail and on the sign-in
  screen. README screenshots and the social preview re-rendered.

## 0.16.0 (2026-12-10)
* **Remote MCP, with sign-in through Bridge.** AI clients on any machine (claude.ai, Claude Code, ChatGPT, Cursor,
  VS Code) connect to `https://<mcp-name>/mcp` and get the same tools as `pctl mcp`. The client opens Bridge, a person
  approves it with **Read only** or **Read and propose**, and it appears under Access > AI clients, where it can be
  disconnected at once. OAuth 2.1 as the MCP authorization specification (2026-07-28) asks: protected resource and
  authorization server metadata, client ID metadata documents and dynamic registration, PKCE S256, resource
  indicators, `iss` in the response; tokens are stored hashed, refresh tokens rotate and reuse ends the grant. Both
  the current protocol and the `initialize` handshake are served; checked with the official MCP Python SDK
  (`tests/interop/mcp_sdk.py`). Off until `sudo pctl mcp remote on --host ... --bridge ...`; connection keys for
  header-only clients (`pctl mcp key`). docs/mcp.md.
* **Waiting for you.** A rollback that an AI client or Ask Bridge prepared now shows on every Bridge page until a
  person rolls back or dismisses it.
* **Bridge pages in the new design.** Applications shows each environment's requests over the last 30 minutes
  (sparkline, rate, server errors). An app's overview opens on a 30-minute request chart with requests now, server
  errors, the slowest 5% and memory against its limit. Activity opens on a 24-hour strip of what happened per hour.
  Doctor opens on one sentence, every finding as a mark on a tape (click one to open it) and the first step of the
  most pressing finding. Platform, Situation and Recovery keep a row of their sections under the top bar that marks
  the section being read. Fixed: the requests column showed "null" next to an environment without errors.

## 0.15.0 (2026-12-10)
* **Ask Bridge answers with the provider you connect; the model on the server is gone.** Integrations > Assistant
  offers Claude, Gemini and ChatGPT as presets (fixed endpoint, so a key only goes to its provider) plus Other for any
  OpenAI-compatible endpoint, a model server you run included. The model is picked from the provider's own list when
  none is named. Connecting a provider switches Ask on; without one the Ask panel shows how to connect it. The
  on-server engine of 0.14.0 (llama.cpp with Gemma 4 E4B, `pctl ask setup`/`remove`, `paas-ask.service`) is removed:
  it was slow on a CPU and needed about 5 GB of disk and 3 to 4 GB of memory. Upgrading stops it and deletes its
  units, `/var/lib/paas-ask` and `/etc/paas/ask.key`; an engine setting of `local` reads as off until a provider is
  connected. OpenAI gets `max_completion_tokens` and its default temperature.

## 0.14.0 (2026-12-10)
* **Ask Bridge.** Ask about your server in Bridge (press `a`) or with `pctl ask`, in English or Persian. Answers
  come from a model on your own server by default (Gemma 4 E4B in llama.cpp, CPU only, set up with
  `sudo pctl ask setup`, pinned by SHA-256), started on the first question and stopped when idle or when a build
  needs the memory. A cloud model (Gemini or any OpenAI-compatible endpoint) is an opt-in integration with a
  privacy note, and falls back to the local one. It reads only, marks every tool result as untrusted, and can at
  most prepare a rollback that a person confirms in Bridge or with `sudo pctl confirm`. Questions are not logged
  (docs/ask-bridge.md). From the first live install: setup leaves the runtime readable by the service's own user
  and installs libgomp1 when it is missing, and the doctor's memory-budget check does not count the model as a
  workload outside the platform.
* **Bridge, redesigned.** A quiet dark panel by default (light on request): one face, Geist, subset to 16 KB as
  `bridge-sans.woff2` (replaces Bridge Display); hairline edges; colour kept for state. A slim rail with every page
  in reach, and pages that use the whole width. The Overview leads with **live traffic**: requests flow from
  visitors through the tunnel, the front door and the proxy into one stream per app environment, each as wide as
  its last minute of traffic, with errors and p95; then the server in one strip, a card per app with its requests
  over the last 30 minutes, and a right column for what needs a look and what just happened. The request-path
  explainer moved to Platform. Overview transfer: about 101 KB of the 120 KB budget.
* **`GET /api/traffic`.** Requests and 5xx errors per minute for every routed app environment, read from the
  proxy's own access log through the same per-minute store as release signals (`intel.traffic`).
* **A paused autodeploy stays paused.** An upgrade's bootstrap enabled `paas-autodeploy.timer` and `.path` again
  although the owner had paused autodeploy (found in the first live upgrade to 0.13.0; doctor reported it as high).
  Bootstrap now reads the pauses before it enables them, and `pctl automation pause autodeploy` also holds the
  upload trigger (`paas-autodeploy.path`), not only the timer.

## 0.13.0 (2026-12-10)
* **Moving an existing installation onto this repository.** `host/migrate-id.sh OLD [--apply] [--back]` renames
  what carries the install-path identifier (control-plane folders and links, unit paths, the AI operations account
  with its home, keys and SSH limits, the key-only login drop-in, the sudoers rule, the audit watches). It shows the
  changes first, keeps a copy of every file it touches, checks sudo and sshd before they are used and puts the SSH
  files back when sshd refuses them. `install.sh --upgrade --from COMMIT` names the commit an installation from
  another tree runs, so a failed upgrade goes back to it. `poc/migrate-rehearsal.sh` rehearses the whole move in
  the install-test VM: old code installed as on the live server, three apps, the move, the upgrade, a deploy, and
  the way back (docs/upgrade.md).
* **Bridge and the stories say who and what in words.** Event titles, release details and the server's stories no
  longer show raw ids: "mcp:admin" is "admin over MCP", a console session is "a Bridge session", "rollback:manual"
  is "from the command line", a failed stage is "the health check", "128m" is "128 MB", seconds are rounded, "->"
  is "→" and repeats are "×3". The same tables live in `pctl/words.py` and `console/app.js`. Dates in titles and
  release details are 24-hour; the releases timeline names who did something once; image digests show as
  name@digest without the registry path and no longer break inside the digest; the session clock sits on its own
  line in the sidebar; the disk chart is called "Disk used"; findings about the server itself no longer repeat
  "this server" on the Overview.
* **Publishing from a fresh history** (docs/publishing.md): `tools/publish/fresh-history.sh` builds the public
  repository as one commit of a reviewed ref and checks it (hygiene scan, release gate, unit tests) without pushing.
  `tools/publish/hygiene.py` finds key material, tokens, public addresses, personal e-mail addresses and home
  folders, plus the words of a deny file kept outside the repository; a unit test keeps the working tree clean.
* **Debian 12 is supported** next to Ubuntu 24.04 (x86_64). The installer, bootstrap and preflight share one list of
  supported systems (`host/os.sh`); Docker comes from Docker's Debian repository (same pinned key). On Debian the
  installer also turns on daily security updates and reads SSH failures for fail2ban from the journal. Container
  builds run unconfined there instead of with the Ubuntu AppArmor profile (Debian 12 does not restrict user
  namespaces). The OS-updates dependency follows the system (deb.debian.org). Python 3.11 is the floor now, checked
  by a unit test. `PAAS_POC_OS=debian12 poc/install-test.sh` runs the whole install test on Debian 12.
* **Build VM on a fresh Ubuntu:** the build VM could not resolve names when the host's `/etc/resolv.conf` points at
  systemd-resolved's stub (127.0.0.53, the Ubuntu 24.04 default), so its base was never prepared. QEMU forwards the
  guest's lookups to exactly those servers; the build VM's firewall now lets port 53 through to them, and to nothing
  else on the host or private ranges. IPv6 site-local (fec0::/10) is dropped too. Found by the install test on a
  fresh VM; servers whose resolv.conf names public resolvers were not affected.
* Bridge: opening Launch again after a finished launch starts a new one instead of showing the old result.
* **Automatic deploys and reconcile no longer collide** on the local state repository: autodeploy now syncs it under
  pctl's own lock. Both run every minute; when they met, git's index.lock failed the reconcile run and the hourly
  audit reported a "Background job 'reconcile' failed" finding that was not real (install test round 13).
* Bridge on a fresh server: charts with a single reading say when it was taken instead of drawing a dot in a corner;
  the status band says the line starts with the second reading; the axis label sits at the top again; Needs
  attention takes the full width when no repository is connected (Delivery then lives only on Deployments); the
  traffic map keeps the page's type size; server settings show their values in units (1.5 GB, 30 min) with bold for
  what platform.toml sets; Recovery says "this server only" instead of "covered" while an off-server copy is
  missing; the app tabs share the width on phones; no internal approval codes in readiness or Doctor texts.
* Bridge loads `machine.js` (Platform's machine and network, Data's proof levels) on first use instead of with every
  page: the Overview transfers about 112 KB instead of 119 KB.
* Bridge, Applications: one card per app with a status edge, and its environments in rows that line up across apps:
  release (and a waiting one), how long it has been live, containers up and restarts, memory, address. On phones each
  environment folds into two short lines. Doctor groups its findings by what they are about (this server first,
  then each app environment, worst first) and drops the repeated "app/env:" prefix from titles.
* **Build VM on its own network:** QEMU's user network now gives the build VM 192.0.2.0/24 (a documentation range)
  instead of its default 10.0.2.0/24. On a host that is itself a QEMU guest (a cloud VM, the install test) the
  default made the build VM's own address equal to the host's, so a build that tried the host's address reached
  itself and the firewall check could not tell. Now that address leaves the VM and is dropped like every other
  address of the host (install test round 14, step 37).
* `host/uninstall.sh` stops and disables the timers by name before removing their units (`systemctl disable` takes no
  pattern, so before every timer outlived its service file and systemd logged "Unit to trigger vanished").
* Debian: the installer writes fail2ban's journal setting before installing the package, so its first start no
  longer fails once.
* Bridge copy: sizes as people write them (384 MB, 1.5 GB; also in server texts, no more "MiB" or "384m"), seconds
  with one decimal under ten and a space before the unit, numbers that never wrap away from their unit, counted
  nouns without "(s)" in server texts too, deploy stages in words ("failed at the health check"), rollbacks
  "from Bridge" or "confirmed by admin over MCP" instead of `rollback:console` ids, no words in capitals for
  failures, network errors in words instead of the browser's "Failed to fetch", the palette key of this machine
  (⌘ or Ctrl). Activity titles open their environment (no separate "Environment" link). Situation on a server
  without apps says it is ready for a first app instead of "serving normally".
* Bridge layout: resource history with fewer than two readings shows the readings and when the lines start instead of
  empty frames; the request path opens one step at a time with its reasons in a band under the row; release notches
  spread along the rail; ready-made app cards keep the name on one line with the version under it; selects and
  checkboxes in the app's style; the palette's selected row stands out from its key hints; signal deltas carry
  their unit and no colour of their own; the launch page no longer covers its buttons with a "live" toast.
* Bridge loads the pages most visits never open (Integrations, Launch, Situation, Recovery, Data: `pages.js`) on
  first use, like `machine.js`: the Overview transfers about 90 KB instead of 116 KB, room for the redesign.
* The install test now also builds in the build VM itself (nested KVM): setup from the verified Ubuntu base, a push
  built in the VM and deployed, and the same reachability probe as the container builds.
* **Bridge has a new look.** A night-ink navigation rail and status band, chart-paper pages, one signal yellow for
  "act here" and "you are here", and a condensed display face for headings and readings (Instrument Sans, OFL,
  served from the server itself, 10 KB). The Overview opens with the state of the server in one line, the last
  hour of CPU, memory, app memory budget, disk and load, then the apps, what needs attention and what happened.
  Getting started folds into one line once most steps are done. Labels are in sentence case.
* The sign-in screens say which server you are connecting to and what each session role may do, with a copy button
  per command; the page title and screen carry the product name before any API call.
* Phones and narrow windows: the navigation slides in below 960 px; tables with a few columns become one card per
  row; findings put their severity under the title; app tabs fit; long commands wrap instead of being cut off.
  Text no longer overlaps or overflows at any of 1440, 1280, 1100, 900, 768 and 390 px (checked on every page).
* The app page puts its tabs right under the name: the environment switch, what is live and the address sit in
  one line above them. Overview shows what is live with the way back, resources and containers; the release rail,
  release details, comparisons and every deploy and rollback (by day, with who and how) move to a Releases tab,
  which `[`, `]` and `c` open. Charts with no readings in the range say so instead of drawing an empty grid.
* Platform > The machine draws its storage latency ruler in HTML, so its labels keep their size at any width
  (they shrank to about 8 px before); CPU issues the kernel reports fold into one line you can open. The network
  posture follows the real setup (direct HTTPS or the tunnel), and "open to the internet" is judged by the audit's
  allowed ports instead of "only port 22", so SSH on another port no longer shows red.
* Situation and Recovery read as sentences: commands in "What to do" show as commands, counts are proper plurals
  everywhere ("1 change", not "1 change(s)"), a pending reboot lists each package once, and internal codes are gone.
* Error texts in Bridge, deploy records and alerts keep their end (where the cause is) and are cut at a word, so
  they never start in the middle of an address. Activity has plain titles for every event the platform records
  (ready-made apps, Compose imports, previews, notifications, settings changes, audit findings and more).
* Integrations lists each feature as a ledger line, ready ones first; a missing permission is a link that jumps to
  the provider that grants it. Deployments without a connected repository say what connecting one does and offer
  "Launch from a repository". "Reboot pending" says since when instead of "for 0 days".
* **Import an app from a Docker Compose file** (Bridge > Launch > Docker Compose file, `pctl import compose`). Paste or
  upload a `compose.yaml`: it is read in the sandbox, never run, and the review shows every service, the user each one
  will run as, what changes to fit the platform (renamed services, host folders that become volumes, settings the
  platform handles itself) and what cannot run here (the Docker socket, `privileged`, host networking, file mounts),
  with the reason. Variables become settings to fill in; passwords and tokens become secrets, generated when left
  empty. Importing copies every image into this server's registry with each layer checked against its digest,
  pins it, picks a non-root user from the image itself, seals the secrets for the state repository, commits the app
  signed and deploys it, private until you publish it. Images without a shell get a health check that runs with
  their own curl or wget, or a clear request to add one. Bridge shows each image's copy and then the deploy, step by
  step. Without this server's own signer, `--out DIR` writes the files to commit. Guide: `docs/compose-import.md`.
* `paas.toml` **`secrets_env`**: deliver chosen secrets as environment variables (for images that read nothing else),
  only to the `secrets_for` services, through a root-only file on tmpfs; never in Git or the rendered override.
* Fixed: the validator refused any `$$` in `compose.yaml` (Compose's own escape for a literal `$`).
* Bridge > Launch starts with a choice of what to launch: a Git repository, a Docker Compose file or a ready-made app.
* **Resource history in Bridge**: the Overview shows the server's CPU, memory, disk and load over the last hour,
  6 hours, day, week or month, and each app page shows the environment's CPU and memory against its limits. One
  chart per measure, a shared crosshair with the exact values, arrow keys to step through them, and the same numbers
  as a table. Gaps where nothing was recorded stay gaps. The samples were already taken every minute; host CPU time
  and app CPU time are now recorded too, so CPU is shown as a share of the server and as cores used by an app.
  API: `GET /api/metrics?scope=host|APP/ENV&range=1h|6h|24h|7d|30d`.
* **Server settings from Bridge** (Platform > Server settings, `pctl config`): the memory budget, the largest app,
  CPUs per app, releases kept, the automatic rollback window, the risk gate, where builds run and the build limits,
  the server's name. Each value is typed and bounded, the review shows old and new values and when each takes
  effect, and only those lines of `platform.toml` change (comments stay). Trust settings (signed commits, signers,
  domain, public ports, certificates) are not reachable from a web page. The console cannot write `/etc`: it runs
  `pctl config set` as its own unit, which checks everything again. Switching where builds run prepares the new
  mode in the background.
* **Change an app's settings from Bridge** (app page > Settings > Edit settings): memory, CPUs, host names, private
  and plain variables of one environment. Bridge shows the new `paas.toml` as a diff with the validator's findings,
  the risks (a host name that stops working, an app that becomes public) and the memory it needs, and changes
  nothing until it is applied. On a standalone server it is a signed commit to the state repository and reconcile
  deploys it (blue-green); elsewhere Bridge hands over the file to commit and sign. API: `GET /api/app/settings`,
  `POST /api/app/settings/propose`, `POST /api/app/settings/apply` (admin).
* Bridge UI work without a server: `tests/browser/capture_api.py` records the API of a test VM,
  `tests/browser/mock_console.js` replays it, screenshots every page and reports overflowing or overlapping text.
* Container builds (round 9 of the VM test, on Ubuntu 24.04): a build from a Docker Hub image failed at once,
  because BuildKit's client needs a writable Docker config folder for its registry token and the container's root is
  read-only. It now has one on BuildKit's own tmpfs. BuildKit also gets about a minute to start instead of about two
  seconds, which a busy host can exceed. `sudo pctl build setup` now runs a small test build (pull a pinned busybox,
  run one step) and is only done when that works; before, it only started BuildKit, so it reported ready on a server
  where every build would fail.
* Bridge > Launch > Ready-made apps: after Fetch, the card no longer falls back to "not fetched" while the copy runs.
  Bridge looked before the background unit had saved its first record; the record is now saved before the unit starts,
  and a unit that cannot start shows as failed with its reason.
* Ready-made apps on an installed server: the catalog is read from `/usr/local/share/<id>/templates` there (it was
  looked for next to the modules, which only exists in a checkout; round 8 of the VM test). Bridge answers a catalog
  that cannot be read with its reason instead of a bare 500.
* VM test harness: a step now fails at its first failing command (bash ignored `set -e` inside the `if` that ran
  it, so only the last command counted), and `tee` into a step's log appends instead of truncating it.
* **Builds on servers without KVM** (opt-in, docs/autodeploy.md): `build_isolation = "container"` in platform.toml,
  then `sudo pctl build setup`. Each build then runs in a throwaway container instead of the build VM. It uses rootless
  BuildKit, pinned by digest, inside Docker's remapped user namespace: read-only, no capability but SETUID and
  SETGID, a memory, CPU and process ceiling, and the source in and the image out as streams. Its own network sits
  behind the `paas_buildnet` firewall table: no connection to the host or private ranges, DNS only to the configured
  resolvers. On Ubuntu 24.04 the `paas-build` AppArmor profile gives back the user namespaces that rootless BuildKit
  needs, and it is installed only while the setting is on. The VM stays the default. The docs list exactly what is
  weaker (shared kernel, more kernel surface). Bridge > Launch offers builds on this server when the setting is on,
  and otherwise names it as the way forward on a host without KVM.
* The hourly audit now also flags `systempaths=unconfined`. It accepts the build container's settings only while the
  container is exactly what Patuvra starts.
* **Bridge API reference** (docs/api.md): every route with its role, query or body keys and what it does; a test
  fails when a route is added without it.
* **Launch your own repository, built on this server**: Bridge > Launch proposes, for a public GitHub repository with
  a Dockerfile, `[autodeploy] build = "server"` with `repo = "https://github.com/Owner/app.git"` (public
  repositories need no deploy key now). The first image is built by the next autodeploy run in the throwaway build
  VM and every later push deploys by itself; no CI, no keys. The launch screen shows the build as its own stage
  and a failed build with its log command. When the host cannot run the build VM (no KVM, too little memory) the
  wizard says why and keeps the GitHub Actions path.
* Reconcile waits for an app whose image digest is still the "not built yet" placeholder (64 zeros) instead of
  failing a deploy every few minutes, and drift does not report it.
* **Ready-made apps** (`pctl catalog`, Bridge > Launch > Ready-made apps, docs/catalog.md): Uptime Kuma and Gitea,
  pinned by the digest of their linux/amd64 image. Fetch copies exactly those bytes into this server's registry
  (manifest, config and every layer checked against their digest and size; the registry token is never passed to
  the storage host), and the app runs from there as user 1000 with a read-only root filesystem, named volumes,
  `strategy = "recreate"` and `private = true` until its admin account is claimed. Launching goes through the
  wizard and the same policy as any app.
* Launch: the live probe of a private app carries its pass (it waited for an answer the edge never gives
  without one); a recreate app is sized as one copy, not old + new.
* `pctl gitops` no longer fails for a user that may not look into `/root`.
* **Private environments** (`private = true` in `[env.<env>]` of paas.toml): served only to browsers opened from
  Bridge ("Open private app", a pass cookie for that host), like previews; a 401 page for everyone else, and no
  outside-watch alerts for them.
* **Notifications from Bridge**: Integrations > Notifications takes the address (ntfy, Slack, Mattermost, Discord
  or JSON), sends a test before saving, stores it encrypted and unlocks the "Alerts when something needs you"
  feature. `pctl notify --set` still takes precedence; `pctl notify` shows the source.
* **SSH on any port**: the installer, bootstrap, preflight and net-safe-apply read the ports SSH really uses
  (`ssh.socket`, else `sshd -T`; host/ssh-ports.sh), allow exactly those in ufw and write them to
  `allowed_public_ports`, so the audit does not report them. An `OpenSSH` ufw rule counts for port 22.
* **CI delivery over direct HTTPS** (`pctl ingress --apply --intake --intake-host NAME`): GitHub Actions can
  hand images to a server that has no Cloudflare Tunnel. Only `/_paas/` of that one name reaches the intake (its
  certificate is ordered at start), Bridge stays private, `--no-intake` removes it. Tested against the real proxy.
* **Alerts for serious problems**: the hourly audit now sends every critical or high `pctl doctor` finding to the
  notification address (`doctor.finding`, once a day while it lasts, at once when it turns critical) and says when
  it is gone (`doctor.resolved`). New absolute checks: "Disk is almost full" (under 8 % or 3 GiB free, critical
  under 3 % or 1 GiB) and "Host memory is nearly exhausted" (under 5 %, told only when two runs in a row see it,
  so a build does not page anyone). State in `<state_dir>/alerts.json`.
* **Notifications** (`pctl notify`, pctl/notify.py, docs/notifications.md): `--set URL` points failures, crash
  loops, failed backups, releases waiting for approval and failed upgrades at an address the owner reads; ntfy,
  Slack/Mattermost and Discord get a readable message with title and priority (the format follows the address),
  anything else the event as JSON as before. `--test` sends one and reports what the address answered. The
  address is never printed whole. Getting started lists it as an optional step.
* Bridge names the automatic-deploy job on the Platform page (it showed its raw id). Browser journeys that had
  fallen behind the console (error banner, request-path lanes, integration features, background jobs) are current.
* **Upgrades** (`install.sh --upgrade`, host/upgrade.sh, docs/upgrade.md): to the newest release tag, verified
  against the release keys the server trusted at install (`release-signers` -> `/etc/paas/release_signers`), never
  against keys a release brings itself. Apps keep running; a copy of `/etc/paas` is kept; when the front door or
  an app that served before does not serve again within two minutes it goes back to the previous commit by
  itself. `pctl version` says which release and checkout an installation came from. The preflight lets an
  existing installation through with little free memory or disk (a warning there, not a refusal).
* **Getting started in Bridge**: the overview shows the same steps as `pctl guide` until a new installation has what
  it needs. Only the next step is open; it offers the page that does it (Launch, Access, Recovery, the Cloudflare
  Tunnel as the alternative to direct HTTPS) or the root command to copy. Read role, `GET /api/guide`.
* The firewall facts of `pctl ingress` are never guessed: where `ufw status` cannot be read (the sandboxed console
  broker) the facts a root run recorded in the last two hours stand in (the hourly audit refreshes them), otherwise
  the step says unknown.
* **First run on a clean machine** (`poc/install-test.sh`: the installer, setup, a first app, direct HTTPS and
  removal in a throwaway VM). What it found is fixed: `install.sh --check` passes on a fresh server and lists what
  the installer sets up itself as "todo"; the preflight waits for a just-booted clock; a second run of the
  installer recognises its own front door and container networks; `memory_budget` is sized from the machine's
  memory instead of a fixed 7g; `.gitattributes` keeps scripts on LF when the tree is checked out on Windows.
* **Getting started** (`pctl guide`, pctl/guide.py): what is set up on this server and the one next step, in the
  order a new installation needs (state repository, how visitors arrive, automation, a first app, browser sign-in,
  backups). It changes nothing and reads the same facts the individual commands use.
* Removed `host/offsite-telegram/`: an add-on of one installation that needs a private relay service. The
  platform still honours any add-on's status file (`platform.offsite_status`), which may now name its destination.
* **Direct HTTPS without Cloudflare** (`pctl ingress [--apply | --off | --check]`, pctl/ingress.py, docs/network.md):
  `paas-ingress.service` runs the pinned proxy binary as a host service on ports 80 and 443, in front of the same
  front door the tunnel uses, so routing and release switches are unchanged and both paths can run side by side.
  Certificates are ordered on demand and only for exactly routed names; headers a visitor could forge are removed
  and the visitor's address comes from the connection. `pctl audit` and Readiness know the two ports are open on
  purpose. `--apply --console` also publishes Bridge at the web sign-in host (password and one-time code), through
  the console's own internet-facing listener. Image delivery from CI and wildcard routes are not served this way.
  Tested against the real proxy (visitor, ingress, front door, app, console socket) with its internal CA; not yet
  run on a server with a public certificate authority.
* **Licence** (owner decision 2026-12-09, docs/licensing.md): the Community edition is AGPL-3.0-only with a
  commercial licence available; `templates/` and `examples/` are Apache-2.0. Added LICENSE, NOTICE, CONTRIBUTING.md,
  CLA.md (draft, needs legal review), CODE_OF_CONDUCT.md, issue and pull-request templates and a reporting process
  in SECURITY.md. Bridge shows the licence and, once a public repository is set, a link to the source.
  `tests/unit/test_publication.py` lists what is still open before publication; with `PAAS_RELEASE=1` it fails
  until every item is closed.
* **One-command install** (`install.sh`, docs/install.md): checks the host, offers to enable ufw (SSH allowed first)
  and fail2ban when they are missing, writes `platform.toml` from the production template with the domain and the
  instance name, installs with the console on and the timers off; `--finish` switches automation on, `--check`
  changes nothing. Not yet run on a clean VM.
* **Standalone setup** (`pctl setup [--apply]`, pctl/standalone.py): a state repository, its signing key and a
  loopback registry on the server itself, so a single server works with no other account. Plan first, idempotent,
  refused when the host follows a remote repository; the trust trade-off is printed with the plan.
* The unit tests pass on the exported tree and in a plain container (tools that are missing skip their tests;
  signature checks no longer depend on the developer's git configuration).

## 0.12.0 - 2026-12-03 (post-quantum recovery, honest crypto posture)
* **Post-quantum vault recipients** (docs/vault.md, docs/crypto.md):
  - native age `age1pq1` keys (ML-KEM-768 + X25519 hybrid, age 1.3.0+) beside classical `age1` keys;
    mixing the two is refused, as age itself refuses it;
  - keys are validated, not pattern-matched: bech32 checksum, exact payload size, the FIPS 203 modulus
    check on every ML-KEM coefficient, no all-zero X25519 part; stored exactly as given; private keys and
    plugin recipients refused; a 1959-character key is passed as a file or on stdin;
  - every file is checked for exactly the configured age stanzas before it leaves the server;
  - age 1.3.2 is pinned by SHA-256 and verified against its Sigsum transparency-log proof
    (`tools/age/verify-release.sh`); bootstrap test-decrypts every existing secret with the new binary
    before switching; interoperability with age 1.4.0 is tested on every run.
* **Least-privilege Telegram bot:** only "Post messages". The bot edits its own index message, which the
  owner pins once; several candidate channels need explicit confirmation (`--chat`); unneeded rights are
  named. **Nothing is deleted automatically:** older generations and manifests stay as recovery points
  until the owner deletes them (`pctl vault cleanup --delete gN`); a growth forecast shows what the channel
  holds.
* **Consistency gate:** `restic check` must pass before anything is listed, packaged or uploaded.
* **Key check** (`pctl vault challenge`): an encrypted file with a random code that proves, on the owner's
  computer, that the private key opens this vault, without the key or any backup leaving it.
* **Offline recovery package** (`pctl vault package`): the repository freshly encrypted to the owner's keys,
  the signed manifest, the restore tool, `Restore-Vault.ps1` for Windows PowerShell 5.1 and 7, a README and
  SHA256SUMS; the zip's SHA-256 is shown for checking after download. It needs no Telegram, bot or server.
* **`pctl crypto`** (agent tool `crypto_posture`): every channel classified from measurements on the host
  (post-quantum hybrid, symmetric, classical key exchange, classical signature, key beside the data), with
  the verdict that the host is not quantum-resistant as a whole while any channel relies on classical key
  exchange.
* **WireGuard:** optional per-device preshared key (`pctl access psk DEVICE`), delivered through a root-only
  file read over SSH; the device template no longer repeats `[Interface]`; an MTU hint for nested VPNs;
  enrollment and VPN-coexistence guidance checked against primary sources (docs/access.md).
* **Explainable failures:** a desired state that cannot be parsed is now an event (once per commit), a
  story and a precise doctor finding, instead of a silent timer failure.
* **Portability analysis** finds direct HTTP use of Supabase Auth and the Data API (`/auth/v1/`,
  `/rest/v1/`) and database-side schedulers (`pg_cron`), not only client-library calls.
* Third-party notices for the RFC 8032 Ed25519 and BIP-173 bech32 code adapted in `vault_restore.py`.

## 0.11.0 - 2026-12-03 (independent access, an owner-held vault)
* **Private access over WireGuard** (`pctl access`, docs/access.md) replaces the mandatory Cloudflare
  Zero Trust plan, whose onboarding asks for payment details:
  - one key per device, ideally generated on the device;
  - a split tunnel that routes only the host's /32;
  - no forwarding (nftables, ahead of Docker);
  - Bridge on a listener bound to the interface, with a Let's Encrypt certificate through DNS-01
    (the challenge is written through a token limited to one zone);
  - the device is the login: a session is bound to the device, its role is capped live, and removal
    revokes at once;
  - SSH forwarding stays as the independent emergency path; Cloudflare Access remains an optional
    provider.

  Tests: unit tests, and a VM end-to-end run with simulated devices in network namespaces (9/9).
* **Vault** (`pctl vault`, docs/vault.md, experimental): an encrypted, secondary off-site copy of the
  backups in the owner's private Telegram channel.
  - It reuses the restic repository: no second backup engine.
  - Volumes of at most 16 MiB are age-encrypted to the owner's public keys. The private keys never
    reach the server.
  - The manifest is signed (`ssh-keygen -Y sign`, Ed25519, verified in pure Python by the restore
    tool) and pinned.
  - Pushes are incremental and resumable, follow 429 `retry_after`, and read back after upload.
  - Generations keep retention bounded and respect the 48-hour delete limit.
  - Recovery proofs: an HMAC under a key only the decrypted manifest reveals.
  - A standalone restore tool works from Telegram, from a Telegram Desktop export or from a local
    mirror; with `--rebind`, a replacement bot can restore too.
  - Bridge shows its freshness, read-back, proof and cleanup on the Recovery page.

  Tests: 17 unit tests against a fake Bot API with fault injection; 9 VM scenarios, including a restore
  in a clean container and a secret scan of disk, logs and journal; browser suite 66/66.
* The recovery kit is built by `kit_bytes()`, shared by `pctl recovery-kit` and the vault.
* Fixed: since private access was enabled, `paas-audit` failed hourly and doctor raised two high
  findings for the WireGuard port. The endpoint is platform-managed. It is exempt only while access
  is enabled, and only for UDP on that port.
* `tools/export/push.sh` can push to a branch other than `main`.


## 0.10.0 - 2026-12-02 (from evidence to understanding)
* **Situation** (`pctl situation`, MCP `situation`, `GET /api/situation`, Bridge > Situation, `g w`;
  docs/situation.md) answers six questions from facts the platform already records, with no language
  model and no external call:
  - *what changed*: a ledger of the platform's own events and package upgrades (folded per apt run,
    mapped to the component they touch), with repeated changes folded;
  - *why*: suspects upstream of a failure in a dependency graph whose edges say *when* they matter
    (serving, next restart, next deploy, a restore), graded high/medium/low, and the unrelated changes
    counted as cleared so nobody re-checks them;
  - *what is affected*: blast radius through the graph, with alternatives (IPv4 or IPv6) lost only
    when all are lost; watched sites hosted elsewhere appear separately and are never blamed on
    local changes;
  - *what could fail next*: tripwires, each naming its trigger (the next reboot, a restore, loss of
    the server, time) and how to disarm it;
  - *what to do*: the actions, the owner's first;
  - *can I recover*: proof debt, the last proof of a reboot, a restore and a rebuild drawn as a line
    with one tick per change since;
  - plus what-if scenarios (IPv4, IPv6, Cloudflare, GitHub, container engine, disk full).
  Collected only by privileged runs (metrics timer every 5 minutes, or the CLI); the broker reads the
  cache, as in 0.9.1. An adversarial review before release found 13 defects, all fixed with a
  regression test each. Among them: failures did not combine (IPv4 and IPv6 both down); a degraded disk
  was reported as taking services down; a down app could be left out of the headline; folded deploys
  hid proof debt; a recovery-only dependency could be named as the cause of an outage; unreadable facts
  were guessed; the tunnel unit was looked up under the wrong name; and a paused reconciliation was
  shown as running.
* Situation page, after a review of production screenshots: a temporary service (a benchmark or a
  test) created and deleted within six hours is one ledger line, "temporary service X (lived 7 min)",
  in the display only; down sites hosted elsewhere get one action per kind of problem ("restore X and Y
  where they are hosted", "give Z a DNS record") with the reason shown once, instead of only the first site; a known, harmless boot-path fact is a tripwire but not a to-do; trigger
  labels no longer wrap into tall pills; on a phone the what-if table becomes labelled cards and
  affected items wrap instead of being cut off. A watched site can carry the owner's plan
  (`[platform.watch_plans]` in platform.toml); a down site with a plan gets that plan as its action, in
  Situation and in doctor, instead of generic advice the owner has decided against.
* **Fixed: Bridge's launch wizard could not check a proposal since 0.9.1.** The hardened broker (root
  without CAP_SETUID) correctly refused to render compose itself, so the policy check failed and nothing
  could be launched from Bridge. The 0.9.1 regression ran the browser suite without an image, so it
  skipped the launch journey; 0.10.0's regression runs it through the realistic suite. Now, a process
  that cannot switch users hands the render to PID 1: a transient unit runs it as `nobody`, without
  network or new privileges, under the same memory, task and CPU caps. It is still never rendered as
  root. On this host, under the broker's own restrictions, a normal compose file renders and one that
  reads `/etc/shadow` is refused.
* **Boot path facts** (pctl/bootpath.py, `state/boot.json`, written by the host watch): where GRUB's
  core image lives, whether package updates reinstall it, and whether partitioning tools would call
  that space free. Findings feed doctor and the situation's tripwires.
* **host/grub-refresh.sh**: `check`, `backup`, `apply` (approval-gated, booted system only) and
  `rollback` (also from a rescue system, `GRUB_TARGET_ROOT`). Backups are bound to the disk's GPT id,
  so a rollback refuses a backup taken from another disk. Rehearsed on a byte-level replica of the
  boot disk: 23/23 checks (tests/vm/grub-rehearsal.sh; docs/runbooks/grub-boot.md).
* **Key-only SSH waits for password clients**: `host/ssh-access.sh password-clients` lists who logged
  in with a password recently; `disable-passwords` refuses while that list is not empty, unless
  `--despite-password-clients`. Rehearsed 54/54 (docs/runbooks/ssh-access.md).
* **Power-loss durability test** (tests/vm/crash-durability.sh): commits through a platform
  PostgreSQL service, kills the VM's QEMU process mid-stream, boots, and compares every acknowledged
  commit with what was recovered; a control round with `synchronous_commit=off` proves the test can
  see loss.
* **Storage measurements**: host/flush-series.py (flush latency over time with disk, iowait and steal
  per sample) and host/bench-mixed.py (fixed-rate app, database and backup load together, using a
  temporary service that is purged afterwards).
* **CPU throttling is reported** (measured, not assumed): a container that uses its CPU quota stalls
  every request until the next 100 ms period. On production, 6–9 % throttled time moved an app's p99
  from 2.5 ms to 57–66 ms on a 95 % idle host. Each minute's metrics now keep the cgroup counters, and
  doctor reports an app stalled at least 5 % (low) or 10 % (medium) of the last hour. A healthcheck
  alone costs 1.5 % at 0.5 CPU but 4.7 % at 0.25 CPU (each run starts an interpreter inside the app's
  quota), so `pctl status` shows what each healthcheck starts, and the finding names that cause first.
* **Storage findings** (measured with the tools above on a production host): 0 of 25,239 acknowledged commits lost
  across 4 power cuts; flush p50 1.45 ms, steady across 45 minutes, with a provider-side tail (p99.9
  about 5 ms, rare flushes up to 18 ms); a first write into fresh or preallocated blocks costs 2–6
  times more on ext4, which PostgreSQL's defaults avoid (kept); a database and an app do not slow each
  other here; a backup dump saturates the database's own CPU quota (about 1.5 s per night at today's
  size; the backup format was kept after measuring that compression is not the cost).
* **Off-server backups with bounded locks**: `RESTIC_EPOCH=monthly` keeps one repository per month,
  and `pctl backup lock-rules` prints age-based R2 lock rules plus a lifecycle expiry, so deletion
  protection never becomes unbounded storage.
* Readiness and integration texts describe time-limited locks, not permanent immutability.


## 0.9.1 - 2026-12-02 (no false drift or firewall alarms from the Bridge)
* **Drift is computed only where compose can be rendered as 'nobody'.** The hardened Bridge broker is
  root without CAP_SETUID/CAP_SETGID, so its renders failed; its warm-up loop cached that failure every
  two minutes and every view (CLI doctor included) reported "Drift between Git and running state" for all
  environments while a Bridge session was open. Now:
  - `can_drop_privileges()` reads the effective capabilities; a process without them never renders and
    never falls back to root (the render raises instead);
  - `drift_cached()` lets such a process read only the last privileged result, and never cache its own;
  - the metrics timer (privileged, minutely) refreshes drift every 5 minutes, so the Bridge stays current
    without a CLI run.
* **The security audit is computed only where the firewall can be read.** Without CAP_NET_ADMIN
  `ufw status` prints nothing; the broker read that as "firewall inactive" (high) and every bound socket
  as reachable, and cached it for a minute. `can_read_firewall()` gates it: the Bridge reads the last
  privileged result (metrics timer every 10 minutes, hourly `pctl audit`, CLI); a direct audit without
  access reports `firewall_unreadable` instead of guessing.
* **A gateway is reported unreachable only after it fails a re-check.** The network snapshot read the
  kernel's cached neighbour state; one leftover FAILED entry raised "IPv6 gateway does not answer
  neighbour discovery" (high) while IPv6 worked (gateway ping 0.8 ms, HTTPS 200). A FAILED or
  INCOMPLETE entry now triggers one ping and a second read; the snapshot keeps `cached_state`.
* Export hygiene allows deprecated site-local IPv6 (fec0::/10); the address-scope test uses a neutral
  public address.
* The local image registry logs at info level (was debug: about 1.5 MB of journal per hour).


## 0.9.0 - 2026-12-02 (the platform knows its machine; recovery proven by content)
* **Recovery proofs beyond row counts** (docs/services.md):
  - backups record, inside the dump's own snapshot, a content fingerprint of every table, every
    sequence, the schema in 12 sections and the cluster's roles;
  - drills prove eight levels: restored, bytes, roles, content, schema, sequences (never behind their
    data), the app's own login over SCRAM with read access to every granted table, and the app's
    declared restore `checks` (new binding key), run as the app, read-only;
  - a credential rotated after the backup is re-applied and the login proven again, and the result
    says so; roles are proven before that step can influence them;
  - a failed drill exits 3 and names the table, schema section, role, sequence or check;
  - measured on production under 1,298 write TPS: all levels proven in 4.1 s; a tampered fingerprint
    with an unchanged row count was caught and named.
* **Host profile** (`pctl host`, pctl/hostprofile.py): measures the machine after every boot
  (flush latency, queued and serial random reads with O_DIRECT, CPU throughput and scaling, steal)
  and explains it. Uses: planner hints for new PostgreSQL services (planner only, never durability), a
  safe memory budget doctor checks admission against, and drift detection (a 4-second sample every
  6 h, alarm after two slow samples in a row). Events `host.profiled`, `host.changed`, `host.degraded`.
* **Network intelligence** (`pctl net`, pctl/netintel.py; docs/network.md): per-family addresses,
  gateways and host routes, firewall parity, exposure (listeners x global addresses x firewall),
  Docker IPv6, DNS per resolver, outbound HTTPS, full-size packets, and which external dependencies
  have IPv6 at all. Snapshot every 10 minutes, probes hourly or at once when addressing changes.
  `pctl watch` checks dual-stack names over each family.
* **Bridge > Platform**: "The machine" (latency ruler with p50/p99 and drift samples, memory
  allocation against the safe budget, what the platform does with the profile, guest-reported CPU
  vulnerabilities) and "Network" (one lane per address family, dependency table, what the platform
  noticed). **Bridge > Data** shows the proof levels and names a failed drill's cause.
* **Doctor**: memory budget above the measured safe budget (high); host drift; network findings;
  sealed credentials left behind by deleted services.
* **host/net-safe-apply.sh**: network changes with validation in a scratch root, a checkpoint, an
  independent PID-1-owned rollback timer and 11 checks across both families.
* **host/bench-extended.py**: bounded disk (queue-depth scaling, latency percentiles, fsync and
  fdatasync), CPU, network, Docker and PostgreSQL benchmarks; results in docs/baseline.md.
* **Security**: database and cache secrets no longer appear on `docker exec` command lines
  (inherited from the environment instead); `service delete --purge` removes the sealed credentials.

## 0.8.0 - first import
Initial import of the private source snapshot. Earlier development history is kept separately.
Highlights of this snapshot:
* outside-in watch of public hostnames (DNS, HTTPS, certificates, provider failure signatures);
* deterministic stories: what happened, told from events with their evidence; boot contract measured
  after every host start;
* console request-path lens: every hop, why it survives Docker restarts, the address each route dials;
* console tunnel-only listener (Access always required) and a capability-limited root broker with
  typed request bodies;
* stateful services: PostgreSQL and Valkey as first-class infrastructure (own lifecycle, private networks,
  least-privilege bindings, consistent backups, isolated restore drills, explained health and index advice);
* request path independent of the Docker daemon: systemd-held front door, address-based upstreams kept
  current from Docker events, proxy access log written directly, native tunnel connector;
* Bridge console split into an unprivileged HTTP front and a root broker on a peer-checked socket;
* signed GitOps desired state, verified merges, blue/green releases, auto-rollback, watchdog;
* encrypted backups (restic + age), restore tests, recovery kit, rolling object-lock epochs;
* integrations (GitHub, GHCR, Cloudflare, R2, Neon, Supabase) tested against local mocks;
* fault-injection suite (tests/reliability/faults.py) and 35 acceptance tests.
