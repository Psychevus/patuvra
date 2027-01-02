# Notifications

The platform tells you when something needs you: a deploy failed, an app keeps crashing, a backup failed, a
release waits for your approval, an upgrade went back, a name is unreachable from outside. It sends one message
per event to one address of yours, and to a second one when the first does not take it.

```bash
sudo pctl notify --set https://ntfy.sh/<a long random topic name>
sudo pctl notify --second https://hooks.slack.com/services/<yours>     # for what the first does not take (since 0.28)
pctl notify --test          # sends a test message to each and says what it answered, and how long that took
pctl notify                 # where it goes and which events are sent
sudo pctl notify --off
```

Without a terminal: Bridge > Integrations > Notifications takes the same address (and format), sends a test
message before it saves, and keeps the address encrypted like every other credential. An address set with
`pctl notify --set` takes precedence; `pctl notify` says which one is in use.

## Where to send it

| Address | What arrives |
|---|---|
| ntfy (`https://ntfy.sh/<topic>` or your own `https://ntfy.<domain>/<topic>`) | a phone notification with title, priority and an icon |
| Slack, Mattermost, Rocket.Chat incoming webhook | a message in the channel (`--format slack` for hosts other than hooks.slack.com) |
| Discord webhook | a message in the channel; it never mentions anyone |
| anything else (your own receiver) | the event as JSON, header `Title: paas: <event>` |

The format follows the address; `--format` overrides it. A topic name or webhook URL works like a password: anyone
who knows it can read or post. Use a long random topic, or your own ntfy server with access control. The address
is kept in `/etc/paas/platform.toml` (root only) and is never printed whole.

Plain `http://` is accepted only for a receiver on this machine (`127.0.0.1`), such as a self-hosted ntfy behind
the same proxy.

## What is sent

Failures and waits: `deploy.failed` (`health`: what the app's health check answered last), `rollback.auto` (the crashing release was taken back: it is over),
`rollback.held` and `rollback.failed` (it was not: the crashing release still serves and you decide), `watchdog.giveup`,
`watchdog.revive_failed` and `watchdog.revive_refused` (an app lost its containers, and the watchdog could not start them again in two
passes, or may not, because this server's rules refuse its release now: once in six hours), `backup.failed`, `vault.failed`,
`audit.violation`, `external.down`, `autodeploy.failed`, `autodeploy.ci_failed`, `autodeploy.build_failed`,
`preview.build_failed`, `deploy.awaiting_approval`, `autodeploy.awaiting_approval`, `upgrade.rolled_back`,
`boot.edge_failed` (the apps were started anyway and boot runs again in a minute), `boot.app_failed` and `service.failed` (an app, or a
data service, did not come up with this server; up to 0.26 the first was sent as `deploy.failed`, and the second not at all), `edge.down` (the proxy in front of every app
does not start or does not answer, in two passes of the watchdog; `edge.up` when it does again), `registry.down` (this server's own
image registry does not come back, so nothing new can be deployed; once in six hours, `registry.up` when it runs again),
`objective.breached` and `objective.met` (an app does not keep what its paas.toml promises its visitors, [objectives.md](objectives.md)),
`scale.limited` (an app has more load than its copies carry, and there is no room for more; once in six hours),
`host.docker_networks_lost` (no app could be reached: Docker and every container were started again, or only you can do that),
`host.docker_rules_lost` (another program took Docker's own rules out of the firewall: Docker was started again for them, or only you can do that),
`host.docker_data_away` (Docker runs, and none of this server's data is in its directory: its disk is not mounted, or it was given another directory;
nothing is started or deployed until it is, `host.docker_data_back`), `volume.lost` (a volume was gone that no backup takes, and the app's deploy began
on a new, empty one),
`host.overloaded` (this server is short of processor time, or its disk answers after seconds: no health check ends in its time, and nothing is started
again for that; it says what takes the time where that is known; once in an hour, and `host.overload_over` when it has been well for five minutes),
`app.unreached` (its containers run, and nobody gets through to it: seen from where the proxy stands, three times in a row; once in six hours,
one message for several at once; `app.reached` when they do again),
`service.restore_undone` (a restore was cut off before its data was whole, and the service holds what it held before), `container.out_of_memory` (an app, a database or a
part of the platform reached its memory limit, or the server had none left, and the kernel stopped a process of it; once in
six hours for each) and
`container.keeps_restarting` (a database or a part of the platform that Docker started again in three minutes of one hour).
A backup run with a missing part sends one `backup.failed` for each part that is missing; a crash loop sends one message
in six hours for each way its rollback ends.
A second server (docs/standby.md): `standby.primary_silent` and `standby.primary_back` come from the standby itself, the first
after five minutes without a word from the primary, unless that one has ended the pair; `standby.fenced` and `standby.fence_unconfirmed` from a server that stopped its
own writes, because the standby took over or because its lease ran out; `standby.unsafe_override` when a standby was promoted past a check (who, and the reason they gave), `standby.promotion_stopped` when a
takeover was asked for and stopped before anything moved. A planned move sends `standby.handed_over` once this server serves nobody any more and the
other one may take over, and `standby.hand_over_failed` when it stopped before that and this server goes on serving.
Who can get in: `console.signin_closed` (twenty wrong passwords in an hour closed the sign-in with a password; a passkey still works, and
`pctl access web unlock` opens it), `mcp.code_reuse` and `mcp.refresh_reuse` (an AI client's sign-in was used twice, so somebody may have a copy: it
is ended), `mcp.granted`, `laptop.signed_in` (`pctl login`), `access.device.added`, `user.joined`, `user.reset_done`, `user.passkey_added` and
`user.password_changed`. If one of them is not yours, `sudo pctl console --revoke all` ends every session. E-mail
addresses are shortened in these messages.
Good news you asked for by connecting a repository: `autodeploy.deployed`, `preview.deployed`.

Serious problems the platform finds itself: `doctor.finding` and `doctor.resolved`. The hourly security audit
runs the same checks as `pctl doctor` and sends every critical or high finding (edge proxy down, an app
unhealthy, a backup more than 30 hours old, a background job failing, the disk almost full, host memory nearly
exhausted, a security violation). A finding that lasts is repeated once a day, and at once if it becomes critical;
when it disappears, or is only of medium weight any more, one
"Resolved" message follows and says which of the two. Low host memory is told only when two hourly runs in a row see
it, because a build can take memory for a few minutes. Medium and low findings stay in `pctl doctor` and Bridge.

Every message is redacted (secret values of your apps never leave the server). Sending never holds up a deploy for long: it is
one attempt at each address, five seconds to be reached and ten to answer.

## A second address

One address is one service that can be down, one topic somebody can delete. With `pctl notify --second URL` (or "Second address"
in Bridge) a message that the first one refuses, or does not answer, goes to the second in the same moment, with a line
that says so. Each address has a queue of its own and gets, once, what it did not take: the first has the message too when
it is back. While both answer, the second hears nothing; `pctl notify --test` asks both, so do that now and then.

Choose two that do not go away together. The doctor says when both are on one machine, and when every address is served by
this very server: that one goes down with what it is to report, unless a service elsewhere notices the silence (below).

## When a message does not arrive

It waits on the server (`notify-unsent.jsonl` in the state directory, `notify-unsent-2.jsonl` for the second address, 256 KB and seven days at most) and the watchdog
sends it again, every minute at first, then every ten minutes, until the address answers. It then says from when it is. More
than three that waited arrive as one message, the most urgent first. A message the address answers with "this is not
valid" (HTTP 400, 413, 422) is dropped, so that it does not hold the others. A redirect is no delivery.

**Taken, and no answer.** A relay that hands a mail on before it answers may need longer than ten seconds: the mail is
there, and the platform cannot know. Up to 0.27 such a message was sent again every minute. Since 0.28 it is sent again
after a minute, ten minutes, an hour, six hours and a day, says "sent before without an answer: you may have it already",
and is then given up (`notify.given_up` in `pctl events`). Every repetition carries the same `Idempotency-Key` header (and
`id` in the JSON); a receiver of your own should drop a key it has seen, or answer first and send its mail afterwards. ntfy
replaces the message on the phone (`X-Sequence-ID`). `pctl notify --test` says when an address answers slowly.

While nothing gets through, `pctl notify` says "NOT ARRIVING", and after ten minutes the doctor has it as a finding of
high severity, in `pctl doctor` and in Bridge: a webhook that was deleted cannot tell you so itself. With two addresses the
one that still answers is told about the other. `pctl notify --test`
shows what the address answers and, when it answers, sends what waits at once; `pctl notify --set` with another
address sends it there; `--off` drops it.

Messages name themselves `User-Agent: paas-notify` since 0.28. Before that they carried Python's own name, which the browser
check of Cloudflare answers with 403: a receiver behind it needed that check switched off.

## When the whole server is down

A server that is off, hangs or has no way out cannot tell you. A service elsewhere can, when a call it expects stays away:

```bash
sudo pctl notify --alive https://hc-ping.com/<the id of your check>
sudo pctl notify --alive off
```

The watchdog calls that address (a plain GET) every five minutes, at the end of a pass that went through: Docker answered and
every app was looked at. healthchecks.io, Better Stack and Uptime Kuma's "push" monitor on another machine hand out such
addresses. Give the check a period of 5 minutes and 10 minutes of grace: a reboot or an upgrade of the platform is over by then.
A [release command](jobs.md#release-command) that takes longer holds the pass up too, and no app is healed until it is done: with one
of those, give it that much more.
Let that service write to an address of its own (mail, for example), not to one this server serves.
