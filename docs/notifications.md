# Notifications

The platform tells you when something needs you: a deploy failed, an app keeps crashing, a backup failed, a
release waits for your approval, an upgrade went back, a name is unreachable from outside. It sends one message
per event to one address of yours.

```bash
sudo pctl notify --set https://ntfy.sh/<a long random topic name>
pctl notify --test          # sends a test message and says what the address answered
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

Failures and waits: `deploy.failed`, `rollback.auto`, `watchdog.giveup`, `backup.failed`, `vault.failed`,
`audit.violation`, `external.down`, `autodeploy.failed`, `autodeploy.ci_failed`, `autodeploy.build_failed`,
`preview.build_failed`, `deploy.awaiting_approval`, `autodeploy.awaiting_approval`, `upgrade.rolled_back`,
`boot.edge_failed` (the apps were started anyway and boot runs again in a minute).
Good news you asked for by connecting a repository: `autodeploy.deployed`, `preview.deployed`.

Serious problems the platform finds itself: `doctor.finding` and `doctor.resolved`. The hourly security audit
runs the same checks as `pctl doctor` and sends every critical or high finding (edge proxy down, an app
unhealthy, a backup more than 30 hours old, a background job failing, the disk almost full, host memory nearly
exhausted, a security violation). A finding that lasts is repeated once a day, and at once if it becomes critical;
when it disappears, one "Resolved" message follows. Low host memory is told only when two hourly runs in a row see
it, because a build can take memory for a few minutes. Medium and low findings stay in `pctl doctor` and Bridge.

Every message is redacted (secret values of your apps never leave the server). Sending is one attempt with a
five-second limit; a failed send is logged and never holds up a deploy.
