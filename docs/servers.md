# Several servers in one Bridge

Each server runs by itself: its own Git, its own accounts, backups, records and rules. With this, the Bridge of one of them also shows the
others, and can ask them for a deploy, an approval, a step back or a restart. Nothing is moved together: when the server with that Bridge is
gone, every other one goes on as before, with its own Bridge.

```
# on the server whose Bridge is to show the others
sudo pctl servers add shop-eu eu.example.org [--port 22]     # prints the command for the other server
# on the other server (the same version installed)
sudo pctl servers accept main --key 'ssh-ed25519 AAAA… paas-servers' --from 203.0.113.10 --role deploy
#   prints its SSH host key. --role read: it can be looked at from there, and nothing else
# on the first server again
sudo pctl servers add shop-eu eu.example.org --fingerprint SHA256:…
```

The last command compares the fingerprint, pins the host key, asks the other server how it is, and only when it answers is it in this Bridge.

## What it shows

**Servers** in Bridge, or `pctl servers`: for each one its version, whether it answers, memory and disk, what its doctor finds urgent, what its Git
asks for and does not serve, and every environment with its release, its containers and whether a release waits for a person. It is what that
server says of itself. It is asked every five minutes, after every change made from here, and when you ask.

**A server that does not answer is said to be so**, with the time since when, and the page goes on showing what it said last, with the time of
that. It is never shown as if it were now. After a quarter of an hour the doctor names it, and a notification goes out as for every other finding.

## What can be asked of it

| | |
|---|---|
| `pctl servers deploy SERVER APP ENV` | what its Git asks for now; an app with `[autodeploy]` is built and deployed as after a push |
| `pctl servers approve SERVER APP ENV` | the release that it said is waiting |
| `pctl servers rollback SERVER APP ENV [--to RELEASE]` | the release before; a changed database is the same question as on one server ([rollback.md](rollback.md)) |
| `pctl servers restart SERVER APP ENV` | new containers of the same release |

In Bridge the same four are buttons, for a session with the deploy role, after typing `SERVER/app/environment`. An account that is limited to some apps
does not see the page.

**The other server decides.** It runs the command that a person would type there, with its own health check, risk gate and lock, and it writes down who
asked: `server:main/kim` stands in its events, its history and root's own record (`/var/lib/paas-ledger/bridge-actions.jsonl`). This server
writes down what it asked, too. Everything else (settings, secrets, data, accounts, removing an app) is done on that server.

## When something goes wrong

| What | What happens |
|---|---|
| Something else changes that server now | it waits for up to half a minute, then says so |
| The link is lost during a change | that server finishes what it began. This one says that it does not know whether it was done; the next look shows it |
| The change is not healthy | as there: refused with the reason, and the release before goes on serving |
| `/etc/paas/servers.json` cannot be read | the page and the doctor say so. The servers do not just leave the page |
| The two have different versions | it works as long as they understand each other, and says so when they do not |

`pctl servers remove NAME` takes a server out of this Bridge. `pctl servers refuse NAME` on the other one ends what this one may do there; without a name, what
every other server may.

## What to trust it with

The link is SSH with a key of its own (`/etc/paas/keys/servers/`), which only root can read. On the other server that key starts one command, from one
address: `restrict,from="…",command="pctl servers serve main deploy"`. It opens no shell and no tunnel. The name and the role are in that line, so the
server that asks can choose neither.

- **With `--role deploy`, whoever is root on the first server, or an account there with the deploy role, can deploy, go back and restart on the
  other one.** What is deployed is still only what that server's own Git holds, signed as it demands. With `--role read` they see it, and that is all.
- **The first server learns** the names of apps and environments, releases, host names, the titles of findings and the size of the machine; with the
  deploy role also the lines that a deploy prints. No secret, no variable and no data of an app goes over the link.
- **The other way round** the other server has no way to the first one. What it says is cut to size, its names, hosts and releases are checked, and the
  rest is shown as text.

SSH access for root with a key has to be possible on the other server (`PermitRootLogin prohibit-password`, or `forced-commands-only`), from the
address that you gave. One Bridge shows up to 40 other servers.

A recovery kit does not contain this link: a new server is told about the others again, with the same two commands. Uninstalling a server takes away the
keys of others that it accepted.
