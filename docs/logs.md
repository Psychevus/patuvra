# What an app has written

An app writes to its standard output and error, and the server's journal keeps it. Nothing has to be installed or sent anywhere.

```bash
sudo pctl logs shop production                                   # the last 100 lines of the part that visitors reach
sudo pctl logs shop production --service worker -n 500           # of another part
sudo pctl logs shop production --grep "card refused" --since 7d  # looked for back in time
sudo pctl logs shop production --since 2026-12-30T14:00 --until 2026-12-30T14:10
```

Bridge has the same on the app's Logs tab: the last lines, which follow, or a search in the last hour, day, week or in all that is kept.
The [versioned API](api-v1.md) (`GET /api/v1/logs`) and the AI tool `app_logs` take `search`, `since` and `until`.

## A search

It looks for the text as you wrote it, large and small letters alike, in what the app wrote: not in the time or in the name in front of a line. Without a
text you get everything of that time. `--since` and `--until` take `30m`, `2h`, `7d` or a time; one without an offset is the server's own, as the lines have it.

There is no index: an app that nobody searches costs nothing, and a search costs what it reads. So one ends after 8 seconds, 400,000 lines, or as many lines
as you asked for (`-n`, at most 1,000), the newest first. It says how far back it came and how to go on:

```
pctl: 100 lines found; 48,000 looked at, back to 2026-12-30T09:12:44Z: there may be older ones. Go on with --until 2026-12-30T09:12:44Z
```

In JSON `complete` is false then. Two searches run at a time for Bridge, at a low priority; a third waits a moment.

## Secrets

The values that the app was given and everything that has the shape of a known kind of key are taken out by root before anybody reads a line, and before
the search compares anything: looking for a guess never tells whether it is part of a secret, neither by what is found nor by how long it takes. The lines inside
a private key are hidden too when only a part of the key is among the lines shown, and when other lines stand between them.

What a secret looks like after the app has changed it (encoded, cut in two) nobody can know. An app should not write secrets.

## How long lines stay, and which are missing

The journal keeps up to 1 GB for the whole server, at most 30 days (`/etc/systemd/journald.conf.d/`), so how many days it holds depends on how much is written. Each container has a
share of it that the others cannot take. When lines are missing the log says where and how many
([troubleshooting](runbooks/troubleshooting.md#log-lines-are-missing)). For longer, or for more than one server, send them to a collector.
