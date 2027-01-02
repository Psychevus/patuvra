# The versioned API

For programs: a pipeline that deploys, a script that asks how things are, the [Terraform and OpenTofu provider](terraform.md). It is a small part of
what Bridge can do, and it keeps its shape. Bridge's own [`/api/...`](api.md) grows with its pages.

The whole of it is in [openapi.json](openapi.json), an OpenAPI 3.1 document that is made of the same table that answers the requests. A server gives its
own at `GET /api/v1/openapi.json`, and `pctl api-doc` prints it.

## A key
```bash
sudo pctl api-key add "deploy pipeline" --role read|deploy|admin [--app shop …] [--days 90]
sudo pctl api-key list            # what there is, until when, and when each was used last
sudo pctl api-key revoke ID       # or: all. From the next request on
```

A person's laptop gets its key another way, with a code that is typed in Bridge: [laptop.md](laptop.md). Such a key is taken here like the others, and may never more than that person.

The key is shown once. The server keeps a hash of it, takes it out of everything it says, and forgets it after its days (1 to 366).

| Role | May |
|---|---|
| read | every `GET` |
| deploy | also roll back, and approve a release that the risk gate holds |
| admin | also change an app's files, and take an app away |

`--app` limits a read or deploy key to some apps: what is about the whole server (`/events`, `/doctor`) is closed to it, and `/environments` lists only
those apps. A key opens `/api/v1` and nothing else of Bridge.

```bash
curl -fsS -H "Authorization: Bearer $KEY" https://bridge.example.org/api/v1/environments
```

**Where it is reached.** On every address where Bridge is: `127.0.0.1:7070` on the server or through `ssh -L 7070:127.0.0.1:7070`, the WireGuard name, the
web sign-in host. The address counts too: over a WireGuard device that may read, an admin's key reads. Behind Cloudflare Access a person signs in, so a key is
not taken there.

A session of Bridge (`pctl console`) reads this API as well. It cannot change an app's files here: for that root wants to see an admin's key itself, so that
whoever took over the part of Bridge that faces the network, but holds no key, commits nothing.

## An app is two files
What an app is, is in Git: `apps/<app>/compose.yaml` and `apps/<app>/paas.toml` ([environments.md](environments.md)). The API takes both as text and makes the signed commit that you would
make. There is no second description of an app that could say something else.

1. `POST /app/review` with both files: the difference, what the validator says of every environment, which of them get a new release, what is risky. Nothing
   is written.
2. `POST /app/apply` with the same files and the `base` that the review gave. When somebody else changed the app since, it is refused, and you review again.
   The answer has `commit`, `unit` and `since`.
3. `GET /progress` with those three, for each environment whose review said `redeploys`, until `done`. `result` is then `active`, or `why` says what happened. `approval`
   names a release that waits for a person.

An environment that is in the files no more goes on running, as it does when you take it out of Git yourself. Name it in `end` and its containers go as well; its
volumes stay. `POST /app/remove` does that for the whole app: out of Git, containers away, volumes, databases and backups kept. Deleting data is not part of
this API: `pctl destroy APP ENV --purge-volumes`.

This works where the server signs its own state repository (`mode` is `local-commit`, see `GET /server`). With a repository at GitHub or elsewhere, `review` still answers; the commit
is yours to make.

**Secrets do not go through here.** The files name an environment's sealed file; `pctl secrets set` fills it. A review says when one is missing.

## What the apps used
`GET /usage` gives what `pctl usage` counts ([usage.md](usage.md)): by month, day or hour, for one organization or app if you like. `on` says whether this server counts at all, and `minutes` in a row how much
of the time was seen. A key that is limited to some apps sees those, without `customer`. For a bill, let the server send its hours instead: they come signed and with ids that never change.

`GET /me` says what a key may. `limited: true` with an empty `apps` is an account that has no app yet, or whose organization is gone.

## A log as it is written
`GET /logs/follow` answers as soon as there is a new line, or after `wait` seconds (at most 25) without one, and says in `after` where to go on. Ask again with it, and no line is missed or comes twice, whatever
happened in between. `busy` means that twelve others are waiting already: ask again in two seconds.

## Answers
JSON. `200` is done. Everything else has `{"error": "...", "hint": "..."}`:

| | |
|---|---|
| `400` | what was asked for is not as the document says, or the platform refused it: `error` says what |
| `401` | no key, one that ended or was revoked |
| `403` | the key's role or its apps do not allow it |
| `404`, `405` | no such address, or the other method |
| `409` | another change is being made: try again in a moment. Or a rollback that a database migration holds back |
| `413`, `415` | the body is too large (300 KB for the two files, 4 KB for the rest), or no JSON |

## What stays
Within version 1:

* a path, its method and its role stay; what had to be sent stays enough;
* answers gain fields and lose none, and a field keeps its meaning. A program must not mind a field that it does not know;
* a list of words (`health`, `state`) may gain a word.

`tests/fixtures/api-v1.0.json` holds what 1.0 promised, and the test suite holds every later version against it.
