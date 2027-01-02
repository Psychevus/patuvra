# From your laptop

Bridge shows you a server, and SSH gives you all of it. In between, for the terminal you work in anyway, there is a small `pctl` for your laptop: it follows an app's log as it is written, says
how your apps are, and takes one back.

```bash
curl -fsSO https://bridge.example.org/pctl.py      # one file, from your own server; Python 3.8 or newer, nothing else
python3 pctl.py login https://bridge.example.org
```

It shows a code of eight letters. In Bridge, open **Access > Laptops > Let one in** (the program names the address), type the code, look at what the page says about the laptop, choose what it may do
and for how long, and confirm that it is you. The terminal goes on by itself:

```console
$ python3 pctl.py login https://bridge.example.org
Open https://bridge.example.org/#/laptop where you are signed in to Bridge, and type this code:

    WDJB-MJHT

Waiting. It works for 10 minutes. Let nobody else give you a code: whoever has you type one gets what you may.
Signed in to https://bridge.example.org: deploy, until 2027-01-29.
```

On Windows it is `py pctl.py …`. Put the file into a folder of your `PATH` as `pctl`, and make it executable, if you like it shorter. The server has a command of the same name with much more in it; this one only asks the server's
[versioned API](api-v1.md).

## What it can do

| | |
|---|---|
| `login URL` | sign in, see above. `--role read` asks for less, `--name` says how Bridge calls this laptop |
| `apps` | every environment, its health, its release and its names. Ends with 1 when one is not well |
| `logs APP [ENV] -f` | the last lines, then each new one as it is written. `--service` for another part of the app, `-n` for more lines to begin with |
| `logs APP [ENV] --search TEXT --since 2h` | looks back in time ([logs.md](logs.md)) |
| `releases APP [ENV]` | what was deployed, and what is live |
| `rollback APP [ENV] [--to RELEASE]` | back. You type the environment's name to confirm, or say `--yes` in a script |
| `approve APP [ENV] RELEASE` | lets a release go on that the risk gate holds |
| `doctor`, `events` | what the server finds wrong with itself, and what happened |
| `whoami`, `servers`, `logout` | what you may do and until when; where this laptop is signed in; the end of it |

`ENV` is `production` when you leave it out. `--json` before the command gives every answer to a program. `--server NAME` asks another server than the one you signed in to last.

**A log that is followed** goes on where it was when the network breaks or the server restarts: each answer names the place in the journal after it, and the next question begins there. When the journal itself
had to drop lines, the terminal says how many. Secrets that the server knows are taken out before anything leaves it, and so is a private key, also when it is written line by line while you watch.

## What the laptop holds, and what it may

A key of its own, in `~/.config/pctl/logins.json` (on Windows `%APPDATA%\pctl\logins.json`), readable for you alone. The server keeps a hash of it.

* **It may never more than you.** At every request the server looks at what your account may do at that moment. Turn an account off, lower its role or limit it to some apps, and its laptops follow at
  once. The same for a WireGuard device that is removed.
* **It is never an admin.** It reads, rolls back and approves. It does not change an app's files, settings, secrets or people, and nothing else of Bridge answers it.
* **It ends** after the days you chose (1 to 90, usually 30), with `logout`, or in Bridge under **Access > Laptops > End**. An admin sees and ends everybody's; on the server `pctl api-key list` shows
  them, and `pctl api-key revoke ID` or `all` ends them.
* **You hear of it.** `laptop.signed_in` is in Activity and in your [notifications](notifications.md), with who let it in and from where it asked.

## Is it your laptop that asks?

This way in has one weakness, and it is the same everywhere it is used: somebody can start the program on *their* laptop and send *you* the code ("please type this in to confirm your account"). So type only a code
that you see in your own terminal. Bridge shows the address that the laptop asks from, and warns when your browser is somewhere else. An address of the other kind (IPv4 here, IPv6 there) says nothing, and Bridge then says
nothing about it. Letting one in asks for your passkey or your next code as well ([It is you, once more](team.md#it-is-you-once-more)).

Codes are for ten minutes and for once. An address gets ten of them in ten minutes, and whoever asks for hundreds pushes out his own.

## Where it reaches the server

| Bridge is at | |
|---|---|
| the web sign-in host | works from everywhere |
| the WireGuard name | works while the tunnel is up. A device that may only read makes the laptop's key read |
| `ssh -L 7070:127.0.0.1:7070 SERVER` | `pctl.py login http://127.0.0.1:7070`: plain HTTP is taken for this address only |
| behind Cloudflare Access | does not work: Access wants a person in a browser. Use one of the others |

A server whose certificate your laptop does not know: `--ca FILE` with the authority's certificate. The program never turns the check off, and does not follow a redirect to another address.

**In a pipeline** nobody types a code. Make a key on the server ([api-v1.md](api-v1.md#a-key)) and give the program `PCTL_SERVER` and `PCTL_KEY`; or, to keep it on a machine, `pctl.py login --key URL`, which asks for it.
