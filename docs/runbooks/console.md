# Runbook: getting into Bridge

Bridge listens on the server's own loopback address only (`127.0.0.1:7070`). systemd holds the port and starts Bridge at
the first request; it ends by itself after ten minutes without one, so it costs nothing while nobody looks.

| Way in | When | Set up with |
|---|---|---|
| SSH forward | always there, also when everything else is broken | nothing |
| WireGuard | your own devices, no password and no link | [access.md](../access.md#using-it) |
| Web sign-in | a team, from any browser | `sudo pctl access web setup`, then `sudo pctl ingress --apply --console` or a tunnel ([access.md](../access.md)) |

## Over SSH

```bash
sudo pctl console                  # prints a link for a read-only session
sudo pctl console --role deploy    # may deploy, roll back and approve
sudo pctl console --role admin     # may also change the server's settings
```
The command prints two lines. The first one is for a terminal on your own computer and stays open while you use Bridge:
```
ssh -N -L 7070:127.0.0.1:7070 root@<server>
```
Then open the printed link. It is valid for 12 hours, and it is a key: whoever has it has the session. The page takes the
key out of the address bar at once and keeps it in that tab only.

**The local port is taken** (`cannot listen to port: 7070`; Windows: `bind [127.0.0.1]:7070: Permission denied`): use any
other one in both places. `sudo pctl console --local-port 17070` prints the two lines that way. On Windows
`netsh interface ipv4 show excludedportrange protocol=tcp` lists the ports it keeps for itself.

**End sessions:** `sudo pctl console --list` shows the open ones, `sudo pctl console --revoke ID` ends one and
`--revoke all` ends every one, whichever way they came in.

## When it does not open

| What you see | What it is |
|---|---|
| "Can't reach the platform API", or the browser cannot connect | the SSH forward has ended, or on the server `systemctl status paas-console.socket` is not `active (listening)`: `sudo systemctl start paas-console.socket` |
| 401 | the session has ended: ask for a new link |
| 421 | the address in the browser is not one Bridge answers to: use `127.0.0.1` or `localhost`, or the name you gave it |
| 409 | another command that changes something is running: try again when it has ended |
| Bridge opens and a page of it says it could not be read | `sudo pctl broker-access check` names the file ([troubleshooting.md](troubleshooting.md)) |

Everything Bridge shows and does has a command: `sudo pctl status`, `sudo pctl doctor`, `sudo pctl rollback APP ENV`. If
Bridge is what is broken, `journalctl -u paas-console -u paas-console-broker -n 50` says why.

`install.sh` switches Bridge on. After an installation by hand: `sudo PAAS_ENABLE_CONSOLE=1 host/bootstrap.sh`
([bootstrap.md](bootstrap.md)).
