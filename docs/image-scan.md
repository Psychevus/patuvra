# Known faults in images

An image that was good when it was built is not for ever: faults are found in the packages it holds. `pctl scan` looks at every image that runs here, the apps', the
data services' and the platform's own, and names what is known about them. It is off until you ask for it, because it takes room:

```toml
[platform]
image_scan = true
```

Then it runs once a day, after the clean-up of old images. `sudo pctl scan --now` does it at once, whether it is on or not.

```bash
pctl scan                 # the last result: how many of each severity, how many have a fix, the worst five of each image
pctl scan shop            # everything that was found in an app's image, up to forty
sudo pctl scan --accept CVE-2026-1234 --reason "the program is never run" --days 90
```

## What you are told
- A **critical** fault that has a fix, in an app's image, is a high finding of `pctl doctor`: build the app again on a newer base image and deploy it.
- The same in an image of a service or of the platform is a medium one. Those images are pinned by this release, so the fix is a newer release; `pctl service update` then
  takes it to a service.
- A scan that failed, or that has not been for seven days, is a medium one. So is an image that could not be looked at, with the reason.
- Everything else is in `pctl scan` and nowhere else. A fault without a fix is listed, and the doctor is silent about it.

**Nothing is stopped or refused for what is found.** A fault in a package says that the package has it, not that your app can be reached through it. When you have looked and it
does not concern you, `--accept` silences that one with your reason and an end, 365 days at most; the reason is shown to whoever looks next, and it is an event.

## What it does not see
- A program without a record of what it was made from: a binary copied into an empty image. "Nothing in it that the scanner knows" is not "nothing wrong".
- A Java archive that does not say in itself what it is. Those that Maven and Gradle make do; the second list that names the others by their checksum (800 MB) is not fetched.
- Your own code, secrets and settings. It compares package versions with a list.
- An image that is stored and does not run.

## The scanner is not trusted
It is [Trivy](https://github.com/aquasecurity/trivy), and in March 2026 [releases of it were replaced](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) by
ones that sent away what they found on the machines they ran on. So here it is pinned by its digest and gets nothing to do harm with: no network at all, no rights, no secret, a file system it cannot
write, 512 MB of memory, and two things to read: one image, written out by Docker, and the list. This server fetches the list itself (from `mirror.gcr.io`, else `ghcr.io`) and
checks it against the digest its registry names. What the scanner answers is read as data. The Docker guard lets root alone mount that directory, and only to be read.

A pinned digest says that it is the same image as when this release was made. That it was a good one then, it does not say: its signature is a keyless one, which this platform does not check.

## What it costs
A download of 160 MB when there is a newer list (it changes several times a day), then about 3 GB of disk for as long as it runs, and as much as the largest image twice. Four images took
17 seconds on a test server. With less room or less than 800 MB of free memory it does not begin, and says so. An image is looked at once for each list. When it ends, the list and the copy of the image are gone;
the scanner's own image (210 MB) stays.

Root keeps the result in its ledger (`/var/lib/paas-ledger/image-scan.json`); Bridge reads a copy. `pctl --json scan` gives all of it. Exit 1 means that a scan or one of its images failed, not that
something was found.
