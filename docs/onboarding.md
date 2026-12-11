# Launching an app (Bridge > Launch, 0.4.0)

One journey, five stages: **Source -> Understand -> Configure -> Review -> Launch**. Code:
`pctl/onboarding.py` (engine), `pctl/console.py` (API), `console/flows.js` (UI).

1. **Source**: a ready-made app (docs/catalog.md), or a repository on any Git host: public over https (shallow,
   blob-limited clone into a private temp dir; only public addresses, no redirects, no hooks, no symlinks, no
   submodules; deleted right after the analysis), or private over SSH with the app's own read-only deploy key and a
   pinned host key ([repositories.md](repositories.md)). Test VM only: allow-listed local paths.
2. **Understand**: static analysis, never executing the code. Every claim carries file:line
   evidence: framework, package manager, health endpoint, long-lived connections (WebSockets,
   streaming, SSE), databases, migrations, Dockerfile review (unpinned base, root user) or, without a
   Dockerfile, the recipe that builds it and the Dockerfile it writes ([recipes.md](recipes.md)), and every
   environment variable the code reads, classified as secret (encrypted, delivered as a file),
   build-time public (`NEXT_PUBLIC_*`, `VITE_*`: baked into the bundle, set in CI), configuration
   (with defaults from `.env.example`) or provided by the platform (PORT, NODE_ENV, PAAS_RELEASE, PAAS_APP, PAAS_ENV).
3. **Configure**: how it is built (a public GitHub repository, with or without a Dockerfile: on this server from every push
   to its branch, no CI and no keys, when the host can run the build VM; otherwise GitHub Actions, and the
   reason is shown), name, environments (production, staging, per-PR previews), hosts, memory with the
   reasoning behind the recommendation, configuration values; port, health path and a prebuilt image
   behind "Advanced".
4. **Review**: the generated `compose.yaml` and `paas.toml`, checked by the same policy code reconcile
   uses; capacity against the host's memory budget (old + new run together during a switch); a
   deterministic launch-risk read-out (migrations must be backward compatible, build-time variables,
   long-lived connections get 30 s drain and a 35 s stop grace, Dockerfile issues).
5. **Launch**: the path depends on GitOps trust, never on the wizard:
   * remote state repository: the files go into a pull request you review; this server's build or CI pins the digest;
   * built on this server: after the signed commit the next autodeploy run (each minute) builds the branch in a
     throwaway VM, records the digest in a second signed commit, and the screen shows "Built on this server"
     between the signature and the container start (the first build also prepares the VM);
   * test VM (local repository + test signer, `onboarding_local_commit`): Bridge commits and signs,
     reconcile deploys, and the screen follows the facts live: signature verified -> container
     started -> health check -> atomic switch -> HTTP probe on the hostname answered by the new release;
   * otherwise: copy the files into your state repository and sign the commit.
   Secrets are encrypted per app and environment with the state repository's recipients; plaintext
   never reaches Git or browser storage.
