# Patuvra test app "nextjs-realistic": Next.js 15 standalone output behind a custom server
# (server.mjs: WebSockets, X-App-Version, heartbeat job, graceful SIGTERM drain).
# Build in the test VM or CI, never on the production host:
#   docker build --build-arg APP_VERSION=v1 -t nextjs-realistic:v1 .

# Base image, pinned by exact tag. For byte-for-byte reproducible builds also pin the digest:
#   --build-arg NODE_IMAGE=node:22.23.5-alpine3.24@sha256:<digest>
# (get it with `docker buildx imagetools inspect node:22.23.5-alpine3.24`; Docker Hub listed
# sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a on 2026-12-02,
# re-check before relying on it).
ARG NODE_IMAGE=node:22.23.5-alpine3.24

# ---------------------------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS deps
WORKDIR /src
COPY package.json package-lock.json* ./
# Commit a package-lock.json to get `npm ci` (generate it with the same image, e.g.
#   docker run --rm -v "$PWD":/w -w /w node:22.23.5-alpine3.24 npm install --package-lock-only).
# Without one the exact versions in package.json are used; transitive versions may drift.
RUN if [ -f package-lock.json ]; then \
      npm ci --no-audit --no-fund; \
    else \
      echo "WARNING: no package-lock.json, falling back to npm install" >&2; \
      npm install --no-audit --no-fund; \
    fi

# ---------------------------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS build
WORKDIR /src
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /src/node_modules ./node_modules
COPY . .
# "prebuild" writes public/big.bin; next build type-checks (strict) and emits .next/standalone
RUN npm run build

# ---------------------------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS runtime
WORKDIR /app
ARG APP_VERSION=dev
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0 \
    APP_VERSION=${APP_VERSION}

# Standalone server tree (traced node_modules incl. next and pg) plus what it does not copy itself.
# Files stay root-owned and read-only for uid 10001.
COPY --from=build /src/.next/standalone ./
COPY --from=build /src/.next/static ./.next/static
COPY --from=build /src/public ./public
COPY --from=build /src/server.mjs ./server.mjs
COPY --from=build /src/scripts ./scripts
COPY --from=build /src/migrations ./migrations
# server.mjs loads 'ws', which no app code imports, so Next does not trace it.
# ws has no runtime dependencies: its folder is complete on its own.
COPY --from=build /src/node_modules/ws ./node_modules/ws

# Read-only root filesystem: Next.js may write under .next/cache, so point it at /tmp (tmpfs at
# runtime; server.mjs creates the target directory on start). Then fail the build, not the
# release, if any runtime module of the custom server or the migration runner is missing.
RUN rm -rf .next/cache && ln -s /tmp/next-cache .next/cache \
 && node -e "for (const m of ['next', 'pg', 'ws']) require(m)" \
 && node -e "require('./.next/required-server-files.json')"

USER 10001:10001
EXPOSE 3000

# No curl/wget in the image: use Node's fetch. Compose healthchecks override this one.
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api/healthz',{signal:AbortSignal.timeout(2500)}).then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]

# Migrations first; a failure exits non-zero and the server never starts (health gate blocks the
# release). `exec` makes node the signal target, so SIGTERM reaches server.mjs directly.
CMD ["sh", "-c", "node scripts/migrate.mjs && exec node server.mjs"]
