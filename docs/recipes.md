# Builds without a Dockerfile (recipes)

A server build (`build = "server"`, [autodeploy.md](autodeploy.md)) of a commit that has no Dockerfile is built from
a recipe. The recipe reads the repository's files, never runs them, and writes an ordinary Dockerfile. That
Dockerfile is in the build log, in Bridge and in `pctl build recipe APP`. Anyone can read it, check it, or copy it
into the repository to take it over. No build tool sits between the code and BuildKit.

## What a recipe recognises

| Stack | Read from | Runs as |
|---|---|---|
| Next.js | `next` in package.json, next.config | `output: 'standalone'`: `node server.js`; `output: 'export'`: static files; otherwise `next start` |
| Nuxt | `nuxt` | the Nitro server (`.output/server/index.mjs`); a build script that runs `nuxt generate`: static files |
| SvelteKit | `@sveltejs/kit` and its adapter | adapter-node: `node build`; adapter-static: static files |
| Astro | `astro` | static files; with `@astrojs/node`: its server entry |
| React Router 7, Remix | `@react-router/serve`, `@remix-run/serve` | their own server |
| NestJS | `@nestjs/core` | `node dist/main` |
| Angular, Create React App, Vite | their build tool | static files (single-page fallback to index.html) |
| Gatsby, Docusaurus, Eleventy, Hexo, VitePress, VuePress, Vue CLI, Ember, Rsbuild, webpack | the tool in package.json | the folder that it writes, as static files |
| Other Node.js apps | the `start` script, a Procfile `web:` line, or `main` | that command (a dev server such as `vite` or `next dev` is refused) |
| Django | `manage.py`, its `wsgi.py` | gunicorn; `collectstatic` when `STATIC_ROOT` is set |
| FastAPI | `FastAPI()` in a module, or a function that makes and returns it | uvicorn |
| Flask | `Flask(...)` in a module, or a function such as `create_app()` | gunicorn |
| Streamlit, Gradio | the package, and the script that uses it | `streamlit run`, `python` |
| Other Python apps | a Procfile `web:` line, `main.py`, `app.py`, `server.py` | that command |
| Go | go.mod, the `package main` folder | a static binary (CGO only for go-sqlite3) |
| Rust | Cargo.toml, Cargo.lock | the release binary |
| Static site | `index.html` at the top or in public/, site/, www/, docs/ | Caddy |

Package managers come from the lockfile: npm, pnpm, Yarn (1 and newer) or Bun, and for Python uv, Poetry,
requirements.txt or pyproject.toml. A project without a lockfile is built, with a warning that the build is not
repeatable. pnpm and Yarn are used in the version that `packageManager` names, else in one that reads the lockfile.

A repository often holds more than one thing. A framework with a server of its own (Next.js, Nuxt, NestJS and the like)
is the app whatever lies beside it. A package.json beside a Django, Flask, Go or Rust app is taken for what it mostly is
there, the tool that makes that app's styles and scripts: its build runs too, and the finished files go into the image.
Laravel and other PHP, Ruby, Java, .NET and Elixir apps, Hugo and Jekyll sites have no recipe: the wizard says what it
found, and that such a project needs a Dockerfile. A file that a program would run (`.php`, `.jsp` and the like) and a
file whose name begins with a dot are never handed out by a static site.

Versions come from `engines.node`, `.nvmrc` or `.node-version` (Node 22, 24 or 26; 24 when none is named), from
`.python-version`, `runtime.txt` or `requires-python` (Python 3.11 to 3.15; 3.13 when none is named). Go builds
with the newest pinned Go (1.25 to 1.27), which builds modules written for older versions; `GOTOOLCHAIN=local` keeps
it from downloading another. A range picks the maintained line nearest the default. A version
outside every maintained line is built with the closest newer one, and the build says so.

Packages with compiled parts are published ready made for the Pythons of their day. Where a project leaves its Python
open and pins such a package, the recipe takes the Python nearest to the default for which all its pins are there
(`psycopg2-binary==2.9.9`: Python 3.12), and says so. `tools/recipes/wheels.py` compares its table with PyPI. A package
that exists as source only, such as `psycopg2` and `mysqlclient`, is compiled in a build stage that has a compiler, and the
libraries it links to come along; that compiler is never part of the image that runs.

## The start command

The app is the container's first process, so that it gets the stop signal and can finish its requests. A start script is
read for what it runs: `npm start` that calls `node server.js` becomes that program, without npm in between, and through
other scripts (`npm run serve`) too. `NODE_ENV=production node server.js` and `cross-env` keep their variables. Of
`a && b` both run, in that order, and the last one becomes the first process. What a start script builds first
(`tsc && node dist/index.js`) is built once, with the image. `nodemon server.js` becomes `node server.js`: nobody edits the
files of an image. A program that comes with a development package (`tsx`, `ts-node`) keeps the development packages in the
image, and the build says so.

A Go or Rust program starts in `/srv`, with the other files of the repository beside it (templates, migrations,
static files), so that relative paths lead where they do on the developer's machine.

## The database and its migrations

An image from a recipe can bring the database up to date before each release starts
([jobs.md](jobs.md#release-command)). The tools that are known: Prisma, Drizzle, Knex, Sequelize, TypeORM, Django, Flask-Migrate,
Alembic, and a script of the project's own that is named for it (`db:migrate`). When the code reads the address of a
database, Bridge > Launch and `pctl init` write that command into paas.toml:

```toml
[release]
command = ["prisma", "migrate", "deploy"]
```

The recipe then keeps the tool and the migrations in the image, also when it is a development package. A command that is
added to `[release]`, `[jobs.NAME]` or a worker later is noticed: the image is built anew for it within a minute or two.
A build script that runs the migrations (`prisma migrate deploy && next build`) is built without that part, because no
build here reaches a database, and that part is what the wizard proposes as the release command. `build_command` in
paas.toml is never changed.

A build that asks for the address of a database without using it, as Prisma's configuration does, gets one that leads
nowhere, in the build stages only. A build gets no secret of the app; variables that the browser may see reach it with
`build_env = true` ([autodeploy.md](autodeploy.md#build-variables)).

## What every recipe does
- **Base images pinned by digest.** Debian (trixie) slim images for Node.js and Python, distroless for Go and Rust,
  and for static files the same Caddy image the edge proxy runs. A new digest arrives with an upgrade of this
  software, never by itself. `tools/recipes/pins.py` shows which pins are behind.
- **Tools pinned too.** gunicorn, uvicorn, Poetry, corepack, and uv (installed from PyPI with `--require-hashes`).
- **Dependencies from the lockfile, in frozen mode**, in a stage of their own with BuildKit cache mounts. A code
  change does not reinstall them.
- **Development dependencies stay behind.** The runtime stage gets the production dependencies and the build
  output, not the build tools.
- **An ordinary user.** The app runs as uid 10001 and cannot change its own files, so the compose policy
  (`read_only`, a numeric non-root `user`) holds without changes.
- **Build variables never land in a layer.** With `build_env = true` the browser-visible variables reach the build
  step as the BuildKit secret `buildenv` (see autodeploy.md).
- **A health check that works in the image.** Images without a shell (Go, Rust) carry a small compiled probe at
  `/bin/healthcheck`; the others use node, bun, python or Caddy's wget. Bridge > Launch writes the matching compose
  health check. What an image from your own Dockerfile needs for one: [onboarding.md](onboarding.md#an-app-with-a-dockerfile-of-its-own).
- **The app's port.** The app listens on 0.0.0.0 and the port in paas.toml, which the recipe sets as `PORT`.
  Go and Rust programs must read `$PORT`; Node.js and Python servers started by the recipe already do.

## Settings
All optional, in the app's paas.toml:

```toml
[autodeploy]
build = "server"
context = "web"                  # the folder that is built (a monorepo)
builder = "auto"                 # "auto": the Dockerfile at the context if the commit has one, else a recipe
                                 # "recipe": always the recipe; "dockerfile": always your own

[autodeploy.recipe]
start = "node dist/server.js"    # the command that runs the app
build_command = "npm run build:prod"
output = "dist/client"           # a static site's build folder
main = "./cmd/api"               # Go: the main package
compiler = true                  # Node.js, Python: packages are compiled in the build (found by itself for the usual ones)
```

The port is paas.toml's `port` (1024 or higher: the app runs as an ordinary user). `check_target` names a stage of
your own Dockerfile, so it needs one.

## Seeing it, and taking it over
- `pctl build recipe APP [--ref BRANCH]` reads the branch head and prints what a build would use: your Dockerfile,
  or the recipe with its evidence, warnings, pinned images and every file it writes. Nothing is built.
- `pctl build recipe APP --eject DIR` (admin) writes those files into a new folder: the Dockerfile, a
  `.dockerignore` and, where needed, `.patuvra/` with the Caddyfile or the probe's source. Commit them to the
  repository and the next build uses your Dockerfile.
- `pctl init` in a repository without a Dockerfile writes the same files next to the manifests.
- The build log starts with the recipe's evidence and the full Dockerfile. The build record keeps the recipe's name,
  shown in Bridge beside the build.

## How it builds
The generated files travel beside the source in the build's tar (`recipe/`), never inside the repository's folder:
the Dockerfile copies them with `COPY --from=recipe`, a named build context. They cannot collide with the app's own
files, and a static site never publishes them. The repository's `.dockerignore` is kept; without one a default
leaves out `.git`, `node_modules`, `.env` files and build caches.

Real builds of about eighty sample apps run with `tests/realistic/recipe_builds.py`: one per stack, and those of
`recipe_samples.py`, written the way people write them (install scripts, patches, workspaces, old pins, migrations). Each
image must start as uid 10001 with a read-only root file system and no capabilities, answer its page and pass its own health
check. `tests/realistic/no_dockerfile_e2e.py` goes the whole way on an installed server: from a repository's address in
Bridge to the push that changes the app's database.
