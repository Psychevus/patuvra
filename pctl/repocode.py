"""What a repository's code says about itself: which environment variables it reads, and where it answers a health check.

    reads(name)            is a file of this name read at all
    variables(name, text)  [(NAME, line), ...]: what it asks its environment for, in the languages people write servers in
    health_route(files)    (path, "file:line") from (name, text) of every file, None when it has none: a route in a file of its name, what a
                           framework brings, then a path in the code

Only text is looked at; nothing of the repository runs.
"""
from __future__ import annotations

import bisect
import re
from collections.abc import Iterable

CODE = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".py", ".go", ".rb", ".php", ".java", ".kt", ".rs", ".cs", ".ex", ".exs",
        ".svelte", ".vue", ".astro", ".prisma")
_BUILD = re.compile(r"(?:^|/)(?:pom\.xml|build\.gradle(?:\.kts)?)$")
_SPRING = re.compile(r"(?:^|/)application[\w-]*\.(?:ya?ml|properties)$")

_N = r"([A-Z][A-Z0-9_]{1,63})"
_ASKS = [re.compile(p) for p in (
    rf"\b(?:process\.env|import\.meta\.env|Bun\.env)\.{_N}\b",
    rf"(?:process\.env|import\.meta\.env|Bun\.env|os\.environ|\bENV|\$_ENV)\[\s*['\"]{_N}['\"]\s*\]",
    # Python and django-environ, Go, Ruby, PHP and Laravel, Java, Rust, C#, Elixir, Deno
    r"(?:os\.environ\.get|os\.(?:Getenv|LookupEnv)|\bENV\.fetch|\bgetenv|\benv::var(?:_os)?|GetEnvironmentVariable|System\.(?:get_env|fetch_env!?)"
    rf"|\b(?:env|config)(?:\.[a-z_]+)?)\(\s*['\"]{_N}['\"]",
    rf"\benv(?:config)?:\"{_N}\b",                                       # a Go struct's tag
)]
_SPRING_ASKS = re.compile(rf"\$\{{{_N}(?::[^}}]*)?\}}")                  # @Value("${NAME}"), and application.yml
_TAKEN_APART = re.compile(r"\{([^{}]{1,2000})\}\s*=\s*(?:process|Bun|import\.meta)\.env\b")       # const { A, B: b = 1 } = process.env

_WORD = r"(?:healthz?|health-?check|livez)"
_ROUTE_FILES = [re.compile(p) for p in (
    rf"^(?:src/)?(?:app|pages)/((?:api/)?{_WORD})(?:/route)?\.[mc]?[jt]sx?$",                       # Next.js
    rf"^src/routes/((?:api/)?{_WORD})/\+server\.[jt]s$",                                            # SvelteKit
    rf"^server/(?:routes/)?((?:api/)?{_WORD})(?:\.get)?\.[mc]?[jt]s$",                              # Nuxt, Nitro
    rf"^app/routes/((?:api\.)?{_WORD})\.[jt]sx?$",                                                  # Remix, React Router
)]
_BROUGHT = [(re.compile(f), re.compile(p), path) for f, p, path in (
    (r"(?:^|/)config/routes\.rb$", r"get\s+['\"]/?([\w/-]+)['\"]\s*(?:=>|,\s*to:)\s*['\"]rails/health#show", None),
    (r"(?:^|/)bootstrap/app\.php$", r"\bhealth:\s*['\"]/?([\w/-]+)['\"]", None),
    (_BUILD.pattern, r"spring-boot-starter-actuator", "actuator/health"),
)]
_IN_CODE = re.compile(rf"['\"`](?:(?:GET|ANY|HEAD) )?/((?:[a-z0-9_-]+/){{0,2}}{_WORD})/?['\"`]")


def reads(name: str) -> bool:
    return name.endswith(CODE) or bool(_BUILD.search(name) or _SPRING.search(name))


def _line(text: str, at: int) -> int:
    return text.count("\n", 0, at) + 1


def variables(name: str, text: str) -> list[tuple[str, int]]:
    got = [(m[1], m.start()) for rx in _ASKS for m in rx.finditer(text)]
    if name.endswith((".java", ".kt")) or _SPRING.search(name):
        got += [(m[1], m.start()) for m in _SPRING_ASKS.finditer(text)]
    for m in _TAKEN_APART.finditer(text):
        got += [(w[1], m.start(1) + w.start(1)) for w in re.finditer(rf"(?:^|,)\s*{_N}\s*(?=[:=,]|$)", m[1])]
    ends = [m.start() for m in re.finditer("\n", text)] if got else []
    return sorted({(n, bisect.bisect_left(ends, at) + 1) for n, at in got}, key=lambda g: (g[1], g[0]))


def health_route(files: Iterable[tuple[str, str]]) -> tuple[str, str] | None:
    best: dict[int, tuple[str, str]] = {}
    for name, text in files:
        for rx in _ROUTE_FILES:
            if m := rx.match(name):
                return "/" + m[1].replace("api.", "api/"), name
        for which, rx, path in _BROUGHT:
            if which.search(name) and (m := rx.search(text)):
                best.setdefault(1, ("/" + (path or m[1]), f"{name}:{_line(text, m.start())}"))
        if name.endswith(CODE) and 2 not in best and (m := _IN_CODE.search(text)):
            best[2] = ("/" + m[1], f"{name}:{_line(text, m.start())}")
    return best[min(best)] if best else None
