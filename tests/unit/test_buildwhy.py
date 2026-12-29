"""What a failed build is said to have failed of (pctl/buildwhy.py, R14-357). The lines are those of real builds: npm 10, pnpm 10, Yarn 1 and 4, Bun, uv, Poetry, pip."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import builder  # noqa: E402
import buildwhy as b  # noqa: E402

LAST = 'ERROR: failed to build: failed to solve: process "/bin/sh -c x" did not complete successfully: exit code: 1\n'


def log(*lines: str, code: int = 1, beside: str = "") -> str:
    """BuildKit's plain progress of a build whose step 12 fails while step 9 goes on."""
    return ("#1 [internal] load build definition from Dockerfile\n#1 DONE 0.0s\n" + f"#9 0.311 {beside}\n" + "".join(f"#12 1.427 {x}\n" for x in lines) +
            f'#12 ERROR: process "/bin/sh -c x" did not complete successfully: exit code: {code}\n------\n > [deps 5/5] RUN x:\n------\n' + LAST.replace("code: 1", f"code: {code}"))


class Reasons(unittest.TestCase):
    CASES = (
        ("npm error `npm ci` can only install packages when your package.json and package-lock.json or npm-shrinkwrap.json are in sync.",
         "package-lock.json is older than package.json: run `npm install` on your own machine and commit package-lock.json"),
        (' ERR_PNPM_OUTDATED_LOCKFILE  Cannot install with "frozen-lockfile" because pnpm-lock.yaml is not up to date', "pnpm-lock.yaml is older than package.json"),
        ("error Your lockfile needs to be updated, but yarn was run with `--frozen-lockfile`.", "yarn.lock is older than package.json"),
        ("➤ YN0028: │ The lockfile would have been modified by this install, which is explicitly forbidden.", "yarn.lock is older than package.json"),
        ("error: lockfile had changes, but lockfile is frozen", "bun.lock is older than package.json"),
        ("error: The lockfile at `uv.lock` needs to be updated, but `--locked` was provided.", "uv.lock is older than pyproject.toml: run `uv lock`"),
        ("pyproject.toml changed significantly since poetry.lock was last generated. Run `poetry lock` to fix the lock file.", "poetry.lock is older than pyproject.toml"),
        ("Error: pg_config executable not found.", "the image has no compiler: set compiler = true under [autodeploy.recipe]"),
        ("error: [Errno 2] No such file or directory: 'gcc'", "the image has no compiler"),
        ("error: command 'gcc' failed: No such file or directory", "the image has no compiler"),
        ("../meson.build:1:0: ERROR: Unknown compiler(s): [['cc'], ['gcc'], ['clang']]", "the image has no compiler"),
        ("npm error gyp ERR! find Python --python was not set on the command line", "the image has no compiler"),
        ("error Couldn't find the binary git", "the image has no git: set compiler = true"),
        ("pnpm: not found: git", "the image has no git"),
        ("npm error enoent spawn git ENOENT", "the image has no git"),
        ("  ERROR: Error [Errno 2] No such file or directory: 'git' while executing command git version", "the image has no git"),
        ("fatal: could not read Username for 'https://github.com': terminal prompts disabled", "a package comes from a Git repository that wants a login"),
        ("git@github.com: Permission denied (publickey).", "a Git repository that wants a login"),
        ("npm error code E401", "a package registry wants a login"),
        (' ERR_PNPM_FETCH_403  GET https://npm.pkg.github.com/@a%2Fb: Forbidden - 403', "a package registry wants a login"),
        ("ERROR: 401 Client Error: Unauthorized for url: https://pypi.example.com/simple/x/", "a package registry wants a login"),
        ("error: can't find Rust compiler", "not ready made for this Python"),
        ("FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory", "--max-old-space-size=3072 npm run build"),
        ("Error: POSTGRES_URL environment variable is not set", 'build_command = "POSTGRES_URL=postgresql://none.invalid/none npm run build"'),
        ("error: Environment variable not found: DATABASE_URL.", "the build asks for DATABASE_URL"),
        ("Error: Missing required environment variable: AUTH_SECRET", 'build_command = "AUTH_SECRET=none npm run build"'),
        ("decouple.UndefinedValueError: SECRET_KEY not found. Declare it as envvar or define a default value.", "the build asks for SECRET_KEY"),
        ("Error: Invalid environment variables", "the build asks for environment variables, and a build is given none of the app's secrets"),
        ("npm error network request to https://npm.example.com/x failed, reason: getaddrinfo ENOTFOUND npm.example.com", "the build could not reach npm.example.com"),
        ("fatal: unable to access 'https://git.example.com/a.git/': Could not resolve host: git.example.com", "the build could not reach git.example.com"),
    )

    def test_each_ending_and_what_to_do(self):
        for line, says in self.CASES:
            with self.subTest(line=line):
                self.assertIn(says, b.says(log("some output", line, "and more"), True))
                self.assertLess(len("the Dockerfile build: " + b.says(log(line), True)), 300)       # what a build's record keeps of it

    def test_with_a_dockerfile_of_ones_own_the_advice_is_for_it(self):
        for line, says in (("Error: pg_config executable not found.", "install one in the Dockerfile before this step"), ("pnpm: not found: git", "install it in the Dockerfile"),
                           ("JavaScript heap out of memory", "for the build step in the Dockerfile"), ("Error: POSTGRES_URL is not set", "RUN POSTGRES_URL=postgresql://none.invalid/none ...")):
            self.assertIn(says, b.says(log(line), False))
            self.assertNotIn("recipe", b.says(log(line), False))

    def test_a_step_that_was_stopped_for_its_memory(self):
        self.assertIn("more memory than it may have", b.says(log("Killed", code=137), True))

    def test_what_another_step_prints_is_no_reason(self):
        self.assertEqual(b.says(log("src/a.ts(3,1): error TS2304: Cannot find name 'x'.", beside="Error: POSTGRES_URL environment variable is not set"), True), "")

    def test_a_log_without_steps_is_read_at_its_end(self):
        self.assertIn("no git", b.says("pnpm: not found: git\n", True))
        self.assertEqual(b.says("pnpm: not found: git\n" + "x" * 20001, True), "")

    def test_the_record_of_a_build_says_it(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.log"
            f.write_text(log("pnpm: not found: git"))
            self.assertTrue(builder._detail_from_log(f, True).startswith("a package comes from Git"))
            f.write_text(log("something else"))
            self.assertEqual(builder._detail_from_log(f, True), LAST.strip())
            self.assertEqual(builder._detail_from_log(Path(d) / "none.log", True), "")


class TheDatabase(unittest.TestCase):
    def test_a_page_that_the_build_fills_from_it(self):
        for text in ("PrismaClientInitializationError: Can't reach database server at `none.invalid:5432`", "Error: connect ECONNREFUSED 127.0.0.1:5432", "getaddrinfo ENOTFOUND none.invalid",
                     "psycopg2.OperationalError: could not translate host name \"none.invalid\" to address", "OperationalError: connection to server at \"127.0.0.1\", port 5432 failed: Connection refused\n"
                     "\tIs the server running on that host and accepting TCP/IP connections?", "(2002, \"Can't connect to MySQL server on 'db' (111)\")"):
            for recipe in (True, False):
                self.assertIn("the build asks the app's database, and a build reaches none", b.says(log(text), recipe), text)
        self.assertNotIn("database", b.says(log("Error: connect ECONNREFUSED 127.0.0.1:3000"), True))

    def test_a_stand_in_has_the_form_of_what_it_stands_for(self):
        for name, want in (("DATABASE_URL", "postgresql://none.invalid/none"), ("REDIS_URL", "redis://none.invalid/none"), ("API_URL", "https://none.invalid/none"), ("SECRET_KEY", "none")):
            self.assertEqual(b.stand_in(name), want)


if __name__ == "__main__":
    unittest.main()
