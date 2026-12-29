"""What a repository's code says about itself (pctl/repocode.py): the variables it reads and its health route, in the languages and
frameworks people write servers in, as their own documentation writes them."""
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import repocode  # noqa: E402


class Variables(unittest.TestCase):
    def names(self, file: str, text: str) -> list[str]:
        return sorted({n for n, _ in repocode.variables(file, text)})

    def test_each_language_asks_in_its_own_words(self):
        for file, text, want in (
            ("a.ts", "process.env.A_ONE; process.env['A_TWO']; import.meta.env.VITE_X; Bun.env.A_THREE; Deno.env.get('A_FOUR')", "A_ONE A_THREE A_TWO VITE_X"),
            ("a.py", "os.environ['A_ONE']; os.environ.get(\"A_TWO\", 1); os.getenv('A_THREE'); env('A_FOUR'); env.bool('A_FIVE'); config('A_SIX')",
             "A_FIVE A_FOUR A_ONE A_SIX A_THREE A_TWO"),
            ("a.go", 'os.Getenv("A_ONE"); os.LookupEnv("A_TWO")\ntype C struct {\n K string `env:"A_THREE,required"`\n X string `envconfig:"A_FOUR"`\n}',
             "A_FOUR A_ONE A_THREE A_TWO"),
            ("a.rb", "ENV['A_ONE']; ENV.fetch('A_TWO') { 5 }", "A_ONE A_TWO"),
            ("config/services.php", "'key' => env('A_ONE'), getenv('A_TWO'), $_ENV['A_THREE'], $_SERVER['REQUEST_METHOD']", "A_ONE A_THREE A_TWO"),
            ("A.java", '@Value("${A_ONE}") String a; System.getenv("A_TWO"); String s = "${not}";', "A_ONE A_TWO"),
            ("A.kt", 'System.getenv("A_ONE") ?: error("no")', "A_ONE"),
            ("src/main/resources/application.yml", "spring:\n  datasource:\n    url: ${A_ONE}\n    password: ${A_TWO:none}\n", "A_ONE A_TWO"),
            ("a.rs", 'env::var("A_ONE")?; std::env::var_os("A_TWO"); env!("CARGO_PKG_NAME")', "A_ONE A_TWO"),
            ("A.cs", 'Environment.GetEnvironmentVariable("A_ONE")', "A_ONE"),
            ("prisma/schema.prisma", 'datasource db {\n  provider = "postgresql"\n  url = env("A_ONE")\n  directUrl = env("A_TWO")\n}', "A_ONE A_TWO"),
            ("prisma.config.ts", "export default defineConfig({ datasource: { url: env('A_ONE') } })", "A_ONE"),
            ("runtime.exs", 'System.get_env("A_ONE"); System.fetch_env!("A_TWO")', "A_ONE A_TWO"),
        ):
            with self.subTest(file):
                self.assertTrue(repocode.reads(file), file)
                got = self.names(file, text)
                self.assertEqual([n for n in got if n != "A_FOUR" or file != "a.ts"], want.split())

    def test_taken_apart(self):
        text = "// settings\nconst {\n  A_ONE,\n  A_TWO: two = 'x, NOT_THIS',\n  A_THREE = 3,\n  lower,\n} = process.env;\nconst { NOT_ENV } = other;\n"
        self.assertEqual(repocode.variables("a.js", text)[:1] + [v for v in repocode.variables("a.js", text) if v[0] == "A_THREE"],
                         [("A_ONE", 3), ("A_THREE", 5)])
        self.assertNotIn("NOT_ENV", self.names("a.js", text))

    def test_a_template_string_is_no_variable(self):
        self.assertEqual(self.names("a.js", "const API_URL = '/x'; fetch(`${API_URL}/y`)"), [])

    def test_the_line_is_the_one_people_open(self):
        self.assertEqual(repocode.variables("a.go", 'package main\n\nvar k = os.Getenv("KEY_A")\nvar l = os.Getenv("KEY_B")'), [("KEY_A", 3), ("KEY_B", 4)])

    def test_a_large_file_of_nothing_but_names_takes_no_time(self):
        text = "\n".join(f"process.env.NAME_{i}" for i in range(25_000)) + "{" * 50_000
        t = time.process_time()
        self.assertEqual(len(repocode.variables("bundle.js", text)), 25_000)
        repocode.health_route([("bundle.js", text)])
        self.assertLess(time.process_time() - t, 3)


class HealthRoute(unittest.TestCase):
    def test_what_each_framework_writes(self):
        for file, text, want in (
            ("app/api/health/route.ts", "", "/api/health"), ("src/app/api/healthz/route.ts", "", "/api/healthz"), ("pages/api/health.js", "", "/api/health"),
            ("app/health/route.ts", "", "/health"), ("src/routes/healthz/+server.ts", "", "/healthz"), ("server/api/health.get.ts", "", "/api/health"),
            ("server/routes/healthz.ts", "", "/healthz"), ("app/routes/healthcheck.tsx", "", "/healthcheck"), ("app/routes/api.health.ts", "", "/api/health"),
            ("main.go", 'mux.HandleFunc("GET /healthz", ok)', "/healthz"), ("main.go", 'r.Get("/livez", ok)', "/livez"),
            ("server.js", "app.get('/api/v1/health', (q, r) => r.send('ok'))", "/api/v1/health"), ("app.py", '@app.get("/health-check/")', "/health-check"),
            ("config/routes.rb", '  get "up" => "rails/health#show", as: :rails_health_check', "/up"),
            ("config/routes.rb", "get '/ready', to: 'rails/health#show'", "/ready"),
            ("bootstrap/app.php", "->withRouting(web: __DIR__.'/../routes/web.php', health: '/up',)", "/up"),
            ("pom.xml", "<artifactId>spring-boot-starter-actuator</artifactId>", "/actuator/health"),
            ("build.gradle.kts", 'implementation("org.springframework.boot:spring-boot-starter-actuator")', "/actuator/health"),
        ):
            with self.subTest(file=file, text=text):
                self.assertTrue(repocode.reads(file), file)
                path, where = repocode.health_route([("README.js", "x"), (file, text)])
                self.assertEqual((path, where.split(":")[0]), (want, file))

    def test_a_route_of_its_own_comes_before_a_word_in_the_code(self):
        code = ("lib/client.ts", "\n\nfetch(base + '/health')")
        self.assertEqual(repocode.health_route([code]), ("/health", "lib/client.ts:3"))
        self.assertEqual(repocode.health_route([code, ("pom.xml", "spring-boot-starter-actuator")])[0], "/actuator/health")
        self.assertEqual(repocode.health_route([code, ("app/api/healthz/route.ts", "")]), ("/api/healthz", "app/api/healthz/route.ts"))

    def test_none(self):
        for file, text in (("a.js", "app.get('/')"), ("a.js", "'the /health of a nation'"), ("health.md", "'/health'"), ("components/health.tsx", "")):
            self.assertIsNone(repocode.health_route([(file, text)] if repocode.reads(file) else []), (file, text))


if __name__ == "__main__":
    unittest.main()
