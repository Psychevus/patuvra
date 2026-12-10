"""Brand neutrality: the software names itself in ONE place (pctl/product.py); installations name
themselves in platform.toml; runtime identifiers are neutral (paas). See docs/brand-architecture.md."""
import ast
import io
import os
import re
import sys
import tokenize
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import product  # noqa: E402

CODE_DIRS = ["pctl", "console", "host", "ops", "templates", "poc/vm"]
# Private identifiers (an installation's domains, addresses, people) must never be in code. Generic
# patterns are checked here; installation-specific ones come from a denylist kept OUTSIDE the repository
# (one regex per line): $PAAS_HYGIENE_DENYLIST or ~/.config/paas/hygiene-denylist.
_DENY = Path(os.environ.get("PAAS_HYGIENE_DENYLIST", Path.home() / ".config/paas/hygiene-denylist"))
_EXTRA = [ln.strip() for ln in _DENY.read_text().splitlines() if ln.strip() and not ln.startswith("#")] if _DENY.is_file() else []
PERSONAL = re.compile("|".join([r"@(gmail|googlemail|yahoo|outlook|hotmail|icloud|proton(mail)?)\.", *_EXTRA]), re.I)
# install-path references to the product id that a rename migrates (docs/brand-architecture.md, "Rename")
MIGRATION_LIST = {"host/files/audit/50-patuvra.rules", "host/files/sudoers-patuvra", "host/files/ssh/10-patuvra-agent.conf",
                  "host/ssh-access.sh", "host/checkpoint.sh", "host/audit-trail.py", "host/bench.sh",
                  "host/systemd/paas-maintenance.service", "host/systemd/paas-tunnel.service", "host/bootstrap.sh",
                  "pctl/product.py"}


def code_files():
    for d in CODE_DIRS:
        for f in (ROOT / d).rglob("*"):
            if f.is_file() and "__pycache__" not in f.parts and f.suffix not in (".png", ".svg", ".pyc"):
                yield f


class TestBrand(unittest.TestCase):
    def test_no_personal_identifiers_in_code(self):
        hits = [f"{f.relative_to(ROOT)}:{n}" for f in code_files()
                for n, line in enumerate(f.read_text(errors="replace").splitlines(), 1) if PERSONAL.search(line)]
        self.assertEqual(hits, [], "personal domain/email in code: put it in platform.toml, not the software")

    def test_python_user_strings_never_name_the_product(self):
        name, hits = product.PRODUCT["name"], []
        for f in (ROOT / "pctl").glob("*.py"):
            if f.name == "product.py":
                continue
            src = f.read_text()
            docs = set()
            for node in ast.walk(ast.parse(src)):
                if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)) and node.body:
                    b = node.body[0]
                    if isinstance(b, ast.Expr) and isinstance(getattr(b, "value", None), ast.Constant) and isinstance(b.value.value, str):
                        docs.update(range(b.lineno, b.end_lineno + 1))
            for tok in tokenize.generate_tokens(io.StringIO(src).readline):
                if tok.type in (tokenize.STRING, getattr(tokenize, "FSTRING_MIDDLE", -1)) and tok.start[0] not in docs \
                        and re.search(rf"\b{name}\b|\b{product.PRODUCT['id']}\b", tok.string):
                    hits.append(f"{f.name}:{tok.start[0]}: {tok.string[:60]}")
        self.assertEqual(hits, [], "use PRODUCT[...] (product) or instance_identity(...) (installation)")

    def test_console_never_names_the_product(self):
        hits = [f"{f.name}:{n}" for f in (ROOT / "console").glob("*") if f.suffix in (".js", ".html", ".css")
                for n, line in enumerate(f.read_text().splitlines(), 1) if re.search(product.PRODUCT["id"], line, re.I)]
        self.assertEqual(hits, [], "the console gets product and instance names from the API")

    def test_codename_install_references_are_listed(self):
        found = {str(f.relative_to(ROOT)) for f in code_files() if re.search(product.PRODUCT["id"], f.read_text(errors="replace"), re.I)}
        self.assertEqual(sorted(found - MIGRATION_LIST), [], "new codename reference: derive it from PRODUCT['id'] or add it to the rename list")

    def test_instance_identity_is_independent_of_the_product(self):
        inst = product.instance({"instance_name": "North Harbour", "domain": "example.org"})
        self.assertEqual((inst["name"], inst["id"], inst["domain"]), ("North Harbour", "north-harbour", "example.org"))
        other = product.instance({"instance_name": "Acme Production", "instance_id": "acme-prod"})
        self.assertEqual((other["name"], other["id"]), ("Acme Production", "acme-prod"))
        self.assertEqual(product.slug("Ünïcode Host!"), "n-code-host")


if __name__ == "__main__":
    unittest.main()
