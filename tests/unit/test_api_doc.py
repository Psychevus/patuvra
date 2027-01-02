"""docs/api.md lists every route of the console API with its method (the reference must not fall behind)."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def routes() -> set[tuple[str, str]]:
    src = (ROOT / "pctl" / "console.py").read_text()
    out = set()
    for method in ("GET", "POST"):
        table = re.search(rf"self\.{method} = \{{(.*?)\}}\n", src, re.S).group(1)
        out |= {(method, p) for p in re.findall(r'"(/api/[a-z0-9/_-]+)"\s*:', table)}
    schema = re.search(r"\nBODY_SCHEMA = \{(.*?)\n\}", src, re.S).group(1)
    out |= {("POST", p) for p in re.findall(r'"(/api/session/[a-z/-]+)"\s*:', schema)}
    # what is about people, one's account and organizations lives beside the code that does it
    for name, file in (("PEOPLE_POST", "teamapi.py"), ("ACCOUNT_POST", "teamapi.py"), ("ADMINS", "orgapi.py"), ("MANAGERS", "orgapi.py")):
        block = re.search(rf"\n{name} = \((.*?)\)\n", (ROOT / "pctl" / file).read_text(), re.S).group(1)
        out |= {("POST", p) for p in re.findall(r'"(/api/[a-z0-9/_-]+)"', block)}
    return out


class ApiReference(unittest.TestCase):
    def test_every_route_is_documented(self):
        doc = (ROOT / "docs" / "api.md").read_text()
        found = routes()
        self.assertGreater(len(found), 40)
        missing = sorted(f"{m} {p}" for m, p in found if f"`{m} {p}`" not in doc)
        self.assertEqual(missing, [], "add these to docs/api.md")

    def test_no_documented_route_is_gone(self):
        doc = (ROOT / "docs" / "api.md").read_text()
        listed = set(re.findall(r"`(GET|POST) (/api/[a-z0-9/_-]+)`", doc))
        self.assertEqual(sorted(f"{m} {p}" for m, p in listed - routes()), [], "docs/api.md lists routes that do not exist")


if __name__ == "__main__":
    unittest.main()
