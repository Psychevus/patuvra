"""Which Python a project's pins are made for (pctl/pywheels.py) and what the recipe makes of it (R14-354)."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))
import pywheels as w  # noqa: E402
import recipes as r  # noqa: E402

FLASK = {"app.py": "from flask import Flask\napp = Flask(__name__)\n"}


def plan(files: dict, **ov) -> dict:
    return r.plan(r.DictTree({**FLASK, **files}), ".", ov)


def built_with(p: dict) -> tuple[str, str]:
    """(what builds, what runs) of a Python recipe."""
    stages = {name: image for image, name in re.findall(r"^FROM (\S+) AS (\S+)$", p["files"]["Dockerfile"], re.M)}
    return stages["build"], stages["runtime"]


class TheTable(unittest.TestCase):
    def test_every_row_has_a_version_for_every_python(self):
        self.assertGreater(len(w.SINCE), 100)
        for name, versions in w.SINCE.items():
            with self.subTest(name=name):
                self.assertEqual((name, len(versions)), (w.name_of(name), len(w.LINES)))
                self.assertTrue(all(v == "-" or w.order(v) for v in versions))
                self.assertNotIn(name, w.COMPILED)
        self.assertTrue(all(core in w.SINCE and name in w.SINCE for name, (core, _) in w.THROUGH.items()))

    def test_versions_are_compared_by_their_numbers(self):
        self.assertLess(w.order("2.9.9"), w.order("2.9.10"))
        self.assertEqual(w.order("3.0"), w.order("3.0.0"))
        self.assertLess(w.order("1.9rc1"), w.order("1.10"))
        self.assertEqual(w.name_of("Ruamel.yaml_CLib"), "ruamel-yaml-clib")

    def test_missing(self):
        pins = {"psycopg2-binary": "2.9.9", "flask": "3.0.0", "numpy": ""}
        self.assertEqual(w.missing(pins, 13), ["psycopg2-binary 2.9.9"])
        self.assertEqual(w.missing(pins, 12), [])
        self.assertEqual(w.missing({"psycopg2-binary": "2.9.10"}, 13), [])
        self.assertEqual(w.missing({"pydantic": "1.10.13"}, 13), [])                      # no compiled part before its version 2
        self.assertEqual(w.missing({"pydantic": "2.5.2"}, 13), ["pydantic 2.5.2"])

    def test_no_version_is_ready_yet(self):
        never = next((n, i) for n, v in w.SINCE.items() for i, x in enumerate(v) if x == "-")
        self.assertEqual(w.missing({never[0]: "999.0"}, w.LINES[never[1]]), [f"{never[0]} 999.0"])

    def test_the_nearest_python_for_which_all_is_ready(self):
        lines = set(w.LINES)
        self.assertEqual(w.fitting({}, lines, 13), 13)
        self.assertEqual(w.fitting({"psycopg2-binary": "2.9.10"}, lines, 13), 13)
        self.assertEqual(w.fitting({"psycopg2-binary": "2.9.9"}, lines, 13), 12)
        self.assertEqual(w.fitting({"psycopg2-binary": "2.9.9", "multidict": "6.0.4"}, lines, 13), 11)
        self.assertEqual(w.fitting({"psycopg2-binary": "2.9.9"}, {13, 14}, 13), 13)      # the project allows no older one
        self.assertEqual(w.fitting({"psycopg2-binary": "2.8.6", "lxml": "4.9.3"}, lines, 13), 11)      # something is missing everywhere: the least of it


class TheRecipe(unittest.TestCase):
    def test_a_project_that_names_no_python_gets_the_one_its_pins_are_for(self):
        p = plan({"requirements.txt": "Flask==3.0.0\npsycopg2-binary==2.9.9\n"})
        self.assertEqual(built_with(p), (r.IMAGES["python:3.12"],) * 2)
        self.assertIn("Python 3.12 (psycopg2-binary 2.9.9 is not ready made for 3.13)", p["evidence"])
        self.assertEqual(p["warnings"], [])
        self.assertNotIn("LD_LIBRARY_PATH", p["files"]["Dockerfile"])

    def test_where_the_pins_stand(self):
        locked = '[[package]]\nname = "Psycopg2_Binary"\nversion = "2.9.9"\ndescription = ""\n'
        for files in ({"requirements.txt": "-r base.txt\n", "base.txt": "flask\npsycopg2-binary == 2.9.9 ; python_version > '3'\n"},
                      {"requirements.txt": "flask\npsycopg[binary]==3.1.18\n"},
                      {"pyproject.toml": '[project]\nname="a"\nversion="1"\ndependencies=["flask"]\n', "uv.lock": locked},
                      {"pyproject.toml": '[tool.poetry.dependencies]\npython="^3.10"\nflask="*"\n', "poetry.lock": locked}):
            with self.subTest(files=sorted(files)):
                self.assertEqual(built_with(plan(files))[1], r.IMAGES["python:3.12"])

    def test_a_named_python_stays(self):
        p = plan({"requirements.txt": "flask\npsycopg2-binary==2.9.9\n", ".python-version": "3.13"})
        self.assertEqual(built_with(p), (r.IMAGES["python:3.13 full"], r.IMAGES["python:3.13"]))
        self.assertRegex(" ".join(p["warnings"]), r"^psycopg2-binary 2\.9\.9: not ready made for Python 3\.13, so compiled in the build")

    def test_what_has_to_be_compiled_gets_a_compiler_and_its_libraries(self):
        """psycopg2 and mysqlclient are published as source alone: up to 0.26 no app with one of them could be built without a Dockerfile."""
        for line in ("psycopg2==2.9.10", "mysqlclient", "psycopg[c]==3.2.3", "uWSGI==2.0.28", "click @ git+https://example.com/click.git"):
            with self.subTest(line=line):
                p = plan({"requirements.txt": f"flask\n{line}\n"})
                self.assertEqual(built_with(p), (r.IMAGES["python:3.13 full"], r.IMAGES["python:3.13"]))
                df = p["files"]["Dockerfile"]
                self.assertIn("from=slim,target=/slim", df)
                self.assertIn(f"LD_LIBRARY_PATH={r.NATIVE}", df)
                self.assertLess(df.index("gunicorn=="), df.index("from=slim"))             # after the last package is there
                self.assertEqual(p["warnings"], [])
                self.assertTrue([e for e in p["evidence"] if "compiler" in e], p["evidence"])           # why its first build takes longer

    def test_git_sources_of_a_lockfile(self):
        for lock, source in (("uv.lock", 'source = { git = "https://example.com/x.git" }'), ("poetry.lock", '[package.source]\ntype = "git"')):
            p = plan({"pyproject.toml": '[project]\nname="a"\nversion="1"\ndependencies=["flask"]\n', lock: f'[[package]]\nname = "x"\nversion = "1"\n{source}\n'})
            self.assertEqual(built_with(p)[0], r.IMAGES["python:3.13 full"], lock)

    def test_the_owner_can_ask_for_a_compiler(self):
        self.assertEqual(built_with(plan({"requirements.txt": "flask\n"}, compiler=True))[0], r.IMAGES["python:3.13 full"])
        self.assertEqual(built_with(plan({"requirements.txt": "flask\n"}, compiler=False))[0], r.IMAGES["python:3.13"])
        with self.assertRaisesRegex(r.RecipeError, "compiler must be true or false"):
            plan({"requirements.txt": "flask\n"}, compiler="yes")


if __name__ == "__main__":
    unittest.main()
