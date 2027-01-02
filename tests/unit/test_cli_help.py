"""What `pctl` says about itself (clihelp.py): ten commands of every day, the others by subject, none twice and none left out."""
import argparse
import contextlib
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "pctl"))

import cli  # noqa: E402
import clihelp  # noqa: E402
import pctl  # noqa: E402

cli.bind(pctl)
COMMANDS = set(next(a for a in cli.build_parser()._actions if a.dest == "cmd").choices)


def said(*argv: str) -> tuple[int, str, str]:
    """Without a server's state: `pctl version` looks for it, and as root it would make /run/paas on the machine that runs the tests."""
    with mock.patch.object(pctl, "Ctx", side_effect=OSError("no server here")), contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            rc = pctl.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def whole(ap: argparse.ArgumentParser, name: tuple = ()) -> dict[tuple, str]:
    """{words: the help of what they name} of a parser and everything below it."""
    out = {name: ap.format_help()} if name else {}
    for a in ap._actions:
        if isinstance(a, argparse._SubParsersAction):
            for n, below in a.choices.items():
                out.update(whole(below, (*name, n)))
    return out


class OneCommand(unittest.TestCase):
    """A run makes the command that was typed and not the ninety others: each timer paid for them every minute (R15-110)."""

    def test_it_is_the_same_as_in_the_whole_list(self):
        every = whole(cli.build_parser())
        for name in sorted(COMMANDS):
            with self.subTest(name):
                self.assertEqual(whole(cli.build_parser(name)), {k: v for k, v in every.items() if k[0] == name})

    def test_a_run_makes_no_more_than_that(self):
        made = []
        real = cli.build_parser
        with mock.patch.object(cli, "build_parser", lambda only=None: made.append(only) or real(only)):
            for argv, only in ((["--json", "version"], "version"), (["version", "--json"], "version"), (["help", "all"], None), (["staus"], None), (["help", "deploy"], None)):
                with self.subTest(argv):
                    said(*argv)
                    self.assertEqual(made.pop(), only)

    def test_a_mistake_is_answered_as_before(self):
        for argv, words in ((["version", "--colour"], "unrecognized arguments: --colour"), (["--json"], "required: command"), (["staus"], "status")):
            with self.subTest(argv):
                rc, _, err = said(*argv)
                self.assertEqual(rc, 2)
                self.assertIn(words, err)


class Pages(unittest.TestCase):
    def test_each_command_stands_in_one_place(self):
        listed = [*clihelp.EVERY_DAY, *(n for _, names in clihelp.SUBJECTS.values() for n in names.split())]
        self.assertEqual(sorted(listed), sorted(COMMANDS))
        self.assertLessEqual(len(clihelp.EVERY_DAY), 10)
        self.assertFalse(set(clihelp.SUBJECTS) & COMMANDS, "`pctl help X` would mean two things")

    def test_the_front_page_is_one_screen_and_every_way_to_it(self):
        page = said("help")
        self.assertEqual(page, said("--help"))
        self.assertEqual(page, said("-h"))
        self.assertEqual((page[0], page[2]), (0, ""))
        self.assertLessEqual(len(page[1].splitlines()), 45)
        self.assertLessEqual(max(map(len, page[1].splitlines())), 100)
        self.assertEqual(said(), (2, "", page[1]), "without a command: the same page, as an error")

    def test_a_subject_a_command_and_all_of_them(self):
        rc, out, _ = said("help", "databases")
        self.assertEqual((rc, [ln.split()[0] for ln in out.splitlines() if ln.startswith("  ")]), (0, ["service", "data", "jobs"]))
        rc, out, _ = said("help", "rollback")
        self.assertEqual((rc, out.split()[:3]), (0, ["usage:", "pctl", "rollback"]))
        rc, out, _ = said("help", "all")
        self.assertEqual((rc, [n for n in COMMANDS if f"\n    {n}" not in out]), (0, []))


class Unknown(unittest.TestCase):
    def test_the_nearest_command_is_named(self):
        for word, near in (("stats", "status"), ("rolback", "rollback"), ("docter", "doctor"), ("service-list", "service")):
            with self.subTest(word):
                rc, out, err = said(word)
                self.assertEqual((rc, out, len(err.splitlines())), (2, "", 1))
                self.assertIn(near, err.split("Did you mean")[1])
        self.assertNotIn("Did you mean", said("zzzz")[2])
        self.assertIn("did you mean", said("help", "deploi")[2].lower())

    def test_other_mistakes_are_said_as_before(self):
        rc, _, err = said("routes", "refrsh")
        self.assertEqual(rc, 2)
        self.assertIn("invalid choice: 'refrsh'", err)
        self.assertIn("the following arguments are required: app, env", said("rollback")[2])


if __name__ == "__main__":
    unittest.main()
