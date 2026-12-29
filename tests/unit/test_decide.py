"""The rules for what Git asks for (pctl/decide.py), each alone and all of them together: pure, so every combination of facts
is tried."""
import itertools
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "pctl"))
import decide  # noqa: E402
import envstate  # noqa: E402

NEW, OLD = "b" * 64, "a" * 64
YES = {"first_image": True, "canary": True, "held": "rolled back by ada", "failed": {"said": "it failed", "again": False},
       "cut": "its command was cut off", "waits": {"env": "staging", "why": "not yet"}, "backoff": True, "approval": True,
       "heir": {"host": "shop.example.net", "to": "new/production"}}
ORDER = list(YES)                    # the order the rules are asked in


def ask(**facts):
    return decide.decide({"app": "shop", "env": "production", "release": NEW, "serving": OLD, **facts})


class EachRule(unittest.TestCase):
    def test_what_it_does_what_it_says_and_the_next_step(self):
        rows = [({}, "deploy", "deploy", "", None),
                ({"serving": NEW}, "none", "unchanged", "", None),
                ({"serving": None}, "deploy", "deploy", "", None),
                ({"enabled": False}, "none", "off", "switched off", "pctl destroy shop production"),
                ({"enabled": False, "serving": None}, "none", "off", "switched off", None),
                ({"first_image": True}, "wait", "first-image", "no image yet", None),
                ({"canary": True}, "deploy", "canary", "canary", "pctl canary status shop"),
                ({"held": "rolled back by ada"}, "wait", "held", "held: rolled back by ada", "pctl resume shop production"),
                ({"failed": {"said": "it failed", "again": True}}, "wait", "failed", "it failed", "pctl explain shop production"),
                ({"failed": {"said": "it failed", "again": False}}, "skip", "failed", "it failed", "pctl explain shop production"),
                ({"cut": "cut off"}, "wait", "release-command", "cut off", "pctl release-step rerun shop production"),
                ({"waits": YES["waits"]}, "wait", "order", "waits for staging: not yet", "pctl explain shop staging"),
                ({"backoff": True}, "wait", "backoff", "backoff", "pctl explain shop production"),
                ({"approval": True}, "deploy", "approval", "waits for approval", f"pctl approve shop production {NEW}"),
                ({"heir": YES["heir"]}, "wait", "handover", "keeps shop.example.net until new/production answers on it", "pctl explain new production")]
        for facts, action, kind, why, step in rows:
            with self.subTest(facts=facts):
                d = ask(**facts)
                self.assertEqual((d["action"], d["kind"], d["next"]), (action, kind, step))
                self.assertIn(why, d["why"])
                self.assertEqual(d["serving"], facts.get("serving", OLD))


class Together(unittest.TestCase):
    def every(self):
        for on in itertools.product((False, True), repeat=len(ORDER)):
            yield {k: YES[k] for k, x in zip(ORDER, on) if x}

    def test_the_first_rule_that_applies_decides_and_nothing_after_it_is_asked(self):
        for facts in self.every():
            asked = []
            lazy = {k: (lambda k=k: (asked.append(k), facts.get(k))[1]) for k in ORDER}
            d = ask(**lazy)
            first = next((k for k in ORDER if k in facts), None)
            self.assertEqual(d["kind"], {"first_image": "first-image", "cut": "release-command", "waits": "order", "heir": "handover"}.get(first, first or "deploy"))
            self.assertEqual(asked, ORDER[:ORDER.index(first) + 1] if first else ORDER)

    def test_what_a_person_or_a_failure_holds_back_is_never_deployed(self):
        for facts in self.every():
            if {"held", "failed", "cut", "waits"} & set(facts) and not facts.get("canary"):
                self.assertNotEqual(ask(**facts)["action"], "deploy", facts)

    def test_nothing_happens_to_what_serves_or_is_switched_off(self):
        for facts in self.every():
            self.assertEqual(ask(**facts, serving=NEW)["action"], "none")
            self.assertEqual(ask(**facts, enabled=False)["action"], "none")

    def test_every_decision_that_waits_says_why_and_every_kind_has_a_state(self):
        for facts in self.every():
            d = ask(**facts)
            if d["action"] in ("wait", "skip"):
                self.assertTrue(d["why"])
            self.assertIn(envstate._OF.get(d["kind"], d["kind"]), envstate.STATES)


if __name__ == "__main__":
    unittest.main()
