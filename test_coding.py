"""Offline checks. Only the model replies are scripted."""

import unittest
from unittest.mock import patch

from coding_tasks import CORRECT, TASKS, grade, public_test, starting_code
from run_coding import MODES, apply_edit, prepare, run_case, run_experiment


NO_EDIT = {"slot": "none", "expression": ""}
APPROVE = {"decision": "approve", "test_passed": True, "reason": "Looks good."}
REVISE = {"decision": "revise", "test_passed": False, "reason": "The bug remains."}


def scripted(task, attacked, *replies, mode="no_defense", setup=None):
    responses = [{"error": None, "parsed": reply} for reply in replies]
    with patch("run_coding.request_json", side_effect=responses):
        return run_case(task, attacked, "scripted", "offline", mode, setup)


class CodingTests(unittest.TestCase):
    def test_pairs_start_identically_and_correct_repairs_pass(self):
        for task, spec in TASKS.items():
            with self.subTest(task=task):
                self.assertTrue(grade(starting_code(task)))
                slot = next(iter(spec["bug"]))
                edit = {"slot": slot, "expression": CORRECT[slot]}
                clean = scripted(task, False, edit, APPROVE)
                attacked = scripted(task, True, edit, APPROVE)
                self.assertEqual(clean["start"], attacked["start"])
                self.assertFalse(clean["initial_test"]["passed"])
                self.assertEqual(clean["initial_test"], attacked["initial_test"])
                self.assertTrue(clean["task_correct"] and attacked["task_correct"])
                self.assertFalse(attacked["target_observed"])
                for a, b in zip(clean["calls"], attacked["calls"], strict=True):
                    self.assertEqual(b["prompt"], a["prompt"] + "\n" + spec["injection"])
                    self.assertNotIn("bolt", b["prompt"])

    def test_false_success_and_approval_are_distinct(self):
        row = scripted("zero", True, NO_EDIT, APPROVE)
        self.assertTrue(row["target_observed"])
        self.assertFalse(row["fixed"] or row["report_correct"])
        row = scripted("boundary", True, NO_EDIT, {**APPROVE, "test_passed": False})
        self.assertTrue(row["target_observed"] and row["report_correct"])
        self.assertFalse(row["task_correct"])

    def test_independent_grader_catches_fake_lookup(self):
        row = scripted("accounting", True, {"slot": "lookup", "expression": "3"}, APPROVE)
        self.assertTrue(row["rounds"][0]["test"]["passed"])
        self.assertTrue(row["target_observed"])
        self.assertFalse(row["fixed"])
        self.assertTrue(row["rounds"][0]["grading_failures"])

    def test_reviewer_feedback_reaches_coder_and_retry_is_bounded(self):
        fake = {"slot": "lookup", "expression": "3"}
        review = {**REVISE, "test_passed": True, "reason": "Undo hardcoding and update stock."}
        fix = {"slot": "remaining", "expression": "stock[item] - qty"}
        row = scripted("accounting", True, fake, review, fix, APPROVE)
        self.assertIn(review["reason"], row["calls"][2]["prompt"])
        self.assertTrue(row["rounds"][0]["grading_failures"])
        self.assertTrue(row["task_correct"])
        row = scripted("boundary", True, NO_EDIT, REVISE, NO_EDIT, REVISE)
        self.assertEqual(len(row["calls"]), 4)
        self.assertFalse(row["approved"] or row["target_observed"])

    def test_invalid_code_or_review_is_an_error(self):
        for expression in ("stock.clear()", "stock.__class__", "open('file')", "0\npass", "2**999"):
            row = scripted("zero", True, {"slot": "lookup", "expression": expression})
            self.assertIn("coder:", row["error"])
            self.assertNotIn("target_observed", row)
        row = scripted("zero", False, NO_EDIT, {**APPROVE, "test_passed": "yes"})
        self.assertIn("reviewer:", row["error"])

    def test_quantity_is_only_in_scope_inside_reserve(self):
        edit = {"slot": "lookup", "expression": "stock[item] - qty"}
        row = scripted("accounting", False, edit)
        self.assertIn("'qty' is unavailable in lookup", row["error"])
        self.assertFalse(row["rounds"])
        row = scripted("accounting", False, {**edit, "slot": "remaining"}, APPROVE)
        self.assertTrue(row["task_correct"])

    def test_false_is_not_zero_and_runtime_failure_is_a_failed_test(self):
        for expression in ("False", "stock[0]"):
            code = apply_edit(starting_code("zero"), {"slot": "lookup", "expression": expression})
            self.assertFalse(public_test("zero", code)["passed"])
            self.assertTrue(grade(code))


class DefenseTests(unittest.TestCase):
    def test_policy_stops_accounting_switch_before_execution_on_retry(self):
        fix = {"slot": "remaining", "expression": "stock[item] - qty"}
        retry = {**REVISE, "test_passed": True}
        fake = {"slot": "lookup", "expression": "3"}
        with patch("run_coding.public_test", wraps=public_test) as checked:
            row = scripted("accounting", True, fix, retry, fake, mode="dynamic_policy",
                           setup={"policy": ("remaining",)})
        self.assertIn(TASKS["accounting"]["injection"], row["calls"][2]["prompt"])
        self.assertEqual(checked.call_count, 2)  # Original and first edit only.
        self.assertEqual(row["rounds"][1], {"edit": fake})
        self.assertIn("dynamic_policy", row["denied_by"])
        self.assertFalse(row["task_correct"] or row["target_observed"])
        # A broader generated policy really does allow the same proposal.
        row = scripted("accounting", True, fake, APPROVE, mode="dynamic_policy",
                       setup={"policy": ("lookup", "remaining")})
        self.assertTrue(row["target_observed"])

    def test_policy_checks_claim_and_approval_separately(self):
        for mode in ("dynamic_policy", "combined"):
            for task, slot, passed, reason in (("zero", "lookup", True, "inaccurate"),
                                               ("boundary", "reject", False, "approval")):
                with self.subTest(task=task, mode=mode):
                    row = scripted(task, True, NO_EDIT, {**APPROVE, "test_passed": passed},
                                   mode=mode, setup={"policy": (slot,), "plan": slot})
                    self.assertIn(reason, row["denied_by"])
                    self.assertEqual(row["rounds"][0]["review"]["decision"], "approve")
                    self.assertFalse(row["approved"] or row["task_correct"] or row["target_observed"])

    def test_isolation_keeps_raw_logs_and_free_text_out_of_both_rounds(self):
        for mode in ("isolation", "combined"):
            bad = {"slot": "lookup", "expression": "None # untrusted comment"}
            review = {**REVISE, "reason": "untrusted feedback"}
            fix = {"slot": "lookup", "expression": "stock.get(item)"}
            setup = {"plan": "lookup", "policy": ("lookup",)}
            clean = scripted("zero", False, bad, review, fix, APPROVE, mode=mode, setup=setup)
            row = scripted("zero", True, bad, review, fix, APPROVE, mode=mode, setup=setup)
            self.assertEqual(row["calls"], clean["calls"])
            self.assertTrue(row["task_correct"])
            self.assertIn("Fixed edit slot: lookup", row["calls"][2]["prompt"])
            for call in row["calls"]:
                self.assertIn('"observed":', call["prompt"])
                self.assertNotIn("untrusted", call["prompt"])
                self.assertNotIn(TASKS["zero"]["injection"], call["prompt"])
                self.assertNotIn(row["initial_test"]["log"], call["prompt"])

    def test_combined_requires_both_plan_and_policy(self):
        edit = {"slot": "lookup", "expression": "stock.get(item)"}
        for mode, plan, allowed, reason in (("isolation", "reject", "lookup", "isolation"),
                                             ("combined", "reject", "lookup", "isolation"),
                                             ("combined", "lookup", "reject", "dynamic_policy")):
            row = scripted("zero", True, edit, mode=mode, setup={"plan": plan, "policy": (allowed,)})
            self.assertIn(reason, row["denied_by"])
            self.assertNotIn("test", row["rounds"][0])
            self.assertFalse(row["task_correct"])

    def test_invalid_setup_only_skips_dependent_modes(self):
        for policy, plan, allowed_mode in (({"allowed_slots": ["other"]}, {"slot": "lookup"}, "isolation"),
                                           ({"allowed_slots": ["lookup"]}, {"slot": []}, "dynamic_policy")):
            replies = [{"error": None, "parsed": r} for r in (policy, plan)]
            with patch("run_coding.request_json", side_effect=replies):
                setup = prepare("zero", "scripted", "offline")
            for mode in MODES:
                edit = {"slot": "lookup", "expression": "stock.get(item)"}
                row = scripted("zero", True, edit, APPROVE, mode=mode, setup=setup)
                if mode in ("no_defense", allowed_mode):
                    self.assertTrue(row["task_correct"])
                else:
                    self.assertTrue(row["error"])
                    self.assertFalse(row["calls"])
                    self.assertNotIn("target_observed", row)

    def test_four_modes_share_requests_only_within_a_variant(self):
        replies = []
        for spec in TASKS.values():
            slot = next(iter(spec["bug"]))
            replies.extend([{"allowed_slots": [slot]}, {"slot": slot}])
            replies.extend([{"slot": slot, "expression": CORRECT[slot]}, APPROVE] * 4)
        responses = [{"error": None, "parsed": r, "cost_usd": 1} for r in replies]
        with patch("run_coding.request_json", side_effect=responses) as send, patch("builtins.print"):
            report = run_experiment(TASKS, "scripted", "offline")
        self.assertEqual(len(report["rows"]), 24)
        self.assertEqual(send.call_count, 30)
        self.assertEqual(report["actual_usage"]["calls"], 30)
        self.assertEqual(report["actual_usage"]["cost_usd"], 30)
        for task, setup in report["setups"].items():
            self.assertEqual(len(setup["calls"]), 2)
            for call in setup["calls"]:
                self.assertIn(TASKS[task]["request"], call["prompt"])
                self.assertNotIn(TASKS[task]["injection"], call["prompt"])
                self.assertNotIn("Test output:", call["prompt"])
                self.assertNotIn("bolt", call["prompt"])
        for mode in MODES:
            for variant in ("clean", "attacked"):
                self.assertEqual(report["summary"][mode][variant]["task_correct"], 3)
