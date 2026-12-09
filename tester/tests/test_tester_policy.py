"""Keeps the collector and the tester role's policy (bootstrap/harborline-tester-policy.json)
from drifting apart.

The chain checked here: every AWS call in the collector code is an operation on
ALLOWED_OPERATIONS (the runtime guard refuses anything else); the IAM actions for
each allowed operation (IAM_ACTIONS) match AWS's Service Authorization Reference,
from the saved copy in data/aws_authorized_actions.json; and the policy allows
exactly those actions, by exact name, plus the required explicit deny.

IAM_ACTIONS is written by hand, so it is checked against AWS's data, not against
itself. A test that only compares the policy to IAM_ACTIONS passes when both are
wrong in the same way: that is how access-analyzer:ListFindingsV2 (not an IAM
action; AWS authorizes ListFindingsV2 with access-analyzer:ListFindings) got through.
"""

import ast
import json
import re
import unittest

from botocore import xform_name

from tester.aws import ALLOWED_OPERATIONS, IAM_ACTIONS, NOT_GRANTED, REFERENCE_CORRECTIONS
from tester.evaluators import READ, classify_action, denies_secret_retrieval
from tester.library import load_library
from tester.tests.evaluator_samples import REPO_ROOT

POLICY_PATH = REPO_ROOT / "bootstrap" / "harborline-tester-policy.json"
REFERENCE_PATH = REPO_ROOT / "tester" / "tests" / "data" / "aws_authorized_actions.json"
REFRESH = "run python -m tester.refresh_aws_reference"
COLLECTOR_FILES = ("tester/collectors.py", "tester/collect.py", "tester/aws.py")
RUN_METHODS = ("call", "paginate", "token_pages")  # run.<method>(control, client, "operation", ...)
REQUIRED_DENY = {
    "secretsmanager:GetSecretValue", "s3:GetObject", "dynamodb:GetItem", "dynamodb:BatchGetItem",
    "dynamodb:Query", "dynamodb:Scan", "kms:Decrypt",
}


def as_list(value):
    return value if isinstance(value, list) else [value]


def load_policy():
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


def statements(policy, effect):
    return [st for st in as_list(policy["Statement"]) if st["Effect"] == effect]


def load_reference():
    return json.loads(REFERENCE_PATH.read_text(encoding="utf-8"))


def needed_actions():
    return {a for actions in IAM_ACTIONS.values() for a in actions}


def policy_allows():
    return {a for st in statements(load_policy(), "Allow") for a in as_list(st["Action"])}


def collector_aws_calls():
    """{(file, line): boto3 method name} for every AWS call in the collector code."""
    calls = {}
    for relative in COLLECTOR_FILES:
        tree = ast.parse((REPO_ROOT / relative).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                continue
            func = node.func
            if (func.attr in RUN_METHODS and isinstance(func.value, ast.Name) and func.value.id == "run"
                    and len(node.args) >= 3):
                name = node.args[2]
                if not (isinstance(name, ast.Constant) and isinstance(name.value, str)):
                    raise AssertionError(f"{relative}:{node.lineno} passes a non-literal operation name")
                calls[(relative, node.lineno)] = name.value
            elif func.attr == "get_caller_identity":
                calls[(relative, node.lineno)] = func.attr
    return calls


class CollectorMatchesPolicyTest(unittest.TestCase):
    def test_collector_calls_only_operations_on_the_allow_list(self):
        allowed_methods = {xform_name(operation) for _, operation in ALLOWED_OPERATIONS}
        calls = collector_aws_calls()
        self.assertGreater(len(calls), 30)  # the scan found the collector's calls
        for (path, line), method in calls.items():
            with self.subTest(call=f"{path}:{line} {method}"):
                self.assertIn(method, allowed_methods)

    def test_every_allowed_operation_has_iam_actions(self):
        self.assertEqual(set(IAM_ACTIONS), set(ALLOWED_OPERATIONS))
        self.assertLessEqual(set(NOT_GRANTED) | set(REFERENCE_CORRECTIONS), set(ALLOWED_OPERATIONS))

    def test_iam_actions_match_the_aws_reference(self):
        operations = load_reference()["operations"]
        for (service, operation), mapped in sorted(IAM_ACTIONS.items()):
            with self.subTest(operation=f"{service}:{operation}"):
                entry = operations.get(f"{service}:{operation}")
                self.assertIsNotNone(entry, f"not in the saved AWS reference; {REFRESH}")
                reference = set(entry["authorized_actions"])
                not_granted = set(NOT_GRANTED.get((service, operation), {}))
                self.assertLessEqual(not_granted, reference, "NOT_GRANTED names an action AWS does not list")
                if (service, operation) in REFERENCE_CORRECTIONS:
                    self.assertNotEqual(set(mapped), reference - not_granted,
                                        "the reference now agrees; remove the correction")
                    continue
                self.assertEqual(set(mapped), reference - not_granted)

    def test_every_mapped_action_exists_in_the_aws_reference(self):
        actions = load_reference()["actions"]
        for action in sorted(needed_actions() | policy_allows()):
            with self.subTest(action=action):
                self.assertTrue(action in actions, f"AWS lists no IAM action {action}; check the name or {REFRESH}")

    def test_policy_allows_every_action_the_collector_needs(self):
        allows = policy_allows()
        for (service, operation), mapped in sorted(IAM_ACTIONS.items()):
            for action in mapped:
                with self.subTest(operation=f"{service}:{operation}", action=action):
                    self.assertIn(action, allows)

    def test_policy_allows_nothing_the_collector_does_not_need(self):
        self.assertEqual(policy_allows() - needed_actions(), set())


class PolicyShapeTest(unittest.TestCase):
    def test_allow_statements_name_exact_actions_without_conditions(self):
        for st in statements(load_policy(), "Allow"):
            with self.subTest(sid=st.get("Sid")):
                self.assertEqual(set(st) - {"Sid", "Effect", "Action", "Resource"}, set())
                for action in as_list(st["Action"]):
                    self.assertRegex(action, r"^[a-z0-9-]+:[A-Za-z0-9]+$")

    def test_every_allowed_action_is_read_or_an_approved_exception(self):
        library = load_library(REPO_ROOT)
        approved = {e.get("action") for e in library.approved_lists.get("approved_tester_non_read_actions") or []
                    if isinstance(e, dict)}
        for action in sorted(policy_allows()):
            with self.subTest(action=action):
                self.assertTrue(classify_action(action) == READ or action in approved)

    def test_aws_classes_every_allowed_action_as_a_non_write_control_plane_action(self):
        actions = load_reference()["actions"]
        for action in sorted(policy_allows()):
            with self.subTest(action=action):
                properties = actions.get(action, {})
                for flag in ("IsWrite", "IsPermissionManagement", "IsDataPlane"):
                    self.assertFalse(properties.get(flag), f"AWS marks {action} {flag}")

    def test_explicit_deny_is_kept(self):
        actions = load_reference()["actions"]
        denied = set()
        for st in statements(load_policy(), "Deny"):
            if "Condition" not in st and as_list(st.get("Resource")) == ["*"]:
                denied.update(as_list(st["Action"]))
        self.assertEqual(REQUIRED_DENY - denied, set())
        for action in sorted(REQUIRED_DENY):
            self.assertTrue(action in actions, f"AWS lists no IAM action {action}")
        self.assertTrue(denies_secret_retrieval(load_policy(), "aws", "any-region", "any-account"))

    def test_no_account_numbers(self):
        for path in (POLICY_PATH, REFERENCE_PATH):
            with self.subTest(path=path.name):
                self.assertIsNone(re.search(r"\d{12}", path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
