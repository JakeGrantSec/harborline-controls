"""Keeps the collector and the tester role's policy (bootstrap/harborline-tester-policy.json)
from drifting apart.

The chain checked here: every AWS call in the collector code is an operation on
ALLOWED_OPERATIONS (the runtime guard refuses anything else); every allowed
operation has an IAM action in IAM_ACTIONS; and the policy allows exactly those
actions, by exact name, plus the required explicit deny.
"""

import ast
import json
import re
import unittest

from botocore import xform_name

from tester.aws import ALLOWED_OPERATIONS, IAM_ACTIONS
from tester.evaluators import READ, classify_action, denies_secret_retrieval
from tester.library import load_library
from tester.tests.evaluator_samples import REPO_ROOT

POLICY_PATH = REPO_ROOT / "bootstrap" / "harborline-tester-policy.json"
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

    def test_every_allowed_operation_has_an_iam_action(self):
        self.assertEqual(set(IAM_ACTIONS), set(ALLOWED_OPERATIONS))

    def test_policy_allows_every_action_the_collector_needs(self):
        allows = policy_allows()
        for (service, operation), action in sorted(IAM_ACTIONS.items()):
            if action is None:
                continue
            with self.subTest(operation=f"{service}:{operation}"):
                self.assertIn(action, allows)

    def test_policy_allows_nothing_the_collector_does_not_need(self):
        needed = {a for a in IAM_ACTIONS.values() if a}
        self.assertEqual(policy_allows() - needed, set())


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

    def test_explicit_deny_is_kept(self):
        denied = set()
        for st in statements(load_policy(), "Deny"):
            if "Condition" not in st and as_list(st.get("Resource")) == ["*"]:
                denied.update(as_list(st["Action"]))
        self.assertEqual(REQUIRED_DENY - denied, set())
        self.assertTrue(denies_secret_retrieval(load_policy(), "aws", "any-region", "any-account"))

    def test_no_account_numbers(self):
        self.assertIsNone(re.search(r"\d{12}", POLICY_PATH.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
