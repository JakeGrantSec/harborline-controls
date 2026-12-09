"""Refresh tester/tests/data/aws_authorized_actions.json from AWS's Service
Authorization Reference in machine-readable form (https://servicereference.us-east-1.amazonaws.com/).

That is public documentation fetched over HTTPS. It is not an AWS API call, so
it needs no credentials and changes nothing. The saved copy records, for each
operation on ALLOWED_OPERATIONS, the IAM actions AWS says authorize it, and the
access-level properties of every action the tester policy names. The unit tests
check IAM_ACTIONS and the policy against it, offline.

Run after adding an operation to ALLOWED_OPERATIONS:
    python -m tester.refresh_aws_reference
"""

import datetime
import json
import sys
import urllib.request
from pathlib import Path

from botocore import xform_name

from .aws import ALLOWED_OPERATIONS, IAM_ACTIONS, NOT_GRANTED

BASE_URL = "https://servicereference.us-east-1.amazonaws.com/v1/{0}/{0}.json"
REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = REPO_ROOT / "bootstrap" / "harborline-tester-policy.json"
OUTPUT_PATH = REPO_ROOT / "tester" / "tests" / "data" / "aws_authorized_actions.json"
# boto3 client name -> the reference file that holds its operations.
REFERENCE_FILE_FOR_CLIENT = {"accessanalyzer": "access-analyzer", "s3control": "s3"}


def fetch(service, cache):
    if service not in cache:
        with urllib.request.urlopen(BASE_URL.format(service), timeout=30) as response:
            cache[service] = json.load(response)
    return cache[service]


def policy_actions():
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    statements = policy["Statement"] if isinstance(policy["Statement"], list) else [policy["Statement"]]
    for st in statements:
        yield from st["Action"] if isinstance(st["Action"], list) else [st["Action"]]


def build():
    cache = {}
    operations = {}
    for client, operation in sorted(ALLOWED_OPERATIONS):
        reference = fetch(REFERENCE_FILE_FOR_CLIENT.get(client, client), cache)
        method = xform_name(operation)
        matches = [op for op in reference.get("Operations") or []
                   if any(sdk.get("Package") == "Boto3" and sdk.get("Name") == client and sdk.get("Method") == method
                          for sdk in op.get("SDK") or [])]
        if len(matches) != 1:
            raise SystemExit(f"{client}.{method}: found {len(matches)} reference operations, expected 1")
        operations[f"{client}:{operation}"] = {
            "reference_service": reference["Name"],
            "reference_operation": matches[0]["Name"],
            "authorized_actions": sorted(f"{a['Service']}:{a['Name']}" for a in matches[0]["AuthorizedActions"]),
        }

    named = set(policy_actions())
    named.update(a for actions in IAM_ACTIONS.values() for a in actions)
    named.update(a for actions in NOT_GRANTED.values() for a in actions)
    named.update(a for op in operations.values() for a in op["authorized_actions"])
    actions = {}
    for action in sorted(named):
        service, name = action.split(":", 1)
        found = [a for a in fetch(service, cache)["Actions"] if a["Name"] == name]
        if found:  # A name AWS does not list is left out, so the tests fail on it.
            actions[action] = (found[0].get("Annotations") or {}).get("Properties") or {}

    return {
        "source": "AWS Service Authorization Reference, machine-readable (https://servicereference.us-east-1.amazonaws.com/)",
        "retrieved_on": datetime.date.today().isoformat(),
        "reference_versions": {s: cache[s].get("Version") for s in sorted(cache)},
        "operations": operations,
        "actions": actions,
    }


def main():
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(build(), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT_PATH.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    sys.exit(main())
