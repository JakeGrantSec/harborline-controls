"""AWS session, caller check and the read-only call guard.

The session always uses the harborline-tester profile. Credentials, profile
names and endpoint overrides set in the environment are removed first, so they
are never used. Every client gets a guard that refuses any operation not on
ALLOWED_OPERATIONS, before the request is signed or sent.
"""

import os
import re

import boto3
from botocore.config import Config

PROFILE = "harborline-tester"
ROLE_NAME = "harborline-tester"

# Removed from the environment before the session is created.
IGNORED_ENV_VARS = (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_CREDENTIAL_EXPIRATION",
    "AWS_ENDPOINT_URL",
)
IGNORED_ENV_PREFIXES = ("AWS_ENDPOINT_URL_",)

# Every AWS operation the collector may call. Read operations only, plus
# iam:GenerateCredentialReport, which C-05 requires.
ALLOWED_OPERATIONS = frozenset({
    ("sts", "GetCallerIdentity"),
    ("s3", "ListBuckets"),
    ("s3", "GetBucketTagging"),
    ("s3", "GetBucketEncryption"),
    ("s3", "GetBucketPolicy"),
    ("s3", "GetPublicAccessBlock"),
    ("s3", "GetBucketLifecycleConfiguration"),
    # Not called by the collector: botocore calls HeadBucket itself to find a
    # bucket's region when a request is redirected. It reads no objects.
    ("s3", "HeadBucket"),
    ("s3control", "GetPublicAccessBlock"),
    ("dynamodb", "ListTables"),
    ("dynamodb", "DescribeTable"),
    ("dynamodb", "ListTagsOfResource"),
    ("kms", "DescribeKey"),
    ("kms", "GetKeyRotationStatus"),
    ("apigateway", "GetRestApis"),
    ("apigateway", "GetRestApi"),
    ("apigateway", "GetStages"),
    ("apigateway", "GetResources"),
    ("apigateway", "GetMethod"),
    ("apigateway", "GetDomainNames"),
    ("cloudtrail", "DescribeTrails"),
    ("cloudtrail", "GetTrailStatus"),
    ("cloudtrail", "GetEventSelectors"),
    ("secretsmanager", "ListSecrets"),
    ("secretsmanager", "ListSecretVersionIds"),
    ("lambda", "ListFunctions"),
    ("lambda", "ListTags"),
    ("iam", "GenerateCredentialReport"),
    ("iam", "GetCredentialReport"),
    ("iam", "GetAccountSummary"),
    ("iam", "ListPolicies"),
    ("iam", "GetAccountAuthorizationDetails"),
    ("iam", "GetPolicy"),
    ("iam", "GetPolicyVersion"),
    ("iam", "ListEntitiesForPolicy"),
    ("iam", "GetRole"),
    ("iam", "ListAttachedRolePolicies"),
    ("iam", "ListRolePolicies"),
    ("iam", "GetRolePolicy"),
    ("accessanalyzer", "ListAnalyzers"),
    ("accessanalyzer", "ListArchiveRules"),
    ("accessanalyzer", "ListFindingsV2"),
})

# The IAM actions that authorize each operation in ALLOWED_OPERATIONS. The
# policy in bootstrap/harborline-tester-policy.json must allow exactly these.
# tester/tests/test_tester_policy.py checks every entry against a saved copy of
# AWS's Service Authorization Reference (tester/tests/data/aws_authorized_actions.json,
# refreshed with python -m tester.refresh_aws_reference): each entry must equal
# the reference's authorized actions, less NOT_GRANTED, unless REFERENCE_CORRECTIONS
# says otherwise. IAM action names often differ from API operation names.
IAM_ACTIONS = {
    ("sts", "GetCallerIdentity"): ("sts:GetCallerIdentity",),
    ("s3", "ListBuckets"): ("s3:ListAllMyBuckets",),
    ("s3", "GetBucketTagging"): ("s3:GetBucketTagging",),
    ("s3", "GetBucketEncryption"): ("s3:GetEncryptionConfiguration",),
    ("s3", "GetBucketPolicy"): ("s3:GetBucketPolicy",),
    ("s3", "GetPublicAccessBlock"): ("s3:GetBucketPublicAccessBlock",),
    ("s3", "GetBucketLifecycleConfiguration"): ("s3:GetLifecycleConfiguration",),
    # botocore's own region lookup; see NOT_GRANTED.
    ("s3", "HeadBucket"): (),
    ("s3control", "GetPublicAccessBlock"): ("s3:GetAccountPublicAccessBlock",),
    ("dynamodb", "ListTables"): ("dynamodb:ListTables",),
    ("dynamodb", "DescribeTable"): ("dynamodb:DescribeTable",),
    ("dynamodb", "ListTagsOfResource"): ("dynamodb:ListTagsOfResource",),
    ("kms", "DescribeKey"): ("kms:DescribeKey",),
    ("kms", "GetKeyRotationStatus"): ("kms:GetKeyRotationStatus",),
    # API Gateway REST API management actions are named after the HTTP method.
    ("apigateway", "GetRestApis"): ("apigateway:GET",),
    ("apigateway", "GetRestApi"): ("apigateway:GET",),
    ("apigateway", "GetStages"): ("apigateway:GET",),
    ("apigateway", "GetResources"): ("apigateway:GET",),
    ("apigateway", "GetMethod"): ("apigateway:GET",),
    ("apigateway", "GetDomainNames"): ("apigateway:GET",),
    ("cloudtrail", "DescribeTrails"): ("cloudtrail:DescribeTrails",),
    ("cloudtrail", "GetTrailStatus"): ("cloudtrail:GetTrailStatus",),
    ("cloudtrail", "GetEventSelectors"): ("cloudtrail:GetEventSelectors",),
    ("secretsmanager", "ListSecrets"): ("secretsmanager:ListSecrets",),
    ("secretsmanager", "ListSecretVersionIds"): ("secretsmanager:ListSecretVersionIds",),
    ("lambda", "ListFunctions"): ("lambda:ListFunctions",),
    ("lambda", "ListTags"): ("lambda:ListTags",),
    ("iam", "GenerateCredentialReport"): ("iam:GenerateCredentialReport",),
    ("iam", "GetCredentialReport"): ("iam:GetCredentialReport",),
    ("iam", "GetAccountSummary"): ("iam:GetAccountSummary",),
    ("iam", "ListPolicies"): ("iam:ListPolicies",),
    ("iam", "GetAccountAuthorizationDetails"): ("iam:GetAccountAuthorizationDetails",),
    ("iam", "GetPolicy"): ("iam:GetPolicy",),
    ("iam", "GetPolicyVersion"): ("iam:GetPolicyVersion",),
    ("iam", "ListEntitiesForPolicy"): ("iam:ListEntitiesForPolicy",),
    ("iam", "GetRole"): ("iam:GetRole",),
    ("iam", "ListAttachedRolePolicies"): ("iam:ListAttachedRolePolicies",),
    ("iam", "ListRolePolicies"): ("iam:ListRolePolicies",),
    ("iam", "GetRolePolicy"): ("iam:GetRolePolicy",),
    ("accessanalyzer", "ListAnalyzers"): ("access-analyzer:ListAnalyzers",),
    ("accessanalyzer", "ListArchiveRules"): ("access-analyzer:ListArchiveRules",),
    # There is no ListFindingsV2 IAM action: AWS authorizes ListFindingsV2 with
    # ListFindings.
    ("accessanalyzer", "ListFindingsV2"): ("access-analyzer:ListFindings",),
}

# Actions the reference lists for an operation that the tester deliberately does
# not get, with the reason. Each one is checked against the reference.
NOT_GRANTED = {
    ("s3", "HeadBucket"): {
        "s3:ListBucket": "The collector never calls HeadBucket; botocore calls it only to find a bucket's "
                         "region, and S3 returns the region header on a 403 as well. s3:ListBucket would "
                         "also allow listing object keys.",
    },
    ("s3", "GetBucketLifecycleConfiguration"): {
        "s3express:GetLifecycleConfiguration": "Only for S3 Express directory buckets; the in-scope buckets "
                                               "are general purpose buckets.",
    },
    ("dynamodb", "DescribeTable"): {
        "dynamodb:ReadDataForReplication": "Only for global table replicas; no in-scope table has replicas. "
                                           "It reads table data.",
        "dynamodb:ReplicateSettings": "Only for global table replicas; no in-scope table has replicas. "
                                      "It is a write action.",
    },
}

# Operations where the machine-readable reference is wrong for this client, with
# the source used instead.
REFERENCE_CORRECTIONS = {
    ("s3control", "GetPublicAccessBlock"): (
        "The machine-readable reference merges the S3 and S3 Control GetPublicAccessBlock operations and "
        "lists only s3:GetBucketPublicAccessBlock. The S3 User Guide (Blocking public access to your Amazon "
        "S3 storage, Permissions) names s3:GetAccountPublicAccessBlock for reading the account-level settings."
    ),
}

# Never allowed, whatever is added above. Checked by the unit tests too.
FORBIDDEN_OPERATIONS = frozenset({
    ("secretsmanager", "GetSecretValue"),
    ("secretsmanager", "BatchGetSecretValue"),
    ("s3", "GetObject"),
    ("s3", "GetObjectAttributes"),
    ("s3", "SelectObjectContent"),
    ("dynamodb", "GetItem"),
    ("dynamodb", "BatchGetItem"),
    ("dynamodb", "Query"),
    ("dynamodb", "Scan"),
    ("dynamodb", "ExecuteStatement"),
    ("dynamodb", "BatchExecuteStatement"),
})

BOTO_CONFIG = Config(
    retries={"max_attempts": 5, "mode": "standard"},
    connect_timeout=5,
    read_timeout=30,
)

_ROLE_ARN = re.compile(
    r"^arn:(?P<partition>aws[a-z-]*):sts::(?P<account>\d{12}):assumed-role/"
    + re.escape(ROLE_NAME)
    + r"/[\w+=,.@-]+$"
)


class ForbiddenOperation(Exception):
    pass


class IdentityError(Exception):
    pass


def read_only_guard(model, **kwargs):
    """botocore event handler: refuse anything not on the allow list."""
    key = (model.service_model.service_name, model.name)
    if key in FORBIDDEN_OPERATIONS or key not in ALLOWED_OPERATIONS:
        raise ForbiddenOperation(f"{key[0]}:{key[1]} is not an allowed read operation")


def clean_environment(environ=os.environ):
    for name in list(environ):
        if name in IGNORED_ENV_VARS or name.startswith(IGNORED_ENV_PREFIXES):
            del environ[name]


def build_session():
    clean_environment()
    return boto3.Session(profile_name=PROFILE)


class Aws:
    """Creates guarded clients, one per service and region."""

    def __init__(self, session):
        self.session = session
        self.region = session.region_name
        self._clients = {}

    def client(self, service, region=None):
        key = (service, region or self.region)
        if key not in self._clients:
            client = self.session.client(service, region_name=key[1], config=BOTO_CONFIG)
            # before-parameter-build is the first event of every API call, before
            # the request is built, signed or sent. The ".*.*" form is needed:
            # botocore runs handlers for more specific event names first.
            client.meta.events.register_first("before-parameter-build.*.*", read_only_guard)
            self._clients[key] = client
        return self._clients[key]


def verify_identity(sts_client):
    """Return the caller identity, or stop unless it is the tester role."""
    response = sts_client.get_caller_identity()
    arn = response.get("Arn", "")
    match = _ROLE_ARN.match(arn)
    if not match or match.group("account") != response.get("Account"):
        shown = re.sub(r"\d{12}", "<account>", arn)
        raise IdentityError(f"caller is not the {ROLE_NAME} role: {shown or '<no ARN>'}")
    return response, match.group("partition"), match.group("account")


def region_from_arn(arn, default):
    parts = arn.split(":") if isinstance(arn, str) and arn.startswith("arn:") else []
    return parts[3] if len(parts) > 3 and parts[3] else default
