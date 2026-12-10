"""Offline tests for Cledger (cledger/narrate.py). They use the fake evidence runs
in tester/tests/evaluator_samples.py and a fake API client: no network, and the
anthropic package is not needed."""

import contextlib
import datetime
import io
import json
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cledger import narrate
from tester import evaluate
from tester.tests import evaluator_samples as samples

FAKE_KEY = "sk-ant-api03-FAKE-cledger-unit-test-key-0000000000"
CODE = {"commit": "c" * 40, "uncommitted_changes_in_cledger_tester_or_controls": False}
EVAL_CODE = {"commit": "e" * 40, "uncommitted_changes_in_tester_or_controls": False}
LATER = datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc)
LATER_STAMP = "20300101T000000Z"


class FakeUsage:
    def to_dict(self):
        return {"input_tokens": 1000, "output_tokens": 500}


class FakeBlock:
    def __init__(self, type_, text=""):
        self.type = type_
        self.text = text

    def to_dict(self):
        return {"type": self.type, "text": self.text}


class FakeResponse:
    def __init__(self, text, stop_reason="end_turn"):
        self.content = [FakeBlock("thinking"), FakeBlock("text", text)]
        self.model = "fake-model-returned"
        self.stop_reason = stop_reason
        self.usage = FakeUsage()
        self._request_id = "req_fake0001"

    def to_dict(self):
        return {"id": "msg_fake0001", "model": self.model, "stop_reason": self.stop_reason,
                "content": [b.to_dict() for b in self.content], "usage": self.usage.to_dict()}


class FakeClient:
    """Records every client it is asked to build and every call made."""

    def __init__(self, output=None, stop_reason="end_turn", error=None):
        self.output = output
        self.stop_reason = stop_reason
        self.error = error
        self.built = []
        self.calls = []
        self.messages = self

    def factory(self, **settings):
        self.built.append(settings)
        return self

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return FakeResponse(self.output, self.stop_reason)


def good_output(results):
    return {c["id"]: {"narrative": f"The test examined the items listed under {c['checks'][0]['id']}. "
                                   "The evidence does not show anything further.",
                      "observations": ["An example observation."]} for c in results["controls"]}


class CledgerTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.run_dir = self.tmp / "evidence" / "20261120T120000Z"
        self.run_dir.mkdir(parents=True)
        self.out = self.tmp / "narratives"
        self.run_out = self.out / self.run_dir.name
        self.out_dir = self.run_out / f"{LATER_STAMP}-live"
        self.sample = samples.SampleRun()

    def tearDown(self):
        self._tmp.cleanup()

    def prepare_run(self):
        self.sample.write(self.run_dir)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = evaluate.main(["--run", str(self.run_dir)], repo_root=samples.REPO_ROOT,
                                 code_version=lambda root: EVAL_CODE, now=lambda: LATER)
        self.assertIn(code, (0, 1))
        self.results = json.loads((self.run_dir / "results.json").read_text())
        return self.results

    def narrate(self, *extra, client=None, env=None, out=None, now=LATER):
        self.client = client or FakeClient(json.dumps(good_output(self.results)))
        mode = "dry_run" if "--dry-run" in extra else "live"
        self.out_dir = self.run_out / f"{now.strftime('%Y%m%dT%H%M%SZ')}-{mode}"
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = narrate.main(["--run", str(self.run_dir), "--out", str(out or self.out), *extra],
                                repo_root=samples.REPO_ROOT,
                                env={"ANTHROPIC_API_KEY": FAKE_KEY} if env is None else env,
                                client_factory=self.client.factory, code_version_fn=lambda root: CODE,
                                now=lambda: now)
        self.stdout, self.stderr = stdout.getvalue(), stderr.getvalue()
        return code

    def output_names(self):
        return sorted(p.name for p in self.out_dir.iterdir()) if self.out_dir.exists() else []

    def read(self, name):
        return (self.out_dir / name).read_text(encoding="utf-8")


class RequestTest(CledgerTestCase):
    def test_one_call_with_no_tools_and_the_configured_limits(self):
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        self.assertEqual(len(self.client.calls), 1)
        sent = self.client.calls[0]
        self.assertNotIn("tools", sent)
        self.assertNotIn("tool_choice", sent)
        self.assertEqual(set(sent), {"model", "max_tokens", "system", "messages", "output_config"})
        config = narrate.load_settings(samples.REPO_ROOT)["config"]
        self.assertEqual(sent["model"], config["model"])
        self.assertEqual(sent["max_tokens"], config["max_tokens"])
        self.assertEqual(sent["system"], (samples.REPO_ROOT / "cledger" / "prompt.md").read_text())
        self.assertEqual(self.client.built, [{"api_key": FAKE_KEY, "base_url": "https://api.anthropic.com",
                                              "timeout": config["timeout_seconds"],
                                              "max_retries": config["max_retries"]}])
        self.assertLessEqual(self.client.built[0]["max_retries"], 2)
        request = json.loads(self.read("request.json"))
        self.assertEqual(request["body"], sent)
        self.assertNotIn("api_key", json.dumps(request).lower())

    def test_model_option_overrides_the_config(self):
        self.prepare_run()
        self.assertEqual(self.narrate("--model", "example-model-id"), 0, self.stderr)
        self.assertEqual(self.client.calls[0]["model"], "example-model-id")
        manifest = json.loads(self.read("cledger-manifest.json"))
        self.assertEqual(manifest["model_requested"], "example-model-id")
        self.assertEqual(manifest["model_returned"], "fake-model-returned")

    def test_account_numbers_are_redacted(self):
        self.prepare_run()
        self.assertIn(samples.ACCOUNT, json.dumps(self.results))  # the evaluator output holds one
        self.assertEqual(self.narrate(), 0, self.stderr)
        sent = json.dumps(self.client.calls[0])
        self.assertNotIn(samples.ACCOUNT, sent)
        self.assertIsNone(narrate.ACCOUNT_NUMBER.search(sent))
        self.assertIn("<account-id>", sent)
        self.assertNotIn(samples.ACCOUNT, self.read("request.json"))
        self.assertIsNone(narrate.ACCOUNT_NUMBER.search(self.read("request.json")))
        self.assertIn(samples.CMK_ID, sent)  # a KMS key ID is not an account number
        manifest = json.loads(self.read("cledger-manifest.json"))
        self.assertGreater(manifest["account_numbers_redacted"], 0)

    def test_redaction_leaves_other_numbers_alone(self):
        account = samples.ACCOUNT  # built at run time, so no account number appears in the source
        text, count = narrate.redact_account_numbers(f"arn:aws:iam::{account}:role/x {account}3 {account[:11]}")
        self.assertEqual(text, f"arn:aws:iam::<account-id>:role/x {account}3 {account[:11]}")
        self.assertEqual(count, 1)
        key = f"arn:aws:kms:us-east-1:{account}:key/00000000-0000-0000-0000-000000000001"
        self.assertEqual(narrate.redact_account_numbers(key)[0],
                         "arn:aws:kms:us-east-1:<account-id>:key/00000000-0000-0000-0000-000000000001")

    def test_only_library_entries_and_evaluated_checks_are_sent(self):
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        content = self.client.calls[0]["messages"][0]["content"]
        data = json.loads(content.split("<evaluated_run>\n", 1)[1].rsplit("\n</evaluated_run>", 1)[0])
        self.assertEqual([c["id"] for c in data["controls"]], list(narrate.CONTROL_IDS))
        for control in data["controls"]:
            self.assertEqual(set(control), {"id", "name", "library_entry", "checks", "exceptions"})
            self.assertLessEqual(set(control["library_entry"]), {"statement", "test_procedure", "pass_criteria",
                                                                 "design_note", "known_gaps", "known_exceptions"})
            for check in control["checks"]:
                self.assertEqual(set(check), set(narrate.CHECK_FIELDS))
        manifest = json.loads((self.run_dir / "manifest.json").read_text())
        for entry in manifest["files"]:  # no evidence file name or hash, so no raw evidence file
            self.assertNotIn(entry["path"], content)
            self.assertNotIn(entry["sha256"], content)
        self.assertNotIn("mappings", content)

    def test_known_exceptions_are_sent_like_known_gaps(self):
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        content = self.client.calls[0]["messages"][0]["content"]
        data = json.loads(content.split("<evaluated_run>\n", 1)[1].rsplit("\n</evaluated_run>", 1)[0])
        entries = {c["id"]: c["library_entry"] for c in data["controls"]}
        library = narrate.load_library(samples.REPO_ROOT).controls
        for cid in narrate.CONTROL_IDS:
            for field, sent in (("known_gap", "known_gaps"), ("known_exceptions", "known_exceptions")):
                if library[cid].get(field):
                    self.assertEqual(entries[cid][sent], narrate._text(library[cid][field]))
                else:
                    self.assertNotIn(sent, entries[cid])
        self.assertEqual(len(entries["C-07"]["known_exceptions"]), len(library["C-07"]["known_exceptions"]))
        self.assertIn("known_gaps", entries["C-03"])


class InputCheckTest(CledgerTestCase):
    def assertStopped(self, code, expected=3):
        self.assertEqual(code, expected, self.stdout + self.stderr)
        self.assertEqual(self.client.calls, [])
        self.assertFalse(self.out.exists())

    def test_tampered_results_json_stops_the_run(self):
        results = self.prepare_run()
        check = results["controls"][0]["checks"][0]
        check["result"] = "fail" if check["result"] == "pass" else "pass"
        (self.run_dir / "results.json").write_text(json.dumps(results))
        self.assertStopped(self.narrate())
        self.assertIn("C-01", self.stderr)

    def test_changed_reason_in_results_json_stops_the_run(self):
        results = self.prepare_run()
        results["controls"][2]["checks"][0]["reason"] = "Edited by hand."
        (self.run_dir / "results.json").write_text(json.dumps(results))
        self.assertStopped(self.narrate())

    def test_results_json_for_another_manifest_stops_the_run(self):
        results = self.prepare_run()
        results["run"]["manifest_sha256"] = "0" * 64
        (self.run_dir / "results.json").write_text(json.dumps(results))
        self.assertStopped(self.narrate())
        self.assertIn("manifest SHA-256", self.stderr)

    def test_missing_results_json_stops_the_run(self):
        self.prepare_run()
        (self.run_dir / "results.json").unlink()
        self.assertStopped(self.narrate())

    def test_altered_evidence_stops_the_run(self):
        self.prepare_run()
        evidence = next(p for p in self.run_dir.rglob("*.json")
                        if p.name not in ("manifest.json", "results.json"))
        evidence.write_text(evidence.read_text() + " ")
        self.assertStopped(self.narrate())
        self.assertIn("integrity check failed", self.stderr)

    def test_out_inside_the_run_folder_is_refused(self):
        self.prepare_run()
        self.assertStopped(self.narrate(out=self.run_dir / "narratives"), expected=2)
        self.assertIn("outside the run folder", self.stderr)
        self.assertFalse((self.run_dir / "narratives").exists())

    def test_out_that_would_write_into_the_run_folder_is_refused(self):
        self.prepare_run()
        # <out>/<run folder name> would be the run folder itself.
        self.assertStopped(self.narrate(out=self.run_dir.parent), expected=2)
        self.assertEqual(sorted(p.name for p in self.run_dir.iterdir() if p.is_file()),
                         ["manifest.json", "results.json", "results.md"])

    def test_live_mode_without_the_key_exits_with_a_clear_message(self):
        self.prepare_run()
        self.assertStopped(self.narrate(env={}), expected=2)
        self.assertIn("ANTHROPIC_API_KEY", self.stderr)
        self.assertIn("--dry-run", self.stderr)
        self.assertEqual(self.client.built, [])

    def test_another_credential_in_the_environment_is_refused(self):
        self.prepare_run()
        self.assertStopped(self.narrate(env={"ANTHROPIC_API_KEY": FAKE_KEY, "ANTHROPIC_AUTH_TOKEN": "x"}),
                           expected=2)


class DryRunTest(CledgerTestCase):
    def test_dry_run_makes_no_call_and_writes_the_request_and_manifest_only(self):
        self.prepare_run()
        self.assertEqual(self.narrate("--dry-run", env={}), 0, self.stderr)
        self.assertEqual(self.client.built, [])
        self.assertEqual(self.client.calls, [])
        self.assertEqual(self.output_names(), ["cledger-manifest.json", "request.json"])
        manifest = json.loads(self.read("cledger-manifest.json"))
        self.assertEqual(manifest["outcome"], "dry_run")
        self.assertIsNone(manifest["request_id"])
        self.assertEqual([o["path"] for o in manifest["outputs"]], ["request.json"])
        self.assertIn("no API call", self.stdout)



class OutputFolderTest(CledgerTestCase):
    def snapshot(self):
        return {p.relative_to(self.out).as_posix(): p.read_bytes() for p in self.out.rglob("*") if p.is_file()}

    def test_each_invocation_writes_its_own_folder(self):
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        live = self.out_dir
        self.assertEqual(self.narrate("--dry-run"), 0, self.stderr)
        later = LATER + datetime.timedelta(seconds=1)
        self.assertEqual(self.narrate(now=later), 0, self.stderr)
        self.assertEqual(sorted(p.name for p in self.run_out.iterdir()),
                         [f"{LATER_STAMP}-dry_run", f"{LATER_STAMP}-live", "20300101T000001Z-live"])
        self.assertEqual(len(list(live.iterdir())), 5)  # the first live run's outputs are all still there
        manifest = json.loads((self.out_dir / "cledger-manifest.json").read_text())
        self.assertEqual(manifest["mode"], "live")
        self.assertEqual(manifest["output_folder"], str(self.out_dir))

    def test_an_existing_folder_is_refused_and_left_unchanged(self):
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        before = self.snapshot()
        self.assertEqual(self.narrate(), 2)  # same timestamp and mode
        self.assertIn("already exists", self.stderr)
        self.assertEqual(self.client.calls, [])
        self.assertEqual(self.snapshot(), before)

    def test_an_existing_empty_folder_is_refused(self):
        self.prepare_run()
        (self.run_out / f"{LATER_STAMP}-dry_run").mkdir(parents=True)
        self.assertEqual(self.narrate("--dry-run"), 2)
        self.assertEqual(list(self.out_dir.iterdir()), [])

    def test_folder_created_after_the_early_check_is_still_refused(self):
        self.prepare_run()
        real = narrate.check_inputs

        def check_then_race(*args, **kwargs):
            result = real(*args, **kwargs)
            self.out_dir.mkdir(parents=True)  # another invocation got there first
            return result
        with mock.patch.object(narrate, "check_inputs", check_then_race):
            self.assertEqual(self.narrate(), 2)
        self.assertEqual(list(self.out_dir.iterdir()), [])
        self.assertEqual(self.client.calls, [])


class OutputTest(CledgerTestCase):
    def test_live_run_writes_every_output_and_the_manifest_records_them(self):
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        self.assertEqual(self.output_names(), ["cledger-manifest.json", "narratives.json", "narratives.md",
                                               "request.json", "response.json"])
        manifest = json.loads(self.read("cledger-manifest.json"))
        self.assertEqual(manifest["outcome"], "narratives_written")
        self.assertEqual(manifest["run"]["folder"], self.run_dir.name)
        self.assertEqual(manifest["run"]["manifest_sha256"], self.results["run"]["manifest_sha256"])
        self.assertEqual(manifest["run"]["results_json_sha256"],
                         narrate.sha256_hex((self.run_dir / "results.json").read_bytes()))
        settings = narrate.load_settings(samples.REPO_ROOT)
        self.assertEqual(manifest["cledger"]["prompt_md_sha256"], settings["prompt_sha256"])
        self.assertEqual(manifest["cledger"]["config_yaml_sha256"], settings["config_sha256"])
        self.assertEqual(manifest["cledger"]["code"]["commit"], "c" * 40)
        self.assertEqual(manifest["request_id"], "req_fake0001")
        self.assertEqual(manifest["usage"], {"input_tokens": 1000, "output_tokens": 500})
        for key in ("started_at", "api_call_started_at", "api_call_finished_at", "finished_at"):
            self.assertTrue(manifest[key])
        self.assertEqual({o["path"] for o in manifest["outputs"]},
                         {"request.json", "response.json", "narratives.json", "narratives.md"})
        for output in manifest["outputs"]:
            self.assertEqual(output["sha256"], narrate.sha256_hex((self.out_dir / output["path"]).read_bytes()))
        # The run folder is untouched, so it still verifies.
        self.assertEqual(evaluate.verify_run(self.run_dir).manifest_sha256, manifest["run"]["manifest_sha256"])

    def test_markdown_copies_results_and_labels_the_draft(self):
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        md = self.read("narratives.md")
        for control in self.results["controls"]:
            self.assertIn(f"## {control['id']} {control['name']}", md)
        self.assertEqual(md.count("**Result (copied from the evaluator):** PASS"), 7)
        self.assertEqual(md.count(narrate.DRAFT_LABEL), 7)
        self.assertNotIn("Reviewed by", md)
        self.assertIn("Do not edit this file", md)
        self.assertIn("python -m cledger.review", md)
        self.assertIn("**Flags (computed by code):**", md)

    def test_failed_control_keeps_the_evaluator_result_and_is_flagged(self):
        self.sample.account_summary["AccountMFAEnabled"] = 0
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        data = json.loads(self.read("narratives.json"))
        c05 = next(c for c in data["controls"] if c["id"] == "C-05")
        self.assertEqual(c05["evaluator_result"], "fail")
        self.assertIn("check_failed", [f["flag"] for f in c05["code_flags"]])
        self.assertIn("**Result (copied from the evaluator):** FAIL", self.read("narratives.md"))

    def test_api_error_is_reported_and_no_narratives_are_written(self):
        self.prepare_run()
        client = FakeClient(error=RuntimeError("connection refused"))
        self.assertEqual(self.narrate(client=client), 5)
        self.assertEqual(self.output_names(), ["cledger-manifest.json", "request.json"])
        manifest = json.loads(self.read("cledger-manifest.json"))
        self.assertEqual(manifest["outcome"], "api_error")
        self.assertIn("connection refused", manifest["problems"][0])


class FlagTest(CledgerTestCase):
    def flags(self, cid):
        data = json.loads(self.read("narratives.json"))
        return next(c for c in data["controls"] if c["id"] == cid)["code_flags"]

    def test_empty_population_is_flagged_by_code(self):
        self.sample.secrets = []  # C-04.1 passes with zero secrets tested
        self.prepare_run()
        check = next(c for c in self.results["controls"][3]["checks"] if c["id"] == "C-04.1")
        self.assertEqual((check["result"], check["population"]), ("pass", []))
        self.assertEqual(self.narrate(), 0, self.stderr)
        self.assertIn({"flag": "empty_population", "check": "C-04.1",
                       "detail": f"passed with zero items tested: {check['reason']}"}, self.flags("C-04"))
        self.assertIn("empty population (C-04.1)", self.read("narratives.md"))

    def test_flags_are_computed_from_the_run(self):
        controls = [{"id": "C-01", "exceptions": [{"check": "C-01.1", "item": "b", "detail": "d"}], "checks": [
            {"id": "C-01.1", "result": "fail", "reason": "r1", "population": [{"item": "b"}]},
            {"id": "C-01.2", "result": "not_tested", "reason": "r2", "population": []},
            {"id": "C-01.3", "result": "pass", "reason": "r3", "population": []},
            {"id": "C-01.4", "result": "pass", "reason": "r4", "population": [{"item": "k"}]}]}]
        manifest = {"api_errors": [{"control": "C-01", "operation": "GetBucketEncryption", "code": "AccessDenied"},
                                   {"control": "C-02", "operation": "Other", "code": "X"}],
                    "control_failures": [{"control": "C-01", "error": "Boom", "message": "stopped"}]}
        flags = narrate.code_flags(controls, manifest)["C-01"]
        self.assertEqual([(f["flag"], f["check"]) for f in flags], [
            ("check_failed", "C-01.1"), ("not_tested", "C-01.2"), ("empty_population", "C-01.3"),
            ("exception", "C-01.1"), ("collector_api_error", None), ("collection_did_not_finish", None)])


class SchemaTest(CledgerTestCase):
    CHECK_IDS = {cid: [f"{cid}.1", f"{cid}.2"] for cid in narrate.CONTROL_IDS}

    def valid(self):
        return {cid: {"narrative": f"The test examined X under {cid}.1. Nothing else.", "observations": []}
                for cid in narrate.CONTROL_IDS}

    def parse(self, data):
        return narrate.parse_output(json.dumps(data) if not isinstance(data, str) else data, self.CHECK_IDS)

    def test_valid_output_is_accepted(self):
        data, errors = self.parse(self.valid())
        self.assertEqual(errors, [])
        self.assertEqual(data, self.valid())

    def test_result_field_is_rejected(self):
        for key in ("result", "status", "pass", "fail", "Result"):
            data = self.valid()
            data["C-03"][key] = "pass"
            parsed, errors = self.parse(data)
            self.assertIsNone(parsed)
            self.assertTrue(any("forbidden field" in e for e in errors), errors)

    def test_top_level_result_field_is_rejected(self):
        data = self.valid()
        data["status"] = {"C-01": "pass"}
        parsed, errors = self.parse(data)
        self.assertIsNone(parsed)
        self.assertTrue(any("forbidden field: $.status" in e for e in errors), errors)

    def test_missing_control_is_rejected(self):
        data = self.valid()
        del data["C-07"]
        parsed, errors = self.parse(data)
        self.assertIsNone(parsed)
        self.assertIn("missing controls: C-07", errors)

    def test_extra_keys_are_rejected(self):
        data = self.valid()
        data["C-08"] = data["C-01"]
        self.assertIn("unexpected keys: C-08", self.parse(data)[1])
        data = self.valid()
        data["C-02"]["summary"] = "x"
        parsed, errors = self.parse(data)
        self.assertIsNone(parsed)
        self.assertTrue(any(e.startswith("C-02 must have exactly the keys") for e in errors), errors)

    def test_wrong_types_duplicates_and_missing_citations_are_rejected(self):
        data = self.valid()
        data["C-01"]["observations"] = "not a list"
        data["C-04"]["narrative"] = "No check is cited here, nor C-04.10."
        errors = self.parse(data)[1]
        self.assertIn("C-01.observations must be a list of non-empty strings", errors)
        self.assertTrue(any(e.startswith("C-04.narrative cites none") for e in errors), errors)
        text = json.dumps(self.valid())
        duplicated = text[:-1] + ', "C-01": {"narrative": "x C-01.1", "observations": []}}'
        self.assertTrue(self.parse(duplicated)[1][0].startswith("the output is not valid JSON"))
        self.assertTrue(self.parse("Here are the narratives: {}")[1][0].startswith("the output is not valid JSON"))

    def test_invalid_output_is_saved_and_reported_not_repaired(self):
        self.prepare_run()
        output = good_output(self.results)
        output["C-01"]["result"] = "pass"
        self.assertEqual(self.narrate(client=FakeClient(json.dumps(output))), 4)
        self.assertEqual(self.output_names(), ["cledger-manifest.json", "request.json", "response.json"])
        self.assertIn('\\"result\\": \\"pass\\"', self.read("response.json"))
        manifest = json.loads(self.read("cledger-manifest.json"))
        self.assertEqual(manifest["outcome"], "invalid_output")
        self.assertIn("the output contains a forbidden field: $.C-01.result", manifest["problems"])
        self.assertIn("forbidden field", self.stderr)

    def test_incomplete_response_is_rejected(self):
        self.prepare_run()
        client = FakeClient(json.dumps(good_output(self.results)), stop_reason="max_tokens")
        self.assertEqual(self.narrate(client=client), 4)
        self.assertNotIn("narratives.json", self.output_names())


class SecurityTest(CledgerTestCase):
    def assertKeyAbsent(self):
        for path in self.out.rglob("*"):
            if path.is_file():
                self.assertNotIn(FAKE_KEY, path.read_text(encoding="utf-8"), path.name)
        self.assertNotIn(FAKE_KEY, self.stdout + self.stderr)

    def test_the_key_never_appears_in_any_output(self):
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        self.assertKeyAbsent()

    def test_the_key_is_scrubbed_from_an_error_that_contains_it(self):
        self.prepare_run()
        self.assertEqual(self.narrate(client=FakeClient(error=RuntimeError(f"bad key {FAKE_KEY}"))), 5)
        self.assertIn("<redacted>", self.read("cledger-manifest.json"))
        self.assertKeyAbsent()

    def test_the_key_is_scrubbed_from_model_output_that_echoes_it(self):
        self.prepare_run()
        output = good_output(self.results)
        output["C-02"]["observations"] = [f"The key is {FAKE_KEY}."]
        self.assertEqual(self.narrate(client=FakeClient(json.dumps(output))), 0, self.stderr)
        self.assertKeyAbsent()

    def test_no_network_is_used(self):
        def refuse(*args, **kwargs):
            raise AssertionError("network access attempted")
        self.prepare_run()
        with mock.patch.object(socket.socket, "connect", refuse), \
                mock.patch.object(socket, "create_connection", refuse):
            self.assertEqual(self.narrate(), 0, self.stderr)

    def test_importing_cledger_does_not_load_the_anthropic_sdk(self):
        code = "import sys, cledger.narrate; print('anthropic' in sys.modules)"
        result = subprocess.run([sys.executable, "-c", code], cwd=samples.REPO_ROOT, capture_output=True,
                                text=True, check=True)
        self.assertEqual(result.stdout.strip(), "False")


class SettingsTest(unittest.TestCase):
    def test_config_allows_at_most_two_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cledger").mkdir()
            (root / "cledger" / "prompt.md").write_text("prompt")
            config = (samples.REPO_ROOT / "cledger" / "config.yaml").read_text()
            (root / "cledger" / "config.yaml").write_text(config.replace("max_retries: 2", "max_retries: 3"))
            with self.assertRaises(narrate.CledgerError) as caught:
                narrate.load_settings(root)
            self.assertIn("max_retries must be a whole number from 0 to 2", caught.exception.problems)

    def test_shipped_config_is_valid(self):
        settings = narrate.load_settings(samples.REPO_ROOT)
        self.assertLessEqual(settings["config"]["max_retries"], 2)


if __name__ == "__main__":
    unittest.main()
