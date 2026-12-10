"""Offline tests for the review record (cledger/review.py). Each test builds a real
Cledger output folder with the fake client from test_narrate, then reviews it."""

import contextlib
import datetime
import hashlib
import io
import json
import socket
import subprocess
import sys
from unittest import mock

from cledger import review
from cledger.tests.test_narrate import CledgerTestCase
from tester.tests import evaluator_samples as samples

REVIEWED = datetime.datetime(2030, 1, 2, 9, 30, tzinfo=datetime.timezone.utc)


class ReviewTestCase(CledgerTestCase):
    def setUp(self):
        super().setUp()
        self.prepare_run()
        self.assertEqual(self.narrate(), 0, self.stderr)
        self.folder = self.out_dir

    def review(self, *extra, decision="accepted", notes="Checked against results.md.", reviewer="Example Reviewer",
               folder=None):
        args = ["--folder", str(folder or self.folder), "--reviewer", reviewer, "--decision", decision,
                "--notes", notes, *extra]
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = review.main(args, now=lambda: REVIEWED)
        self.review_out, self.review_err = stdout.getvalue(), stderr.getvalue()
        return code

    def sha(self, name):
        return hashlib.sha256((self.folder / name).read_bytes()).hexdigest()

    def snapshot(self):
        return {p.name: p.read_bytes() for p in self.folder.iterdir()}


class RecordTest(ReviewTestCase):
    def test_review_json_records_the_review_and_the_hashes(self):
        before = self.snapshot()
        self.assertEqual(self.review(decision="accepted_with_comments", notes="C-04 wording to tighten."), 0,
                         self.review_err)
        record = json.loads(self.read("review.json"))
        self.assertEqual(record["reviewer"], "Example Reviewer")
        self.assertEqual(record["decision"], "accepted_with_comments")
        self.assertEqual(record["notes"], "C-04 wording to tighten.")
        self.assertEqual(record["reviewed_at"], "2030-01-02T09:30:00+00:00")
        self.assertEqual(record["narratives_md_sha256"], self.sha("narratives.md"))
        self.assertEqual(record["cledger_manifest_json_sha256"], self.sha("cledger-manifest.json"))
        self.assertEqual(record["outputs_verified"], ["narratives.json", "narratives.md", "request.json",
                                                      "response.json"])
        self.assertEqual(record["folder"], self.folder.name)
        # Nothing Cledger wrote was changed; only review.json was added.
        after = self.snapshot()
        self.assertEqual(set(after) - set(before), {"review.json"})
        self.assertEqual({k: v for k, v in after.items() if k != "review.json"}, before)

    def test_every_decision_is_accepted(self):
        for n, decision in enumerate(review.DECISIONS):
            with self.subTest(decision=decision):
                if n:
                    (self.folder / "review.json").unlink()
                self.assertEqual(self.review(decision=decision), 0, self.review_err)
                self.assertEqual(json.loads(self.read("review.json"))["decision"], decision)

    def test_unknown_decision_is_refused(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.review(decision="approved")
        self.assertFalse((self.folder / "review.json").exists())

    def test_notes_are_required_for_comments_and_rejection(self):
        for decision in review.NOTES_REQUIRED:
            with self.subTest(decision=decision):
                self.assertEqual(self.review(decision=decision, notes="  "), 2)
                self.assertFalse((self.folder / "review.json").exists())
        self.assertEqual(self.review(decision="accepted", notes=""), 0, self.review_err)

    def test_empty_reviewer_is_refused(self):
        self.assertEqual(self.review(reviewer=" "), 2)
        self.assertFalse((self.folder / "review.json").exists())


class RefusalTest(ReviewTestCase):
    def assertRefused(self, code, text):
        before = (self.folder / "review.json").read_bytes() if (self.folder / "review.json").exists() else None
        self.assertEqual(self.review(), code)
        self.assertIn(text, self.review_err)
        after = (self.folder / "review.json").read_bytes() if (self.folder / "review.json").exists() else None
        self.assertEqual(after, before)

    def test_existing_review_is_never_overwritten(self):
        self.assertEqual(self.review(), 0, self.review_err)
        self.assertRefused(2, "already exists")

    def test_altered_narratives_are_refused(self):
        path = self.folder / "narratives.md"
        path.write_text(path.read_text() + "\nReviewed by: someone\n")
        self.assertRefused(3, "altered: narratives.md")

    def test_any_altered_output_is_refused(self):
        for name in ("request.json", "response.json", "narratives.json"):
            with self.subTest(name=name):
                path = self.folder / name
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                self.assertRefused(3, f"altered: {name}")
                path.write_bytes(original)

    def test_missing_output_is_refused(self):
        (self.folder / "response.json").unlink()
        self.assertRefused(3, "missing or not a plain file")

    def test_output_path_outside_the_folder_is_refused(self):
        manifest = json.loads(self.read("cledger-manifest.json"))
        manifest["outputs"][0]["path"] = "../" + manifest["outputs"][0]["path"]
        (self.folder / "cledger-manifest.json").write_text(json.dumps(manifest))
        self.assertRefused(3, "missing or not a plain file")

    def test_missing_manifest_is_refused(self):
        (self.folder / "cledger-manifest.json").unlink()
        self.assertRefused(2, "no cledger-manifest.json")

    def test_dry_run_folder_has_nothing_to_review(self):
        self.narrate("--dry-run")
        self.folder = self.out_dir
        self.assertRefused(2, "no narratives to review")

    def test_not_a_folder_is_refused(self):
        self.folder = self.tmp / "does-not-exist"
        self.assertRefused(2, "not a Cledger output folder")


class IsolationTest(ReviewTestCase):
    def test_no_network_is_used(self):
        def refuse(*args, **kwargs):
            raise AssertionError("network access attempted")
        with mock.patch.object(socket.socket, "connect", refuse), mock.patch.object(socket, "create_connection",
                                                                                     refuse):
            self.assertEqual(self.review(), 0, self.review_err)

    def test_no_process_is_started(self):
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("process started")):
            self.assertEqual(self.review(), 0, self.review_err)

    def test_review_does_not_load_the_anthropic_sdk(self):
        code = "import sys, cledger.review; print('anthropic' in sys.modules)"
        result = subprocess.run([sys.executable, "-c", code], cwd=samples.REPO_ROOT, capture_output=True,
                                text=True, check=True)
        self.assertEqual(result.stdout.strip(), "False")
