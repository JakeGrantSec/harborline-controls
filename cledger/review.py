"""Records a human review of one Cledger output folder.

    python -m cledger.review --folder <one Cledger output folder> --reviewer <name>
        --decision accepted|accepted_with_comments|rejected --notes "<text>"

narratives.md is never edited after Cledger writes it, because its SHA-256 is in
cledger-manifest.json. The review is recorded beside it instead, in review.json:

1. Verifies the SHA-256 of every output listed in the folder's
   cledger-manifest.json. It refuses if any file is missing, altered or not a
   plain file in that folder, or if the folder holds no narratives.md to review.
2. Refuses if review.json already exists. A review is never overwritten.
3. Writes review.json: reviewer, decision, notes, the UTC time, and the SHA-256
   of narratives.md and of cledger-manifest.json as verified.

It makes no API call and starts no process.

Exit codes: 0 review recorded; 2 bad arguments, folder or manifest, or a review
already exists; 3 an output hash does not match.
"""

import argparse
import datetime
import hashlib
import json
import sys
from pathlib import Path

MANIFEST = "cledger-manifest.json"
NARRATIVES_MD = "narratives.md"
REVIEW = "review.json"
DECISIONS = ("accepted", "accepted_with_comments", "rejected")
# Decisions that need notes saying what the comments or the reasons are.
NOTES_REQUIRED = ("accepted_with_comments", "rejected")


class ReviewError(Exception):
    def __init__(self, message, code, problems=()):
        super().__init__(message)
        self.code = code
        self.problems = list(problems)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _plain_file(folder, name):
    """The path of a plain file directly inside folder, or None."""
    if not isinstance(name, str) or not name or Path(name).name != name or name in (".", ".."):
        return None
    path = folder / name
    if path.is_symlink() or not path.is_file():
        return None
    return path


def verify_folder(folder):
    """(manifest bytes, {output name: sha256}) after checking every output hash."""
    folder = Path(folder)
    if folder.is_symlink() or not folder.is_dir():
        raise ReviewError(f"not a Cledger output folder: {folder}", 2)
    if (folder / REVIEW).exists() or (folder / REVIEW).is_symlink():
        raise ReviewError(f"{folder / REVIEW} already exists. A review is recorded once and never overwritten.", 2)
    manifest_path = _plain_file(folder, MANIFEST)
    if manifest_path is None:
        raise ReviewError(f"no {MANIFEST} in {folder}", 2)
    manifest_raw = manifest_path.read_bytes()
    try:
        manifest = json.loads(manifest_raw)
    except ValueError:
        raise ReviewError(f"{MANIFEST} is not valid JSON", 2) from None
    outputs = manifest.get("outputs") if isinstance(manifest, dict) else None
    if not isinstance(outputs, list) or not outputs:
        raise ReviewError(f"{MANIFEST} lists no outputs", 2)

    problems, verified = [], {}
    for entry in outputs:
        name = entry.get("path") if isinstance(entry, dict) else None
        expected = entry.get("sha256") if isinstance(entry, dict) else None
        path = _plain_file(folder, name)
        if path is None:
            problems.append(f"missing or not a plain file in the folder: {name!r}")
        elif not isinstance(expected, str) or sha256_hex(path.read_bytes()) != expected.lower():
            problems.append(f"altered: {name} does not match the SHA-256 in {MANIFEST}")
        elif name in verified:
            problems.append(f"listed twice in {MANIFEST}: {name}")
        else:
            verified[name] = expected.lower()
    if problems:
        raise ReviewError(f"the outputs in {folder} do not match {MANIFEST}; no review was recorded", 3, problems)
    if NARRATIVES_MD not in verified or manifest.get("outcome") != "narratives_written":
        raise ReviewError(f"{folder} holds no narratives to review (outcome {manifest.get('outcome')!r})", 2)
    return manifest_raw, verified


def record_review(folder, reviewer, decision, notes, now):
    folder = Path(folder)
    manifest_raw, verified = verify_folder(folder)
    review = {
        "tool": "cledger.review",
        "folder": folder.resolve().name,
        "reviewer": reviewer,
        "decision": decision,
        "notes": notes,
        "reviewed_at": now().astimezone(datetime.timezone.utc).isoformat(),
        "narratives_md_sha256": verified[NARRATIVES_MD],
        "cledger_manifest_json_sha256": sha256_hex(manifest_raw),
        "outputs_verified": sorted(verified),
    }
    path = folder / REVIEW
    try:
        with open(path, "x", encoding="utf-8") as f:  # "x": never overwrite a review
            f.write(json.dumps(review, indent=2, ensure_ascii=False) + "\n")
    except FileExistsError:
        raise ReviewError(f"{path} already exists. A review is recorded once and never overwritten.", 2) from None
    return path, review


def parse_args(argv):
    parser = argparse.ArgumentParser(prog="python -m cledger.review", description=__doc__.splitlines()[0])
    parser.add_argument("--folder", required=True, help="one Cledger output folder (holding cledger-manifest.json)")
    parser.add_argument("--reviewer", required=True, help="the reviewer's name")
    parser.add_argument("--decision", required=True, choices=DECISIONS)
    parser.add_argument("--notes", required=True, help="review notes; required text for "
                        + " and ".join(NOTES_REQUIRED))
    return parser.parse_args(argv)


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def main(argv=None, *, now=_now):
    args = parse_args(argv)
    try:
        if not args.reviewer.strip():
            raise ReviewError("--reviewer must not be empty", 2)
        if args.decision in NOTES_REQUIRED and not args.notes.strip():
            raise ReviewError(f"--notes must say what the comments or reasons are for {args.decision}", 2)
        path, review = record_review(args.folder, args.reviewer.strip(), args.decision, args.notes, now)
    except ReviewError as exc:
        print(f"error: {exc}", file=sys.stderr)
        for problem in exc.problems:
            print(f"  {problem}", file=sys.stderr)
        return exc.code
    except OSError as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(f"verified {len(review['outputs_verified'])} outputs against {MANIFEST}")
    print(f"review recorded: {review['decision']} by {review['reviewer']}")
    print(f"wrote: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
