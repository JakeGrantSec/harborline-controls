# Cledger

Writes draft evidence narratives for one evaluated run. **Code decides pass or fail; Cledger only explains and
flags.** It does not change, decide or restate any result, and it does not change the evaluator.

```sh
pip install -r cledger/requirements.txt       # live mode only
export ANTHROPIC_API_KEY=...                   # live mode only; never printed, logged or saved
python -m cledger.narrate --run evidence/<UTC timestamp> --out narratives [--dry-run] [--model <id>]
```

## What it does

1. **Checks its input.** It verifies the run with `tester.integrity.verify_run`, re-runs the evaluator in memory
   (`tester.evaluate.evaluate`) with the current control library, and stops unless `results.json` records the
   same manifest SHA-256 and exactly the same per-control results. It refuses an `--out` folder inside the run
   folder, because the integrity check rejects any unlisted file there.
2. **Flags in code.** For each control: checks that passed with zero items tested (empty population), checks not
   tested, failed checks, exceptions, collector API errors and collection that did not finish.
3. **Makes one API call.** One `messages.create` request to `https://api.anthropic.com`, with no tools, the
   model, `max_tokens` and effort from `config.yaml`, the system prompt from `prompt.md`, a client timeout and at
   most 2 retries. The request carries, for each control, its library entry (statement, test procedure, pass
   criteria, design note, known gap, known exceptions) and its evaluated checks, population items, items left out, gaps and
   exceptions. No raw evidence file, file name or hash is sent. Every 12-digit AWS account number is replaced with
   `<account-id>` (the last group of a UUID, such as a KMS key ID, is not an account number and is kept).
4. **Validates strictly.** The model must return JSON with exactly the seven control IDs, each with exactly
   `narrative` (citing at least one of the control's check IDs) and `observations` (a list of strings). Any
   `result`, `status`, `pass` or `fail` field anywhere, a missing control, an extra key, duplicate keys or an
   incomplete response is rejected. Invalid output is saved in `response.json` and reported; it is never repaired.

## Outputs

Each invocation writes to its own new folder, `<out>/<run folder name>/<UTC timestamp>-<dry_run|live>/`, for
example `narratives/20261120T120000Z/20261210T143005Z-live/`. The timestamp is when the invocation started.
Cledger never deletes or overwrites earlier outputs: if that folder already exists (two invocations of the same
mode in the same second), it refuses to write and exits with code 2. Nothing is ever written to the run folder.

| File | Contents | Dry run |
|---|---|---|
| `request.json` | Exactly what was sent (endpoint, client settings, request body), without the API key | yes |
| `response.json` | The raw API response | no |
| `narratives.json` | Per control: the evaluator's results (copied), the code flags and the agent's draft | no |
| `narratives.md` | Per control: the result copied from the evaluator, the code flags, then the draft labelled "Agent-written draft — requires human review". It has no review line: it is never edited after it is written (see [Review](#review)) | no |
| `cledger-manifest.json` | Run folder, manifest and results.json SHA-256, prompt.md and config.yaml SHA-256, git commit, model requested and returned, request ID, token usage, timestamps, problems, and the SHA-256 of every other output file | yes |

Exit codes: 0 narratives written (or dry run done); 2 bad arguments, settings, API key or output folder; 3 an input check failed;
4 the model's output was invalid; 5 the API call failed.

## Review

`narratives.md` must never be edited after it is written, because its SHA-256 is in `cledger-manifest.json`.
Record the human review beside it instead:

```sh
python -m cledger.review --folder narratives/<run>/<UTC timestamp>-live --reviewer "<name>" \
    --decision accepted|accepted_with_comments|rejected --notes "<text>"
```

1. **Verifies first.** It recomputes the SHA-256 of every output listed in that folder's `cledger-manifest.json`.
   It refuses, and writes nothing, if any file is missing, altered or not a plain file in the folder (exit code 3),
   or if the folder holds no narratives to review, such as a dry run (exit code 2).
2. **Never overwrites.** It refuses if `review.json` already exists (exit code 2). A changed decision needs a new
   Cledger output folder.
3. **Writes `review.json`** in the folder: `reviewer`, `decision`, `notes`, `reviewed_at` (UTC), the SHA-256 of
   `narratives.md` and of `cledger-manifest.json` as verified, and the list of outputs verified. `--notes` must not
   be empty for `accepted_with_comments` or `rejected`.

It makes no API call, starts no process and does not need the `anthropic` package. `review.json` is not listed in
`cledger-manifest.json`, which is written before the review. The reviewer name is what was typed: it is not
authenticated or signed, so the record is only as trustworthy as the place the folder is stored.

## Limits

- `claude-opus-5-5` and the current `anthropic` SDK accept no `temperature`, so output is not deterministic.
  Two runs on the same evidence can produce different wording. The manifest records the prompt, settings and
  model used.
- Narrative length (2-4 sentences) is asked for in the prompt but not checked by code.
- The only process Cledger starts is `git` (no shell), to record its commit, as the evaluator does.
- Use `--out narratives`: `/narratives/` is excluded in `.gitignore`.

## Tests

Offline, with a fake client; the `anthropic` package is not needed. `test_review.py` builds real output folders
with that fake client and reviews them:

```sh
python -m unittest discover -s cledger/tests -t .
```
