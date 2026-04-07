# pf-evidence-manifest

Canonical evidence manifest standard for Post Fiat network task submissions. Packages `github_commit`, `url`, `screenshot`, and `code` evidence into one machine-readable bundle that reviewers and automated gates can inspect without private translation.

## Quick Start

Validate any evidence bundle with one command:

```bash
python validate_evidence.py examples/github_commit_bundle.json
```

Output:

```
[+] PASS  examples/github_commit_bundle.json  (task: a1b2c3d4-e5f6-7890-abcd-ef1234567890)
    expectation: PASS (match)
    gates: 6/6 passed
      [+] schema_valid: PASS
      [+] evidence_present: PASS
      [+] content_integrity: PASS
      [+] timestamp_freshness: PASS
      [+] auth_free: PASS
      [+] type_coverage: PASS
```

JSON output: `python validate_evidence.py examples/github_commit_bundle.json --json`

Batch mode: `python validate_evidence.py --batch examples/*.json`

Zero external dependencies. Python 3.7+ stdlib only.

## Schema

**`evidence_manifest_schema.json`** (JSON Schema draft 2020-12)

### Required Bundle Fields

| Field | Type | Format | Description |
|-------|------|--------|-------------|
| `manifest_version` | string | semver (`1.0.0`) | Manifest format version |
| `task_id` | string | non-empty | Task identifier (UUID or network-assigned) |
| `producer_id` | string | non-empty | Submitting wallet or network ID |
| `submitted_at` | string | ISO 8601 | Submission timestamp |
| `evidence` | array | min 1 item | Array of evidence items |

### Optional Bundle Fields

| Field | Type | Values | Description |
|-------|------|--------|-------------|
| `title` | string | — | Human-readable task title |
| `gate_expectation` | string | `PASS` / `FAIL` / `MANUAL_REVIEW` | Expected validation outcome |
| `notes` | string | — | Free-text context for reviewers |

### Evidence Item Fields

Every evidence item requires:

| Field | Type | Description |
|-------|------|-------------|
| `type` | string | One of: `github_commit`, `url`, `screenshot`, `code` |
| `label` | string | What this evidence item proves |
| `verification_step` | string | Which verification requirement this satisfies |

Plus a type-specific sub-object matching the declared `type`.

### Type: `github_commit`

| Field | Required | Format | Description |
|-------|----------|--------|-------------|
| `repo_url` | yes | `https://...` | Public repository URL |
| `commit_hash` | yes | 7-40 hex chars | Git commit SHA |
| `branch` | no | string | Branch name |
| `files_changed` | no | string array | Modified files |
| `message` | no | string | Commit message |

### Type: `url`

| Field | Required | Format | Description |
|-------|----------|--------|-------------|
| `url` | yes | `http(s)://...` | URL to inspect |
| `requires_auth` | no | boolean | Whether URL needs login (triggers MANUAL_REVIEW) |
| `captured_at` | no | ISO 8601 | When content was captured |
| `content_hash` | no | `sha256:<64 hex>` | SHA-256 of captured content |
| `expected_content` | no | string | Description of expected content |

### Type: `screenshot`

| Field | Required | Format | Description |
|-------|----------|--------|-------------|
| `file_path` | yes | string | Path to screenshot file |
| `content_hash` | yes | `sha256:<64 hex>` | SHA-256 of the image file |
| `captured_at` | yes | ISO 8601 | When screenshot was taken |
| `description` | yes | string | What the screenshot shows |
| `dimensions` | no | `{width, height}` | Image dimensions in pixels |

### Type: `code`

| Field | Required | Format | Description |
|-------|----------|--------|-------------|
| `language` | yes | string | Programming language |
| `file_path` | yes | string | Source file path |
| `content` | yes | string | The code content |
| `content_hash` | yes | `sha256:<64 hex>` | SHA-256 of the content string |
| `line_range` | no | `{start, end}` | Line numbers (1-indexed) |
| `function_name` | no | string | Function or class name |

## Gate Policy

**`gate_policy.json`** defines 6 validation gates with deterministic verdicts.

| Gate | Severity | Failure Outcome | What It Checks |
|------|----------|-----------------|----------------|
| `schema_valid` | required | FAIL | Bundle conforms to JSON schema |
| `evidence_present` | required | FAIL | Evidence array is non-empty |
| `content_integrity` | required | FAIL | Content hashes match actual content (tamper detection) |
| `timestamp_freshness` | advisory | MANUAL_REVIEW | `submitted_at` within 7-day staleness window |
| `auth_free` | advisory | MANUAL_REVIEW | No URL evidence requires authentication |
| `type_coverage` | advisory | MANUAL_REVIEW | All verification steps have evidence |

### Verdict Logic

| Verdict | Condition |
|---------|-----------|
| **PASS** | All required gates pass AND zero advisory gates triggered |
| **MANUAL_REVIEW** | All required gates pass AND at least one advisory gate triggered |
| **FAIL** | Any required gate fails |

### Strictness Levels

| Level | Behavior |
|-------|----------|
| `strict` | Advisory gates promoted to required (MANUAL_REVIEW becomes FAIL) |
| `standard` | Default. Required gates must pass, advisory gates produce MANUAL_REVIEW |
| `lenient` | Advisory gates suppressed. Only required gates evaluated |

## Example Bundles

Four examples demonstrate each evidence type and gate outcome:

| Example | Evidence Type | Expected Verdict | Why |
|---------|--------------|------------------|-----|
| `github_commit_bundle.json` | `github_commit` | **PASS** | Public repo, valid hashes, recent timestamp |
| `url_bundle.json` | `url` | **MANUAL_REVIEW** | One URL has `requires_auth: true` |
| `screenshot_bundle.json` | `screenshot` | **PASS** | Valid hashes, recent captures, descriptions present |
| `code_bundle.json` | `code` | **FAIL** | Deliberate hash mismatch (tamper detection demo) |

## Sample Validation Output

Full JSON validation reports for each example are in `sample_output/`:

- `sample_output/github_commit_validation.json` — PASS, 6/6 gates
- `sample_output/url_validation.json` — MANUAL_REVIEW, 5/6 gates (auth_free triggered)
- `sample_output/screenshot_validation.json` — PASS, 6/6 gates
- `sample_output/code_validation.json` — FAIL, 5/6 gates (content_integrity caught hash mismatch)

## CLI Reference

```
python validate_evidence.py [OPTIONS] BUNDLE [BUNDLE ...]

Options:
  --batch              Treat all files as batch, show summary
  --strictness LEVEL   strict | standard | lenient (default: standard)
  --staleness-days N   Override freshness threshold (default: 7)
  --json               Output structured JSON
  --quiet              Show verdict only, suppress gate details
  --schema PATH        Custom schema file
  --policy PATH        Custom gate policy file

Exit codes:
  0 = all PASS
  1 = any FAIL
  2 = any MANUAL_REVIEW (no FAIL)
```

## Tests

128 tests covering schema validation, gate logic, example bundles, CLI integration, hash computation, and edge cases.

```bash
python -m pytest tests/ -v
```

## Companion Protocols

This manifest standard complements the existing Post Fiat protocol stack:

- [pf-signal-schema](https://github.com/sendoeth/pf-signal-schema) — signal format
- [pf-conformance-testkit](https://github.com/sendoeth/pf-conformance-testkit) — protocol compliance
- [pf-adjudication-guardrail](https://github.com/sendoeth/pf-adjudication-guardrail) — decision logic
- [pf-consumer-verification](https://github.com/sendoeth/pf-consumer-verification) — consumption proof

The adjudication guardrail handles *decision logic* (PASS/BLOCK/COOLDOWN verdicts). This manifest handles the *evidence layer underneath* — packaging the proof artifacts that feed into those decisions.

## License

MIT
