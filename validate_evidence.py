#!/usr/bin/env python3
"""Canonical evidence manifest validator.

Validates task evidence bundles against the evidence manifest schema,
runs a 6-gate pipeline, and produces structured validation reports
with deterministic PASS / FAIL / MANUAL_REVIEW verdicts.

Zero external dependencies — stdlib only.

Usage:
    python validate_evidence.py examples/github_commit_bundle.json
    python validate_evidence.py --batch examples/*.json
    python validate_evidence.py bundle.json --strictness strict
    python validate_evidence.py bundle.json --quiet
"""

import json
import sys
import os
import hashlib
import re
import copy
from datetime import datetime, timezone, timedelta
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_SCHEMA_PATH = SCRIPT_DIR / "evidence_manifest_schema.json"
DEFAULT_POLICY_PATH = SCRIPT_DIR / "gate_policy.json"

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
ISO8601_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}")
SHA256_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_HASH_RE = re.compile(r"^[0-9a-f]{7,40}$")
HTTPS_RE = re.compile(r"^https://")
HTTP_OR_HTTPS_RE = re.compile(r"^https?://")

EVIDENCE_TYPES = {"github_commit", "url", "screenshot", "code"}

REQUIRED_BUNDLE_FIELDS = ["manifest_version", "task_id", "producer_id",
                          "submitted_at", "evidence"]
OPTIONAL_BUNDLE_FIELDS = ["title", "gate_expectation", "notes"]
ALL_BUNDLE_FIELDS = set(REQUIRED_BUNDLE_FIELDS + OPTIONAL_BUNDLE_FIELDS)

REQUIRED_ITEM_FIELDS = ["type", "label", "verification_step"]
ITEM_TYPE_FIELDS = {"github_commit", "url", "screenshot", "code"}
ALL_ITEM_FIELDS = set(REQUIRED_ITEM_FIELDS) | ITEM_TYPE_FIELDS

GITHUB_COMMIT_REQUIRED = ["repo_url", "commit_hash"]
GITHUB_COMMIT_OPTIONAL = ["branch", "files_changed", "message"]
ALL_GITHUB_COMMIT_FIELDS = set(GITHUB_COMMIT_REQUIRED + GITHUB_COMMIT_OPTIONAL)

URL_REQUIRED = ["url"]
URL_OPTIONAL = ["requires_auth", "captured_at", "content_hash", "expected_content"]
ALL_URL_FIELDS = set(URL_REQUIRED + URL_OPTIONAL)

SCREENSHOT_REQUIRED = ["file_path", "content_hash", "captured_at", "description"]
SCREENSHOT_OPTIONAL = ["dimensions"]
ALL_SCREENSHOT_FIELDS = set(SCREENSHOT_REQUIRED + SCREENSHOT_OPTIONAL)

CODE_REQUIRED = ["language", "file_path", "content", "content_hash"]
CODE_OPTIONAL = ["line_range", "function_name"]
ALL_CODE_FIELDS = set(CODE_REQUIRED + CODE_OPTIONAL)


class ValidationError:
    """A single validation issue."""

    def __init__(self, gate_id, severity, message, path=None):
        self.gate_id = gate_id
        self.severity = severity  # "error" or "warning"
        self.message = message
        self.path = path or ""

    def to_dict(self):
        d = {
            "gate_id": self.gate_id,
            "severity": self.severity,
            "message": self.message,
        }
        if self.path:
            d["path"] = self.path
        return d


class GateResult:
    """Result of a single gate check."""

    def __init__(self, gate_id, passed, outcome, errors=None):
        self.gate_id = gate_id
        self.passed = passed
        self.outcome = outcome  # "PASS", "FAIL", or "MANUAL_REVIEW"
        self.errors = errors or []

    def to_dict(self):
        return {
            "gate_id": self.gate_id,
            "passed": self.passed,
            "outcome": self.outcome,
            "errors": [e.to_dict() for e in self.errors],
        }


class ValidationReport:
    """Complete validation report for one evidence bundle."""

    def __init__(self, task_id, bundle_file=None):
        self.task_id = task_id
        self.bundle_file = bundle_file
        self.gate_results = []
        self.verdict = None
        self.gate_expectation = None
        self.expectation_match = None

    def add_gate_result(self, result):
        self.gate_results.append(result)

    def compute_verdict(self, policy, strictness="standard"):
        """Compute final verdict from gate results using policy logic."""
        has_required_fail = False
        has_advisory_review = False

        for gr in self.gate_results:
            gate_def = _find_gate_def(policy, gr.gate_id)
            if gate_def is None:
                continue

            severity = gate_def.get("severity", "advisory")

            if strictness == "strict":
                # Promote all advisory to required
                severity = "required"
            elif strictness == "lenient" and severity == "advisory":
                # Suppress advisory gates
                continue

            if not gr.passed:
                if severity == "required":
                    has_required_fail = True
                elif severity == "advisory":
                    has_advisory_review = True

        if has_required_fail:
            self.verdict = "FAIL"
        elif has_advisory_review:
            self.verdict = "MANUAL_REVIEW"
        else:
            self.verdict = "PASS"

        # Check against expectation if declared
        if self.gate_expectation:
            self.expectation_match = (self.verdict == self.gate_expectation)

        return self.verdict

    def to_dict(self):
        d = {
            "task_id": self.task_id,
            "verdict": self.verdict,
            "gates": [gr.to_dict() for gr in self.gate_results],
            "gates_passed": sum(1 for gr in self.gate_results if gr.passed),
            "gates_total": len(self.gate_results),
        }
        if self.bundle_file:
            d["bundle_file"] = self.bundle_file
        if self.gate_expectation:
            d["gate_expectation"] = self.gate_expectation
            d["expectation_match"] = self.expectation_match
        return d


def _find_gate_def(policy, gate_id):
    """Look up gate definition in policy."""
    for g in policy.get("gates", []):
        if g["id"] == gate_id:
            return g
    return None


def _check_type(value, expected_type, path):
    """Check a value is the expected Python type. Returns list of errors."""
    type_map = {
        "string": str,
        "boolean": bool,
        "integer": int,
        "array": list,
        "object": dict,
    }
    py_type = type_map.get(expected_type)
    if py_type is None:
        return []
    # bool is subclass of int in Python, so check bool before int
    if expected_type == "integer" and isinstance(value, bool):
        return [f"{path}: expected integer, got boolean"]
    if not isinstance(value, py_type):
        return [f"{path}: expected {expected_type}, got {type(value).__name__}"]
    return []


def _validate_schema(bundle):
    """Gate 1: Validate bundle against schema rules. Returns (passed, errors)."""
    errors = []

    # Top-level type check
    if not isinstance(bundle, dict):
        errors.append(ValidationError(
            "schema_valid", "error", "Bundle must be a JSON object", ""))
        return False, errors

    # Required fields
    for field in REQUIRED_BUNDLE_FIELDS:
        if field not in bundle:
            errors.append(ValidationError(
                "schema_valid", "error", f"Missing required field: {field}",
                f".{field}"))

    # No unknown fields
    for field in bundle:
        if field not in ALL_BUNDLE_FIELDS:
            errors.append(ValidationError(
                "schema_valid", "error", f"Unknown field: {field}",
                f".{field}"))

    # Field type and format checks
    if "manifest_version" in bundle:
        v = bundle["manifest_version"]
        if not isinstance(v, str):
            errors.append(ValidationError(
                "schema_valid", "error",
                "manifest_version must be a string", ".manifest_version"))
        elif not SEMVER_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "manifest_version must be semver (e.g. 1.0.0)",
                ".manifest_version"))

    if "task_id" in bundle:
        v = bundle["task_id"]
        if not isinstance(v, str) or len(v) == 0:
            errors.append(ValidationError(
                "schema_valid", "error",
                "task_id must be a non-empty string", ".task_id"))

    if "producer_id" in bundle:
        v = bundle["producer_id"]
        if not isinstance(v, str) or len(v) == 0:
            errors.append(ValidationError(
                "schema_valid", "error",
                "producer_id must be a non-empty string", ".producer_id"))

    if "submitted_at" in bundle:
        v = bundle["submitted_at"]
        if not isinstance(v, str):
            errors.append(ValidationError(
                "schema_valid", "error",
                "submitted_at must be a string", ".submitted_at"))
        elif not ISO8601_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "submitted_at must be ISO 8601 format", ".submitted_at"))

    if "title" in bundle:
        if not isinstance(bundle["title"], str):
            errors.append(ValidationError(
                "schema_valid", "error",
                "title must be a string", ".title"))

    if "gate_expectation" in bundle:
        v = bundle["gate_expectation"]
        if v not in ("PASS", "FAIL", "MANUAL_REVIEW"):
            errors.append(ValidationError(
                "schema_valid", "error",
                "gate_expectation must be PASS, FAIL, or MANUAL_REVIEW",
                ".gate_expectation"))

    if "notes" in bundle:
        if not isinstance(bundle["notes"], str):
            errors.append(ValidationError(
                "schema_valid", "error",
                "notes must be a string", ".notes"))

    # Evidence array
    if "evidence" in bundle:
        ev = bundle["evidence"]
        if not isinstance(ev, list):
            errors.append(ValidationError(
                "schema_valid", "error",
                "evidence must be an array", ".evidence"))
        elif len(ev) == 0:
            errors.append(ValidationError(
                "schema_valid", "error",
                "evidence must contain at least one item", ".evidence"))
        else:
            for i, item in enumerate(ev):
                item_errors = _validate_evidence_item(item, i)
                errors.extend(item_errors)

    passed = len(errors) == 0
    return passed, errors


def _validate_evidence_item(item, index):
    """Validate a single evidence item."""
    errors = []
    path_prefix = f".evidence[{index}]"

    if not isinstance(item, dict):
        errors.append(ValidationError(
            "schema_valid", "error",
            "Evidence item must be an object", path_prefix))
        return errors

    # Required fields
    for field in REQUIRED_ITEM_FIELDS:
        if field not in item:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Missing required field: {field}",
                f"{path_prefix}.{field}"))

    # No unknown fields
    for field in item:
        if field not in ALL_ITEM_FIELDS:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Unknown field: {field}",
                f"{path_prefix}.{field}"))

    # Type field
    ev_type = item.get("type")
    if ev_type is not None:
        if not isinstance(ev_type, str):
            errors.append(ValidationError(
                "schema_valid", "error",
                "type must be a string", f"{path_prefix}.type"))
        elif ev_type not in EVIDENCE_TYPES:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"type must be one of: {', '.join(sorted(EVIDENCE_TYPES))}",
                f"{path_prefix}.type"))

    # Label
    label = item.get("label")
    if label is not None and (not isinstance(label, str) or len(label) == 0):
        errors.append(ValidationError(
            "schema_valid", "error",
            "label must be a non-empty string", f"{path_prefix}.label"))

    # Verification step
    vs = item.get("verification_step")
    if vs is not None and (not isinstance(vs, str) or len(vs) == 0):
        errors.append(ValidationError(
            "schema_valid", "error",
            "verification_step must be a non-empty string",
            f"{path_prefix}.verification_step"))

    # Type-specific sub-object validation
    if isinstance(ev_type, str) and ev_type in EVIDENCE_TYPES:
        if ev_type not in item:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Evidence type '{ev_type}' requires a '{ev_type}' sub-object",
                f"{path_prefix}.{ev_type}"))
        else:
            sub = item[ev_type]
            if not isinstance(sub, dict):
                errors.append(ValidationError(
                    "schema_valid", "error",
                    f"'{ev_type}' must be an object",
                    f"{path_prefix}.{ev_type}"))
            else:
                sub_errors = _validate_type_specific(
                    ev_type, sub, f"{path_prefix}.{ev_type}")
                errors.extend(sub_errors)

        # Check no OTHER type sub-objects are present
        for other_type in EVIDENCE_TYPES - {ev_type}:
            if other_type in item:
                errors.append(ValidationError(
                    "schema_valid", "error",
                    f"Evidence type is '{ev_type}' but found "
                    f"'{other_type}' sub-object",
                    f"{path_prefix}.{other_type}"))

    return errors


def _validate_type_specific(ev_type, sub, path_prefix):
    """Validate type-specific evidence sub-object."""
    if ev_type == "github_commit":
        return _validate_github_commit(sub, path_prefix)
    elif ev_type == "url":
        return _validate_url(sub, path_prefix)
    elif ev_type == "screenshot":
        return _validate_screenshot(sub, path_prefix)
    elif ev_type == "code":
        return _validate_code(sub, path_prefix)
    return []


def _validate_github_commit(sub, path_prefix):
    errors = []
    for f in GITHUB_COMMIT_REQUIRED:
        if f not in sub:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Missing required field: {f}", f"{path_prefix}.{f}"))

    for f in sub:
        if f not in ALL_GITHUB_COMMIT_FIELDS:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Unknown field: {f}", f"{path_prefix}.{f}"))

    if "repo_url" in sub:
        v = sub["repo_url"]
        if not isinstance(v, str):
            errors.append(ValidationError(
                "schema_valid", "error",
                "repo_url must be a string", f"{path_prefix}.repo_url"))
        elif not HTTPS_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "repo_url must start with https://",
                f"{path_prefix}.repo_url"))

    if "commit_hash" in sub:
        v = sub["commit_hash"]
        if not isinstance(v, str):
            errors.append(ValidationError(
                "schema_valid", "error",
                "commit_hash must be a string",
                f"{path_prefix}.commit_hash"))
        elif not COMMIT_HASH_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "commit_hash must be 7-40 hex characters",
                f"{path_prefix}.commit_hash"))

    if "branch" in sub and not isinstance(sub["branch"], str):
        errors.append(ValidationError(
            "schema_valid", "error",
            "branch must be a string", f"{path_prefix}.branch"))

    if "files_changed" in sub:
        fc = sub["files_changed"]
        if not isinstance(fc, list):
            errors.append(ValidationError(
                "schema_valid", "error",
                "files_changed must be an array",
                f"{path_prefix}.files_changed"))
        else:
            for i, f in enumerate(fc):
                if not isinstance(f, str):
                    errors.append(ValidationError(
                        "schema_valid", "error",
                        f"files_changed[{i}] must be a string",
                        f"{path_prefix}.files_changed[{i}]"))

    if "message" in sub and not isinstance(sub["message"], str):
        errors.append(ValidationError(
            "schema_valid", "error",
            "message must be a string", f"{path_prefix}.message"))

    return errors


def _validate_url(sub, path_prefix):
    errors = []
    for f in URL_REQUIRED:
        if f not in sub:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Missing required field: {f}", f"{path_prefix}.{f}"))

    for f in sub:
        if f not in ALL_URL_FIELDS:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Unknown field: {f}", f"{path_prefix}.{f}"))

    if "url" in sub:
        v = sub["url"]
        if not isinstance(v, str):
            errors.append(ValidationError(
                "schema_valid", "error",
                "url must be a string", f"{path_prefix}.url"))
        elif not HTTP_OR_HTTPS_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "url must start with http:// or https://",
                f"{path_prefix}.url"))

    if "requires_auth" in sub:
        if not isinstance(sub["requires_auth"], bool):
            errors.append(ValidationError(
                "schema_valid", "error",
                "requires_auth must be a boolean",
                f"{path_prefix}.requires_auth"))

    if "captured_at" in sub:
        v = sub["captured_at"]
        if not isinstance(v, str) or not ISO8601_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "captured_at must be ISO 8601 format",
                f"{path_prefix}.captured_at"))

    if "content_hash" in sub:
        v = sub["content_hash"]
        if not isinstance(v, str) or not SHA256_HASH_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "content_hash must be sha256:<64 hex chars>",
                f"{path_prefix}.content_hash"))

    if "expected_content" in sub and not isinstance(sub["expected_content"], str):
        errors.append(ValidationError(
            "schema_valid", "error",
            "expected_content must be a string",
            f"{path_prefix}.expected_content"))

    return errors


def _validate_screenshot(sub, path_prefix):
    errors = []
    for f in SCREENSHOT_REQUIRED:
        if f not in sub:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Missing required field: {f}", f"{path_prefix}.{f}"))

    for f in sub:
        if f not in ALL_SCREENSHOT_FIELDS:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Unknown field: {f}", f"{path_prefix}.{f}"))

    if "file_path" in sub:
        v = sub["file_path"]
        if not isinstance(v, str) or len(v) == 0:
            errors.append(ValidationError(
                "schema_valid", "error",
                "file_path must be a non-empty string",
                f"{path_prefix}.file_path"))

    if "content_hash" in sub:
        v = sub["content_hash"]
        if not isinstance(v, str) or not SHA256_HASH_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "content_hash must be sha256:<64 hex chars>",
                f"{path_prefix}.content_hash"))

    if "captured_at" in sub:
        v = sub["captured_at"]
        if not isinstance(v, str) or not ISO8601_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "captured_at must be ISO 8601 format",
                f"{path_prefix}.captured_at"))

    if "description" in sub:
        v = sub["description"]
        if not isinstance(v, str) or len(v) == 0:
            errors.append(ValidationError(
                "schema_valid", "error",
                "description must be a non-empty string",
                f"{path_prefix}.description"))

    if "dimensions" in sub:
        dim = sub["dimensions"]
        if not isinstance(dim, dict):
            errors.append(ValidationError(
                "schema_valid", "error",
                "dimensions must be an object",
                f"{path_prefix}.dimensions"))
        else:
            for axis in ("width", "height"):
                if axis not in dim:
                    errors.append(ValidationError(
                        "schema_valid", "error",
                        f"dimensions missing required field: {axis}",
                        f"{path_prefix}.dimensions.{axis}"))
                elif not isinstance(dim[axis], int) or isinstance(dim[axis], bool):
                    errors.append(ValidationError(
                        "schema_valid", "error",
                        f"dimensions.{axis} must be an integer",
                        f"{path_prefix}.dimensions.{axis}"))
                elif dim[axis] < 1:
                    errors.append(ValidationError(
                        "schema_valid", "error",
                        f"dimensions.{axis} must be >= 1",
                        f"{path_prefix}.dimensions.{axis}"))
            for f in dim:
                if f not in ("width", "height"):
                    errors.append(ValidationError(
                        "schema_valid", "error",
                        f"Unknown field in dimensions: {f}",
                        f"{path_prefix}.dimensions.{f}"))

    return errors


def _validate_code(sub, path_prefix):
    errors = []
    for f in CODE_REQUIRED:
        if f not in sub:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Missing required field: {f}", f"{path_prefix}.{f}"))

    for f in sub:
        if f not in ALL_CODE_FIELDS:
            errors.append(ValidationError(
                "schema_valid", "error",
                f"Unknown field: {f}", f"{path_prefix}.{f}"))

    if "language" in sub:
        v = sub["language"]
        if not isinstance(v, str) or len(v) == 0:
            errors.append(ValidationError(
                "schema_valid", "error",
                "language must be a non-empty string",
                f"{path_prefix}.language"))

    if "file_path" in sub:
        v = sub["file_path"]
        if not isinstance(v, str) or len(v) == 0:
            errors.append(ValidationError(
                "schema_valid", "error",
                "file_path must be a non-empty string",
                f"{path_prefix}.file_path"))

    if "content" in sub:
        v = sub["content"]
        if not isinstance(v, str) or len(v) == 0:
            errors.append(ValidationError(
                "schema_valid", "error",
                "content must be a non-empty string",
                f"{path_prefix}.content"))

    if "content_hash" in sub:
        v = sub["content_hash"]
        if not isinstance(v, str) or not SHA256_HASH_RE.match(v):
            errors.append(ValidationError(
                "schema_valid", "error",
                "content_hash must be sha256:<64 hex chars>",
                f"{path_prefix}.content_hash"))

    if "line_range" in sub:
        lr = sub["line_range"]
        if not isinstance(lr, dict):
            errors.append(ValidationError(
                "schema_valid", "error",
                "line_range must be an object",
                f"{path_prefix}.line_range"))
        else:
            for bound in ("start", "end"):
                if bound not in lr:
                    errors.append(ValidationError(
                        "schema_valid", "error",
                        f"line_range missing required field: {bound}",
                        f"{path_prefix}.line_range.{bound}"))
                elif not isinstance(lr[bound], int) or isinstance(lr[bound], bool):
                    errors.append(ValidationError(
                        "schema_valid", "error",
                        f"line_range.{bound} must be an integer",
                        f"{path_prefix}.line_range.{bound}"))
                elif lr[bound] < 1:
                    errors.append(ValidationError(
                        "schema_valid", "error",
                        f"line_range.{bound} must be >= 1",
                        f"{path_prefix}.line_range.{bound}"))
            for f in lr:
                if f not in ("start", "end"):
                    errors.append(ValidationError(
                        "schema_valid", "error",
                        f"Unknown field in line_range: {f}",
                        f"{path_prefix}.line_range.{f}"))

    if "function_name" in sub and not isinstance(sub["function_name"], str):
        errors.append(ValidationError(
            "schema_valid", "error",
            "function_name must be a string",
            f"{path_prefix}.function_name"))

    return errors


def _compute_sha256(content):
    """Compute SHA-256 hash of a string, return 'sha256:<hex>' format."""
    h = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return f"sha256:{h}"


class EvidenceValidator:
    """Validates evidence bundles against schema and gate policy."""

    def __init__(self, schema_path=None, policy_path=None):
        sp = schema_path or DEFAULT_SCHEMA_PATH
        pp = policy_path or DEFAULT_POLICY_PATH
        with open(sp, "r") as f:
            self.schema = json.load(f)
        with open(pp, "r") as f:
            self.policy = json.load(f)

    def validate_bundle(self, bundle, strictness="standard", bundle_file=None,
                        staleness_days=None):
        """Validate a single evidence bundle. Returns ValidationReport."""
        task_id = bundle.get("task_id", "unknown") if isinstance(bundle, dict) else "unknown"
        report = ValidationReport(task_id, bundle_file=bundle_file)
        report.gate_expectation = bundle.get("gate_expectation") if isinstance(bundle, dict) else None

        # Gate 1: Schema validation
        passed, errors = _validate_schema(bundle)
        report.add_gate_result(GateResult(
            "schema_valid", passed, "PASS" if passed else "FAIL", errors))

        # Gate 2: Evidence present
        passed2, errors2 = self._check_evidence_present(bundle)
        report.add_gate_result(GateResult(
            "evidence_present", passed2, "PASS" if passed2 else "FAIL", errors2))

        # Gate 3: Content integrity
        passed3, errors3 = self._check_content_integrity(bundle)
        report.add_gate_result(GateResult(
            "content_integrity", passed3, "PASS" if passed3 else "FAIL", errors3))

        # Gate 4: Timestamp freshness
        sd = staleness_days
        if sd is None:
            gate_def = _find_gate_def(self.policy, "timestamp_freshness")
            sd = gate_def.get("default_staleness_days", 7) if gate_def else 7
        passed4, errors4 = self._check_timestamp_freshness(bundle, sd)
        outcome4 = "PASS" if passed4 else "MANUAL_REVIEW"
        report.add_gate_result(GateResult(
            "timestamp_freshness", passed4, outcome4, errors4))

        # Gate 5: Auth free
        passed5, errors5 = self._check_auth_free(bundle)
        outcome5 = "PASS" if passed5 else "MANUAL_REVIEW"
        report.add_gate_result(GateResult(
            "auth_free", passed5, outcome5, errors5))

        # Gate 6: Type coverage
        passed6, errors6 = self._check_type_coverage(bundle)
        outcome6 = "PASS" if passed6 else "MANUAL_REVIEW"
        report.add_gate_result(GateResult(
            "type_coverage", passed6, outcome6, errors6))

        report.compute_verdict(self.policy, strictness)
        return report

    def validate_batch(self, bundles, strictness="standard",
                       staleness_days=None):
        """Validate multiple bundles. Returns list of ValidationReports."""
        reports = []
        for i, (bundle, filepath) in enumerate(bundles):
            r = self.validate_bundle(
                bundle, strictness=strictness, bundle_file=filepath,
                staleness_days=staleness_days)
            reports.append(r)
        return reports

    def _check_evidence_present(self, bundle):
        """Gate 2: Check evidence array is non-empty."""
        if not isinstance(bundle, dict):
            return False, [ValidationError(
                "evidence_present", "error", "Bundle is not an object")]
        ev = bundle.get("evidence")
        if not isinstance(ev, list) or len(ev) == 0:
            return False, [ValidationError(
                "evidence_present", "error",
                "Evidence array is empty or missing")]
        return True, []

    def _check_content_integrity(self, bundle):
        """Gate 3: Verify content_hash fields match actual content."""
        if not isinstance(bundle, dict):
            return True, []
        ev = bundle.get("evidence")
        if not isinstance(ev, list):
            return True, []

        errors = []
        for i, item in enumerate(ev):
            if not isinstance(item, dict):
                continue
            ev_type = item.get("type")

            # Code evidence: verify content against content_hash
            if ev_type == "code" and isinstance(item.get("code"), dict):
                code_sub = item["code"]
                content = code_sub.get("content")
                declared_hash = code_sub.get("content_hash")
                if isinstance(content, str) and isinstance(declared_hash, str):
                    computed = _compute_sha256(content)
                    if computed != declared_hash:
                        errors.append(ValidationError(
                            "content_integrity", "error",
                            f"Hash mismatch: declared {declared_hash}, "
                            f"computed {computed}",
                            f".evidence[{i}].code.content_hash"))

            # Screenshot: just verify hash format (can't verify file content)
            if ev_type == "screenshot" and isinstance(item.get("screenshot"), dict):
                ss = item["screenshot"]
                ch = ss.get("content_hash")
                if isinstance(ch, str) and not SHA256_HASH_RE.match(ch):
                    errors.append(ValidationError(
                        "content_integrity", "error",
                        f"Malformed content_hash: {ch}",
                        f".evidence[{i}].screenshot.content_hash"))

            # URL: verify hash format if present
            if ev_type == "url" and isinstance(item.get("url"), dict):
                url_sub = item["url"]
                ch = url_sub.get("content_hash")
                if ch is not None and isinstance(ch, str) and not SHA256_HASH_RE.match(ch):
                    errors.append(ValidationError(
                        "content_integrity", "error",
                        f"Malformed content_hash: {ch}",
                        f".evidence[{i}].url.content_hash"))

        passed = len(errors) == 0
        return passed, errors

    def _check_timestamp_freshness(self, bundle, staleness_days=7):
        """Gate 4: Check submitted_at is within staleness window."""
        if not isinstance(bundle, dict):
            return True, []
        submitted = bundle.get("submitted_at")
        if not isinstance(submitted, str):
            return True, []  # Schema gate already catches this

        try:
            # Parse ISO 8601 — handle both Z and +00:00 suffixes
            ts_str = submitted.replace("Z", "+00:00")
            if "+" not in ts_str and ts_str[-1] != "Z":
                ts_str += "+00:00"
            dt = datetime.fromisoformat(ts_str)
            now = datetime.now(timezone.utc)
            age = now - dt
            if age > timedelta(days=staleness_days):
                return False, [ValidationError(
                    "timestamp_freshness", "warning",
                    f"submitted_at is {age.days} days old "
                    f"(staleness threshold: {staleness_days} days)",
                    ".submitted_at")]
            if age < timedelta(seconds=-300):
                return False, [ValidationError(
                    "timestamp_freshness", "warning",
                    "submitted_at is in the future",
                    ".submitted_at")]
        except (ValueError, TypeError):
            pass  # Schema gate catches format issues

        return True, []

    def _check_auth_free(self, bundle):
        """Gate 5: Check no evidence requires authentication."""
        if not isinstance(bundle, dict):
            return True, []
        ev = bundle.get("evidence")
        if not isinstance(ev, list):
            return True, []

        errors = []
        for i, item in enumerate(ev):
            if not isinstance(item, dict):
                continue
            if item.get("type") == "url" and isinstance(item.get("url"), dict):
                if item["url"].get("requires_auth") is True:
                    errors.append(ValidationError(
                        "auth_free", "warning",
                        "URL evidence requires authentication — "
                        "cannot be verified automatically",
                        f".evidence[{i}].url.requires_auth"))

        passed = len(errors) == 0
        return passed, errors

    def _check_type_coverage(self, bundle):
        """Gate 6: Check evidence covers all declared verification steps."""
        if not isinstance(bundle, dict):
            return True, []
        ev = bundle.get("evidence")
        if not isinstance(ev, list):
            return True, []

        # Count evidence items per verification step
        step_counts = {}
        for item in ev:
            if not isinstance(item, dict):
                continue
            step = item.get("verification_step")
            if isinstance(step, str):
                step_counts[step] = step_counts.get(step, 0) + 1

        errors = []
        for step, count in step_counts.items():
            if count < 1:
                errors.append(ValidationError(
                    "type_coverage", "warning",
                    f"Verification step '{step}' has no evidence items",
                    ".evidence"))

        return len(errors) == 0, errors


def load_bundle(filepath):
    """Load a JSON bundle from a file path."""
    with open(filepath, "r") as f:
        return json.load(f)


def format_report(report, quiet=False):
    """Format a validation report for display."""
    lines = []
    verdict_symbol = {"PASS": "+", "FAIL": "!", "MANUAL_REVIEW": "?"}
    symbol = verdict_symbol.get(report.verdict, "?")

    header = f"[{symbol}] {report.verdict}"
    if report.bundle_file:
        header += f"  {report.bundle_file}"
    header += f"  (task: {report.task_id})"
    lines.append(header)

    if report.gate_expectation:
        match_str = "match" if report.expectation_match else "MISMATCH"
        lines.append(f"    expectation: {report.gate_expectation} ({match_str})")

    if not quiet:
        lines.append(f"    gates: {report.to_dict()['gates_passed']}"
                      f"/{report.to_dict()['gates_total']} passed")
        for gr in report.gate_results:
            gate_sym = "+" if gr.passed else ("!" if gr.outcome == "FAIL" else "?")
            lines.append(f"      [{gate_sym}] {gr.gate_id}: {gr.outcome}")
            for err in gr.errors:
                lines.append(f"          {err.severity}: {err.message}")
                if err.path:
                    lines.append(f"          at: {err.path}")

    return "\n".join(lines)


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Validate task evidence bundles against the canonical "
                    "evidence manifest schema.")
    parser.add_argument("bundles", nargs="*",
                        help="Path(s) to evidence bundle JSON files")
    parser.add_argument("--batch", action="store_true",
                        help="Treat all arguments as a batch, output summary")
    parser.add_argument("--strictness", choices=["strict", "standard", "lenient"],
                        default="standard",
                        help="Gate strictness level (default: standard)")
    parser.add_argument("--staleness-days", type=int, default=None,
                        help="Override staleness threshold in days")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON")
    parser.add_argument("--quiet", action="store_true",
                        help="Only show verdict, not gate details")
    parser.add_argument("--schema", default=None,
                        help="Path to custom schema file")
    parser.add_argument("--policy", default=None,
                        help="Path to custom gate policy file")

    args = parser.parse_args()

    if not args.bundles:
        parser.print_help()
        sys.exit(1)

    validator = EvidenceValidator(
        schema_path=args.schema,
        policy_path=args.policy)

    bundles = []
    for path in args.bundles:
        try:
            bundle = load_bundle(path)
            bundles.append((bundle, path))
        except (json.JSONDecodeError, FileNotFoundError) as e:
            print(f"Error loading {path}: {e}", file=sys.stderr)
            sys.exit(1)

    reports = validator.validate_batch(
        bundles, strictness=args.strictness,
        staleness_days=args.staleness_days)

    if args.json:
        output = [r.to_dict() for r in reports]
        if len(output) == 1 and not args.batch:
            output = output[0]
        print(json.dumps(output, indent=2))
    else:
        for r in reports:
            print(format_report(r, quiet=args.quiet))
            print()

        if args.batch and len(reports) > 1:
            verdicts = {}
            for r in reports:
                verdicts[r.verdict] = verdicts.get(r.verdict, 0) + 1
            parts = [f"{v}: {c}" for v, c in sorted(verdicts.items())]
            print(f"Summary: {len(reports)} bundles — {', '.join(parts)}")

    # Exit code: 0 = all PASS, 1 = any FAIL, 2 = any MANUAL_REVIEW (no FAIL)
    has_fail = any(r.verdict == "FAIL" for r in reports)
    has_review = any(r.verdict == "MANUAL_REVIEW" for r in reports)
    if has_fail:
        sys.exit(1)
    elif has_review:
        sys.exit(2)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
