#!/usr/bin/env python3
"""Comprehensive test suite for evidence manifest validator.

Tests cover: schema validation, gate logic, example bundles, CLI behavior,
edge cases, and cross-gate interactions. Target: 90+ tests.

Run: python -m pytest tests/ -v
  or: python tests/test_evidence_manifest.py
"""

import json
import os
import sys
import copy
import hashlib
import subprocess
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from validate_evidence import (
    EvidenceValidator, _validate_schema, _compute_sha256,
    ValidationReport, GateResult, ValidationError,
    load_bundle, format_report
)

SCRIPT_DIR = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = SCRIPT_DIR / "examples"
VALIDATOR_PATH = SCRIPT_DIR / "validate_evidence.py"


def _make_valid_bundle(**overrides):
    """Create a minimal valid evidence bundle."""
    bundle = {
        "manifest_version": "1.0.0",
        "task_id": "test-task-001",
        "producer_id": "test-producer",
        "submitted_at": (datetime.now(timezone.utc) - timedelta(hours=1)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"),
        "evidence": [
            {
                "type": "github_commit",
                "label": "Test commit",
                "verification_step": "Submit code",
                "github_commit": {
                    "repo_url": "https://github.com/test/repo",
                    "commit_hash": "abc1234"
                }
            }
        ]
    }
    bundle.update(overrides)
    return bundle


def _make_code_evidence(content="print('hello')", correct_hash=True):
    """Create a code evidence item with optional correct/incorrect hash."""
    h = _compute_sha256(content) if correct_hash else "sha256:" + "0" * 64
    return {
        "type": "code",
        "label": "Test code",
        "verification_step": "Submit implementation",
        "code": {
            "language": "python",
            "file_path": "test.py",
            "content": content,
            "content_hash": h
        }
    }


def _make_url_evidence(requires_auth=False):
    """Create a URL evidence item."""
    return {
        "type": "url",
        "label": "Test URL",
        "verification_step": "Submit public URL",
        "url": {
            "url": "https://example.com/test",
            "requires_auth": requires_auth
        }
    }


def _make_screenshot_evidence():
    """Create a screenshot evidence item."""
    return {
        "type": "screenshot",
        "label": "Test screenshot",
        "verification_step": "Provide screenshot",
        "screenshot": {
            "file_path": "screenshots/test.png",
            "content_hash": "sha256:" + "a" * 64,
            "captured_at": (datetime.now(timezone.utc) - timedelta(hours=1)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "description": "Test screenshot showing output"
        }
    }


class TestSchemaValidation(unittest.TestCase):
    """Gate 1: Schema validation tests."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_valid_minimal_bundle(self):
        bundle = _make_valid_bundle()
        report = self.validator.validate_bundle(bundle)
        schema_gate = report.gate_results[0]
        self.assertTrue(schema_gate.passed)

    def test_missing_manifest_version(self):
        bundle = _make_valid_bundle()
        del bundle["manifest_version"]
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)
        self.assertTrue(any("manifest_version" in e.message for e in errors))

    def test_missing_task_id(self):
        bundle = _make_valid_bundle()
        del bundle["task_id"]
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_producer_id(self):
        bundle = _make_valid_bundle()
        del bundle["producer_id"]
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_submitted_at(self):
        bundle = _make_valid_bundle()
        del bundle["submitted_at"]
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_evidence(self):
        bundle = _make_valid_bundle()
        del bundle["evidence"]
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_empty_evidence_array(self):
        bundle = _make_valid_bundle(evidence=[])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_invalid_manifest_version_format(self):
        bundle = _make_valid_bundle(manifest_version="v1.0")
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)
        self.assertTrue(any("semver" in e.message for e in errors))

    def test_invalid_submitted_at_format(self):
        bundle = _make_valid_bundle(submitted_at="April 8 2026")
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_invalid_gate_expectation(self):
        bundle = _make_valid_bundle(gate_expectation="MAYBE")
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_valid_gate_expectations(self):
        for exp in ("PASS", "FAIL", "MANUAL_REVIEW"):
            bundle = _make_valid_bundle(gate_expectation=exp)
            passed, _ = _validate_schema(bundle)
            self.assertTrue(passed, f"gate_expectation={exp} should be valid")

    def test_unknown_top_level_field(self):
        bundle = _make_valid_bundle()
        bundle["unknown_field"] = "value"
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)
        self.assertTrue(any("Unknown field" in e.message for e in errors))

    def test_empty_task_id(self):
        bundle = _make_valid_bundle(task_id="")
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_empty_producer_id(self):
        bundle = _make_valid_bundle(producer_id="")
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_non_string_manifest_version(self):
        bundle = _make_valid_bundle(manifest_version=100)
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_non_string_submitted_at(self):
        bundle = _make_valid_bundle(submitted_at=12345)
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_non_array_evidence(self):
        bundle = _make_valid_bundle(evidence="not an array")
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_bundle_not_object(self):
        passed, errors = _validate_schema("not an object")
        self.assertFalse(passed)

    def test_bundle_null(self):
        passed, errors = _validate_schema(None)
        self.assertFalse(passed)

    def test_optional_title_field(self):
        bundle = _make_valid_bundle(title="My Task")
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_optional_notes_field(self):
        bundle = _make_valid_bundle(notes="Some context")
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_non_string_title(self):
        bundle = _make_valid_bundle(title=42)
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_non_string_notes(self):
        bundle = _make_valid_bundle(notes=True)
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)


class TestEvidenceItemValidation(unittest.TestCase):
    """Evidence item schema validation."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_evidence_item_missing_type(self):
        bundle = _make_valid_bundle(evidence=[{
            "label": "test", "verification_step": "step"
        }])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_evidence_item_missing_label(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "verification_step": "step",
            "github_commit": {"repo_url": "https://github.com/t/r",
                              "commit_hash": "abc1234"}
        }])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_evidence_item_missing_verification_step(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "github_commit": {"repo_url": "https://github.com/t/r",
                              "commit_hash": "abc1234"}
        }])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_invalid_evidence_type(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "video", "label": "test", "verification_step": "step"
        }])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_type_specific_subobject(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step"
            # missing github_commit sub-object
        }])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_wrong_type_subobject(self):
        """Type says github_commit but has url sub-object."""
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {"repo_url": "https://github.com/t/r",
                              "commit_hash": "abc1234"},
            "url": {"url": "https://example.com"}
        }])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_unknown_evidence_item_field(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {"repo_url": "https://github.com/t/r",
                              "commit_hash": "abc1234"},
            "extra_field": "value"
        }])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_evidence_item_not_object(self):
        bundle = _make_valid_bundle(evidence=["not an object"])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_empty_label(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "",
            "verification_step": "step",
            "github_commit": {"repo_url": "https://github.com/t/r",
                              "commit_hash": "abc1234"}
        }])
        passed, errors = _validate_schema(bundle)
        self.assertFalse(passed)


class TestGithubCommitEvidence(unittest.TestCase):
    """GitHub commit evidence type validation."""

    def test_valid_github_commit(self):
        bundle = _make_valid_bundle()
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_missing_repo_url(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {"commit_hash": "abc1234"}
        }])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_commit_hash(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {"repo_url": "https://github.com/t/r"}
        }])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_http_repo_url_rejected(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {
                "repo_url": "http://github.com/t/r",
                "commit_hash": "abc1234"
            }
        }])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_short_commit_hash(self):
        """7-char hash is valid."""
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {
                "repo_url": "https://github.com/t/r",
                "commit_hash": "abc1234"
            }
        }])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_full_commit_hash(self):
        """40-char hash is valid."""
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {
                "repo_url": "https://github.com/t/r",
                "commit_hash": "a" * 40
            }
        }])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_too_short_commit_hash(self):
        """6-char hash is too short."""
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {
                "repo_url": "https://github.com/t/r",
                "commit_hash": "abc123"
            }
        }])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_invalid_commit_hash_chars(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {
                "repo_url": "https://github.com/t/r",
                "commit_hash": "xyz1234"
            }
        }])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_optional_fields_accepted(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {
                "repo_url": "https://github.com/t/r",
                "commit_hash": "abc1234",
                "branch": "main",
                "files_changed": ["file.py"],
                "message": "Add feature"
            }
        }])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_unknown_github_commit_field(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {
                "repo_url": "https://github.com/t/r",
                "commit_hash": "abc1234",
                "author": "someone"
            }
        }])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_files_changed_non_string_items(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": {
                "repo_url": "https://github.com/t/r",
                "commit_hash": "abc1234",
                "files_changed": [123]
            }
        }])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)


class TestUrlEvidence(unittest.TestCase):
    """URL evidence type validation."""

    def test_valid_url_evidence(self):
        bundle = _make_valid_bundle(evidence=[_make_url_evidence()])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_missing_url_field(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "url", "label": "test", "verification_step": "step",
            "url": {"requires_auth": False}
        }])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_http_url_accepted(self):
        ev = _make_url_evidence()
        ev["url"]["url"] = "http://example.com"
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_invalid_url_scheme(self):
        ev = _make_url_evidence()
        ev["url"]["url"] = "ftp://example.com"
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_requires_auth_non_boolean(self):
        ev = _make_url_evidence()
        ev["url"]["requires_auth"] = "yes"
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_content_hash_valid_format(self):
        ev = _make_url_evidence()
        ev["url"]["content_hash"] = "sha256:" + "b" * 64
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_content_hash_invalid_format(self):
        ev = _make_url_evidence()
        ev["url"]["content_hash"] = "md5:abc123"
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_unknown_url_field(self):
        ev = _make_url_evidence()
        ev["url"]["status_code"] = 200
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)


class TestScreenshotEvidence(unittest.TestCase):
    """Screenshot evidence type validation."""

    def test_valid_screenshot_evidence(self):
        bundle = _make_valid_bundle(evidence=[_make_screenshot_evidence()])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_missing_file_path(self):
        ev = _make_screenshot_evidence()
        del ev["screenshot"]["file_path"]
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_content_hash(self):
        ev = _make_screenshot_evidence()
        del ev["screenshot"]["content_hash"]
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_captured_at(self):
        ev = _make_screenshot_evidence()
        del ev["screenshot"]["captured_at"]
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_description(self):
        ev = _make_screenshot_evidence()
        del ev["screenshot"]["description"]
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_valid_dimensions(self):
        ev = _make_screenshot_evidence()
        ev["screenshot"]["dimensions"] = {"width": 1920, "height": 1080}
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_invalid_dimensions_zero(self):
        ev = _make_screenshot_evidence()
        ev["screenshot"]["dimensions"] = {"width": 0, "height": 1080}
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_dimensions_missing_height(self):
        ev = _make_screenshot_evidence()
        ev["screenshot"]["dimensions"] = {"width": 1920}
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_dimensions_boolean_not_integer(self):
        ev = _make_screenshot_evidence()
        ev["screenshot"]["dimensions"] = {"width": True, "height": 1080}
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_unknown_screenshot_field(self):
        ev = _make_screenshot_evidence()
        ev["screenshot"]["format"] = "png"
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)


class TestCodeEvidence(unittest.TestCase):
    """Code evidence type validation."""

    def test_valid_code_evidence(self):
        bundle = _make_valid_bundle(evidence=[_make_code_evidence()])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_missing_language(self):
        ev = _make_code_evidence()
        del ev["code"]["language"]
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_content(self):
        ev = _make_code_evidence()
        del ev["code"]["content"]
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_missing_content_hash(self):
        ev = _make_code_evidence()
        del ev["code"]["content_hash"]
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_valid_line_range(self):
        ev = _make_code_evidence()
        ev["code"]["line_range"] = {"start": 10, "end": 20}
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertTrue(passed)

    def test_line_range_zero_start(self):
        ev = _make_code_evidence()
        ev["code"]["line_range"] = {"start": 0, "end": 10}
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_line_range_missing_end(self):
        ev = _make_code_evidence()
        ev["code"]["line_range"] = {"start": 1}
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_unknown_code_field(self):
        ev = _make_code_evidence()
        ev["code"]["author"] = "someone"
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_empty_language(self):
        ev = _make_code_evidence()
        ev["code"]["language"] = ""
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_empty_content(self):
        ev = _make_code_evidence()
        ev["code"]["content"] = ""
        # Also fix content_hash to match empty string
        ev["code"]["content_hash"] = _compute_sha256("")
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)


class TestContentIntegrityGate(unittest.TestCase):
    """Gate 3: Content integrity / hash verification."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_correct_code_hash_passes(self):
        bundle = _make_valid_bundle(evidence=[_make_code_evidence(correct_hash=True)])
        report = self.validator.validate_bundle(bundle)
        integrity_gate = report.gate_results[2]
        self.assertTrue(integrity_gate.passed)

    def test_incorrect_code_hash_fails(self):
        bundle = _make_valid_bundle(evidence=[_make_code_evidence(correct_hash=False)])
        report = self.validator.validate_bundle(bundle)
        integrity_gate = report.gate_results[2]
        self.assertFalse(integrity_gate.passed)
        self.assertEqual(integrity_gate.outcome, "FAIL")

    def test_multiple_code_items_all_correct(self):
        bundle = _make_valid_bundle(evidence=[
            _make_code_evidence(content="def foo(): pass", correct_hash=True),
            _make_code_evidence(content="def bar(): pass", correct_hash=True),
        ])
        # Fix verification_step uniqueness
        bundle["evidence"][1]["verification_step"] = "Submit tests"
        report = self.validator.validate_bundle(bundle)
        integrity_gate = report.gate_results[2]
        self.assertTrue(integrity_gate.passed)

    def test_one_bad_hash_among_multiple(self):
        bundle = _make_valid_bundle(evidence=[
            _make_code_evidence(content="def foo(): pass", correct_hash=True),
            _make_code_evidence(content="def bar(): pass", correct_hash=False),
        ])
        bundle["evidence"][1]["verification_step"] = "Submit tests"
        report = self.validator.validate_bundle(bundle)
        integrity_gate = report.gate_results[2]
        self.assertFalse(integrity_gate.passed)

    def test_screenshot_hash_format_check(self):
        ev = _make_screenshot_evidence()
        ev["screenshot"]["content_hash"] = "not-a-hash"
        bundle = _make_valid_bundle(evidence=[ev])
        report = self.validator.validate_bundle(bundle)
        # Schema gate catches format, integrity gate also catches it
        schema_gate = report.gate_results[0]
        self.assertFalse(schema_gate.passed)

    def test_github_commit_no_hash_check(self):
        """GitHub commit evidence has no content to hash — should pass."""
        bundle = _make_valid_bundle()
        report = self.validator.validate_bundle(bundle)
        integrity_gate = report.gate_results[2]
        self.assertTrue(integrity_gate.passed)


class TestTimestampFreshnessGate(unittest.TestCase):
    """Gate 4: Timestamp freshness."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_recent_timestamp_passes(self):
        bundle = _make_valid_bundle()
        report = self.validator.validate_bundle(bundle)
        freshness_gate = report.gate_results[3]
        self.assertTrue(freshness_gate.passed)

    def test_stale_timestamp_triggers_review(self):
        stale = (datetime.now(timezone.utc) - timedelta(days=10)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        bundle = _make_valid_bundle(submitted_at=stale)
        report = self.validator.validate_bundle(bundle)
        freshness_gate = report.gate_results[3]
        self.assertFalse(freshness_gate.passed)
        self.assertEqual(freshness_gate.outcome, "MANUAL_REVIEW")

    def test_custom_staleness_threshold(self):
        two_days_old = (datetime.now(timezone.utc) - timedelta(days=2)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        bundle = _make_valid_bundle(submitted_at=two_days_old)
        # With 1-day threshold, should trigger
        report = self.validator.validate_bundle(bundle, staleness_days=1)
        freshness_gate = report.gate_results[3]
        self.assertFalse(freshness_gate.passed)

    def test_future_timestamp_triggers_review(self):
        future = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        bundle = _make_valid_bundle(submitted_at=future)
        report = self.validator.validate_bundle(bundle)
        freshness_gate = report.gate_results[3]
        self.assertFalse(freshness_gate.passed)


class TestAuthFreeGate(unittest.TestCase):
    """Gate 5: Auth-free verification."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_no_auth_passes(self):
        bundle = _make_valid_bundle(evidence=[_make_url_evidence(requires_auth=False)])
        report = self.validator.validate_bundle(bundle)
        auth_gate = report.gate_results[4]
        self.assertTrue(auth_gate.passed)

    def test_auth_required_triggers_review(self):
        bundle = _make_valid_bundle(evidence=[_make_url_evidence(requires_auth=True)])
        report = self.validator.validate_bundle(bundle)
        auth_gate = report.gate_results[4]
        self.assertFalse(auth_gate.passed)
        self.assertEqual(auth_gate.outcome, "MANUAL_REVIEW")

    def test_non_url_evidence_no_auth_check(self):
        """Non-URL evidence should not trigger auth gate."""
        bundle = _make_valid_bundle()  # github_commit only
        report = self.validator.validate_bundle(bundle)
        auth_gate = report.gate_results[4]
        self.assertTrue(auth_gate.passed)

    def test_mixed_evidence_one_auth(self):
        bundle = _make_valid_bundle(evidence=[
            _make_url_evidence(requires_auth=False),
            _make_url_evidence(requires_auth=True),
        ])
        bundle["evidence"][1]["verification_step"] = "Check internal endpoint"
        report = self.validator.validate_bundle(bundle)
        auth_gate = report.gate_results[4]
        self.assertFalse(auth_gate.passed)


class TestTypeCoverageGate(unittest.TestCase):
    """Gate 6: Type coverage verification."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_single_step_single_evidence_passes(self):
        bundle = _make_valid_bundle()
        report = self.validator.validate_bundle(bundle)
        coverage_gate = report.gate_results[5]
        self.assertTrue(coverage_gate.passed)

    def test_multiple_steps_covered(self):
        bundle = _make_valid_bundle(evidence=[
            {
                "type": "github_commit",
                "label": "Code",
                "verification_step": "Submit code",
                "github_commit": {"repo_url": "https://github.com/t/r",
                                  "commit_hash": "abc1234"}
            },
            _make_url_evidence()
        ])
        report = self.validator.validate_bundle(bundle)
        coverage_gate = report.gate_results[5]
        self.assertTrue(coverage_gate.passed)


class TestVerdictLogic(unittest.TestCase):
    """Verdict computation from gate results."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_all_pass_verdict(self):
        bundle = _make_valid_bundle()
        report = self.validator.validate_bundle(bundle)
        self.assertEqual(report.verdict, "PASS")

    def test_required_fail_gives_fail_verdict(self):
        bundle = _make_valid_bundle(evidence=[_make_code_evidence(correct_hash=False)])
        report = self.validator.validate_bundle(bundle)
        self.assertEqual(report.verdict, "FAIL")

    def test_advisory_trigger_gives_manual_review(self):
        bundle = _make_valid_bundle(evidence=[_make_url_evidence(requires_auth=True)])
        report = self.validator.validate_bundle(bundle)
        self.assertEqual(report.verdict, "MANUAL_REVIEW")

    def test_required_fail_overrides_advisory(self):
        """FAIL takes precedence over MANUAL_REVIEW."""
        ev_code = _make_code_evidence(correct_hash=False)
        ev_url = _make_url_evidence(requires_auth=True)
        bundle = _make_valid_bundle(evidence=[ev_code, ev_url])
        bundle["evidence"][1]["verification_step"] = "Different step"
        report = self.validator.validate_bundle(bundle)
        self.assertEqual(report.verdict, "FAIL")

    def test_strict_mode_promotes_advisory(self):
        bundle = _make_valid_bundle(evidence=[_make_url_evidence(requires_auth=True)])
        report = self.validator.validate_bundle(bundle, strictness="strict")
        self.assertEqual(report.verdict, "FAIL")

    def test_lenient_mode_suppresses_advisory(self):
        bundle = _make_valid_bundle(evidence=[_make_url_evidence(requires_auth=True)])
        report = self.validator.validate_bundle(bundle, strictness="lenient")
        self.assertEqual(report.verdict, "PASS")

    def test_expectation_match_tracked(self):
        bundle = _make_valid_bundle(gate_expectation="PASS")
        report = self.validator.validate_bundle(bundle)
        self.assertTrue(report.expectation_match)

    def test_expectation_mismatch_tracked(self):
        bundle = _make_valid_bundle(
            gate_expectation="FAIL",
            evidence=[_make_url_evidence(requires_auth=False)])
        report = self.validator.validate_bundle(bundle)
        self.assertFalse(report.expectation_match)


class TestExampleBundles(unittest.TestCase):
    """Verify all shipped example bundles produce expected outcomes."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def _load_and_validate(self, filename):
        path = EXAMPLES_DIR / filename
        bundle = load_bundle(str(path))
        return self.validator.validate_bundle(bundle, bundle_file=str(path))

    def test_github_commit_bundle_passes(self):
        report = self._load_and_validate("github_commit_bundle.json")
        self.assertEqual(report.verdict, "PASS")
        self.assertTrue(report.expectation_match)

    def test_url_bundle_manual_review(self):
        report = self._load_and_validate("url_bundle.json")
        self.assertEqual(report.verdict, "MANUAL_REVIEW")
        self.assertTrue(report.expectation_match)

    def test_screenshot_bundle_passes(self):
        report = self._load_and_validate("screenshot_bundle.json")
        self.assertEqual(report.verdict, "PASS")
        self.assertTrue(report.expectation_match)

    def test_code_bundle_fails(self):
        report = self._load_and_validate("code_bundle.json")
        self.assertEqual(report.verdict, "FAIL")
        self.assertTrue(report.expectation_match)

    def test_all_examples_schema_valid(self):
        """All examples should pass schema validation (even the FAIL one)."""
        for name in ["github_commit_bundle.json", "url_bundle.json",
                      "screenshot_bundle.json", "code_bundle.json"]:
            report = self._load_and_validate(name)
            schema_gate = report.gate_results[0]
            self.assertTrue(schema_gate.passed, f"{name} should pass schema")


class TestReportSerialization(unittest.TestCase):
    """Report to_dict and format output."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_report_to_dict_fields(self):
        bundle = _make_valid_bundle()
        report = self.validator.validate_bundle(bundle)
        d = report.to_dict()
        self.assertIn("task_id", d)
        self.assertIn("verdict", d)
        self.assertIn("gates", d)
        self.assertIn("gates_passed", d)
        self.assertIn("gates_total", d)

    def test_report_json_serializable(self):
        bundle = _make_valid_bundle()
        report = self.validator.validate_bundle(bundle)
        # Should not raise
        json.dumps(report.to_dict())

    def test_format_report_contains_verdict(self):
        bundle = _make_valid_bundle()
        report = self.validator.validate_bundle(bundle)
        output = format_report(report)
        self.assertIn("PASS", output)

    def test_format_report_quiet_mode(self):
        bundle = _make_valid_bundle()
        report = self.validator.validate_bundle(bundle)
        full = format_report(report, quiet=False)
        quiet = format_report(report, quiet=True)
        self.assertGreater(len(full), len(quiet))


class TestBatchValidation(unittest.TestCase):
    """Batch validation mode."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_batch_returns_multiple_reports(self):
        b1 = _make_valid_bundle(task_id="t1")
        b2 = _make_valid_bundle(task_id="t2")
        reports = self.validator.validate_batch([
            (b1, "b1.json"), (b2, "b2.json")
        ])
        self.assertEqual(len(reports), 2)
        self.assertEqual(reports[0].task_id, "t1")
        self.assertEqual(reports[1].task_id, "t2")

    def test_batch_mixed_verdicts(self):
        b_pass = _make_valid_bundle(task_id="pass")
        b_fail = _make_valid_bundle(
            task_id="fail",
            evidence=[_make_code_evidence(correct_hash=False)])
        reports = self.validator.validate_batch([
            (b_pass, "pass.json"), (b_fail, "fail.json")
        ])
        self.assertEqual(reports[0].verdict, "PASS")
        self.assertEqual(reports[1].verdict, "FAIL")


class TestCLIIntegration(unittest.TestCase):
    """CLI invocation tests."""

    def _run_cli(self, *args):
        cmd = [sys.executable, str(VALIDATOR_PATH)] + list(args)
        result = subprocess.run(cmd, capture_output=True, text=True)
        return result

    def test_cli_pass_exit_code_0(self):
        result = self._run_cli(
            str(EXAMPLES_DIR / "github_commit_bundle.json"))
        self.assertEqual(result.returncode, 0)

    def test_cli_fail_exit_code_1(self):
        result = self._run_cli(
            str(EXAMPLES_DIR / "code_bundle.json"))
        self.assertEqual(result.returncode, 1)

    def test_cli_manual_review_exit_code_2(self):
        result = self._run_cli(
            str(EXAMPLES_DIR / "url_bundle.json"))
        self.assertEqual(result.returncode, 2)

    def test_cli_json_output(self):
        result = self._run_cli(
            str(EXAMPLES_DIR / "github_commit_bundle.json"), "--json")
        data = json.loads(result.stdout)
        self.assertEqual(data["verdict"], "PASS")

    def test_cli_quiet_mode(self):
        result = self._run_cli(
            str(EXAMPLES_DIR / "github_commit_bundle.json"), "--quiet")
        self.assertIn("PASS", result.stdout)
        # Quiet mode should not show gate details
        self.assertNotIn("schema_valid", result.stdout)

    def test_cli_strict_mode(self):
        result = self._run_cli(
            str(EXAMPLES_DIR / "url_bundle.json"), "--strictness", "strict")
        self.assertEqual(result.returncode, 1)  # MANUAL_REVIEW promoted to FAIL

    def test_cli_lenient_mode(self):
        result = self._run_cli(
            str(EXAMPLES_DIR / "url_bundle.json"), "--strictness", "lenient")
        self.assertEqual(result.returncode, 0)  # Advisory suppressed

    def test_cli_batch_mode(self):
        result = self._run_cli(
            "--batch",
            str(EXAMPLES_DIR / "github_commit_bundle.json"),
            str(EXAMPLES_DIR / "screenshot_bundle.json"))
        self.assertIn("PASS", result.stdout)

    def test_cli_no_args_shows_help(self):
        result = self._run_cli()
        self.assertIn("usage", result.stdout.lower())

    def test_cli_nonexistent_file(self):
        result = self._run_cli("/nonexistent/file.json")
        self.assertEqual(result.returncode, 1)


class TestHashComputation(unittest.TestCase):
    """SHA-256 hash computation utility."""

    def test_compute_sha256_known_value(self):
        # SHA-256 of empty string
        expected = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        self.assertEqual(_compute_sha256(""), expected)

    def test_compute_sha256_hello(self):
        result = _compute_sha256("hello")
        self.assertTrue(result.startswith("sha256:"))
        self.assertEqual(len(result), 7 + 64)  # "sha256:" + 64 hex chars

    def test_hash_deterministic(self):
        h1 = _compute_sha256("test content")
        h2 = _compute_sha256("test content")
        self.assertEqual(h1, h2)

    def test_different_content_different_hash(self):
        h1 = _compute_sha256("content A")
        h2 = _compute_sha256("content B")
        self.assertNotEqual(h1, h2)


class TestEdgeCases(unittest.TestCase):
    """Edge cases and boundary conditions."""

    def setUp(self):
        self.validator = EvidenceValidator()

    def test_unicode_in_label(self):
        bundle = _make_valid_bundle()
        bundle["evidence"][0]["label"] = "Test with unicode: \u2603 \u2764"
        report = self.validator.validate_bundle(bundle)
        schema_gate = report.gate_results[0]
        self.assertTrue(schema_gate.passed)

    def test_very_long_content(self):
        content = "x" * 100000
        ev = _make_code_evidence(content=content, correct_hash=True)
        bundle = _make_valid_bundle(evidence=[ev])
        report = self.validator.validate_bundle(bundle)
        integrity_gate = report.gate_results[2]
        self.assertTrue(integrity_gate.passed)

    def test_multiline_code_content(self):
        content = "def foo():\n    return 42\n\ndef bar():\n    return 0\n"
        ev = _make_code_evidence(content=content, correct_hash=True)
        bundle = _make_valid_bundle(evidence=[ev])
        report = self.validator.validate_bundle(bundle)
        self.assertEqual(report.verdict, "PASS")

    def test_multiple_evidence_types_in_one_bundle(self):
        """Bundle with all 4 evidence types."""
        bundle = _make_valid_bundle(evidence=[
            {
                "type": "github_commit",
                "label": "Commit",
                "verification_step": "Submit code",
                "github_commit": {
                    "repo_url": "https://github.com/t/r",
                    "commit_hash": "abc1234"
                }
            },
            _make_url_evidence(),
            _make_screenshot_evidence(),
            _make_code_evidence(correct_hash=True),
        ])
        # Make verification steps unique
        bundle["evidence"][2]["verification_step"] = "Provide screenshot"
        bundle["evidence"][3]["verification_step"] = "Submit implementation"
        report = self.validator.validate_bundle(bundle)
        schema_gate = report.gate_results[0]
        self.assertTrue(schema_gate.passed)

    def test_github_commit_subobject_not_dict(self):
        bundle = _make_valid_bundle(evidence=[{
            "type": "github_commit", "label": "test",
            "verification_step": "step",
            "github_commit": "not a dict"
        }])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_line_range_boolean_values(self):
        ev = _make_code_evidence()
        ev["code"]["line_range"] = {"start": True, "end": False}
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_line_range_unknown_field(self):
        ev = _make_code_evidence()
        ev["code"]["line_range"] = {"start": 1, "end": 10, "step": 2}
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)

    def test_dimensions_unknown_field(self):
        ev = _make_screenshot_evidence()
        ev["screenshot"]["dimensions"] = {
            "width": 1920, "height": 1080, "depth": 24
        }
        bundle = _make_valid_bundle(evidence=[ev])
        passed, _ = _validate_schema(bundle)
        self.assertFalse(passed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
