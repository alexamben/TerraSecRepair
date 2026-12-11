# -*- coding: utf-8 -*-
"""Regression tests for the patch validator's suppression guard and
parse-based resource preservation (review 2, comment 1), and for the
static gate + CLI/gate verdicts shared by every entry point (review 3:
the same four validation tests must hold in the playground, the CLI
auditor and the CI merge gate).

Run: python -m unittest tests.test_validator -v
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from iac_lib.validate import (has_suppression, resource_addresses,
                              resources_preserved, static_rejection)

ORIGINAL = '''
resource "aws_s3_bucket" "data" {
  bucket = "docs"
}
resource "aws_s3_bucket_public_access_block" "data" {
  bucket = aws_s3_bucket.data.id
}
'''

VALID_PATCH = '''
resource "aws_s3_bucket" "data" {
  bucket = "docs"
}
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
'''

SKIP_PATCH = VALID_PATCH + '''
# checkov:skip=CKV_AWS_18:not needed
'''

COMMENTED_OUT_PATCH = '''
resource "aws_s3_bucket" "data" {
  bucket = "docs"
}
# resource "aws_s3_bucket_public_access_block" "data" {
#   bucket = aws_s3_bucket.data.id
#   block_public_acls = true
# }
'''


class TestSuppressionGuard(unittest.TestCase):
    def test_skip_comment_detected(self):
        self.assertTrue(has_suppression(SKIP_PATCH))

    def test_trivy_ignore_detected(self):
        self.assertTrue(has_suppression("# trivy:ignore:CKV_AWS_20"))

    def test_clean_patch_not_flagged(self):
        self.assertFalse(has_suppression(VALID_PATCH))


class TestParseBasedPreservation(unittest.TestCase):
    def test_valid_patch_preserves_all(self):
        self.assertTrue(resources_preserved(ORIGINAL, VALID_PATCH))

    def test_commented_out_resource_is_not_preserved(self):
        # the regex-based check credited the commented declaration; the
        # parse tree does not, so commenting a resource out fails preservation
        self.assertFalse(resources_preserved(ORIGINAL, COMMENTED_OUT_PATCH))

    def test_resource_addresses_from_parse_tree(self):
        self.assertEqual(resource_addresses(ORIGINAL),
                         {("aws_s3_bucket", "data"),
                          ("aws_s3_bucket_public_access_block", "data")})

    def test_commented_declaration_not_in_parse_tree(self):
        self.assertEqual(resource_addresses(COMMENTED_OUT_PATCH),
                         {("aws_s3_bucket", "data")})

    def test_unparseable_patch_yields_no_addresses(self):
        self.assertEqual(resource_addresses("this is not hcl {{{"), set())


DELETING_PATCH = '''
resource "aws_s3_bucket" "data" {
  bucket = "docs"
}
'''

UNPARSEABLE_PATCH = '''
resource "aws_s3_bucket" "data" {
  bucket = "docs"
resource "aws_s3_bucket_public_access_block" "data" {
'''

GOOD_ORIGINAL_FAILING = {("aws_s3_bucket", "data"),
                         ("aws_s3_bucket_public_access_block", "data")}


class TestStaticGate(unittest.TestCase):
    """The pre-scan gate every entry point applies before the re-scan."""

    def test_valid_patch_passes(self):
        self.assertIsNone(static_rejection(ORIGINAL, VALID_PATCH))

    def test_deleting_patch_rejected(self):
        # the gate verdict the reviewer demonstrated: a patch that removes
        # the finding by deleting the resource must be rejected, because
        # the bare re-scan would otherwise clear it
        self.assertEqual(static_rejection(ORIGINAL, DELETING_PATCH), "preserve")

    def test_unparseable_patch_rejected(self):
        self.assertEqual(static_rejection(ORIGINAL, UNPARSEABLE_PATCH), "parse")

    def test_suppressing_patch_rejected(self):
        self.assertEqual(static_rejection(ORIGINAL, SKIP_PATCH), "suppression")

    def test_empty_patch_rejected(self):
        self.assertEqual(static_rejection(ORIGINAL, "   "), "empty")


class TestCliVerdict(unittest.TestCase):
    """demo_audit.validation_verdict: the four tests over scan outcomes."""

    def setUp(self):
        import demo_audit
        self.verdict = demo_audit.validation_verdict

    def test_good_patch_is_valid(self):
        elim, new, rate, valid = self.verdict(
            {"CKV_AWS_19"}, set(), True, True, False)
        self.assertTrue(valid)
        self.assertEqual(rate, 1.0)

    def test_deleting_patch_is_not_valid(self):
        # deleting the resource "clears" the scan but fails preservation
        elim, new, rate, valid = self.verdict(
            {"CKV_AWS_19"}, set(), True, False, False)
        self.assertFalse(valid)

    def test_unparseable_patch_is_not_valid(self):
        elim, new, rate, valid = self.verdict(
            {"CKV_AWS_19"}, set(), False, True, False)
        self.assertFalse(valid)

    def test_suppressing_patch_is_not_valid(self):
        elim, new, rate, valid = self.verdict(
            {"CKV_AWS_19"}, set(), True, True, True)
        self.assertFalse(valid)

    def test_partial_fix_is_not_valid(self):
        elim, new, rate, valid = self.verdict(
            {"CKV_AWS_19", "CKV_AWS_20"}, {"CKV_AWS_20"}, True, True, False)
        self.assertFalse(valid)
        self.assertEqual(rate, 0.5)


class TestGateVerdict(unittest.TestCase):
    """ci_audit: a rejected patch cannot clear the merge gate."""

    def setUp(self):
        import ci_audit
        self.persisted = ci_audit.persisted_targets

    def test_rejected_patch_persists_everything(self):
        # suppression / parse / preservation rejection => no re-scan runs,
        # so every candidate finding must count as persisting
        self.assertEqual(
            self.persisted(GOOD_ORIGINAL_FAILING, "", None),
            GOOD_ORIGINAL_FAILING)

    def test_scanned_patch_persists_intersection(self):
        self.assertEqual(
            self.persisted({"CKV_AWS_19", "CKV_AWS_20"}, VALID_PATCH,
                           {"CKV_AWS_19"}),
            {"CKV_AWS_19"})


class TestCliValidationReport(unittest.TestCase):
    """demo_audit.validation_report: the report block audit_one prints
    (review 4). Guards the regression where a local recomputation of the
    verdict overrode validation_verdict() and dropped the suppression flag,
    making a checkov:skip-only patch print 'rejected' and 'VALID FIX'
    at the same time.
    """

    SUPPRESSION_ONLY = VALID_PATCH + "\n# checkov:skip=CKV_AWS_18:not needed\n"

    def run_report(self, patch):
        import demo_audit
        return demo_audit.validation_report(
            ORIGINAL, patch, {"CKV_AWS_19", "CKV_AWS_20"}, "regression")

    def test_suppression_only_patch_is_rejected_and_invalid(self):
        lines, valid = self.run_report(self.SUPPRESSION_ONLY)
        self.assertFalse(valid)
        self.assertTrue(any("rejected" in line for line in lines))

    def test_deleting_patch_is_rejected_and_invalid(self):
        lines, valid = self.run_report(DELETING_PATCH)
        self.assertFalse(valid)
        self.assertTrue(any("rejected" in line for line in lines))

    def test_unparseable_patch_is_rejected_and_invalid(self):
        lines, valid = self.run_report(UNPARSEABLE_PATCH)
        self.assertFalse(valid)

    def test_good_patch_is_valid(self):
        # the fixture cannot eliminate every real-world checkov finding,
        # so the re-scan is mocked to a clean pass; the static-gate +
        # verdict integration under real scans is covered by the three
        # tests above and by TestCliVerdict
        import demo_audit
        real_scan = demo_audit.scan_batch
        demo_audit.scan_batch = (
            lambda files, workers=1: {k: {"findings": {}, "scan_error": None}
                                      for k in files})
        try:
            lines, valid = self.run_report(VALID_PATCH)
        finally:
            demo_audit.scan_batch = real_scan
        self.assertTrue(valid)
        self.assertTrue(any("VALID FIX" in line for line in lines))
        self.assertFalse(any("rejected" in line for line in lines))


if __name__ == "__main__":
    unittest.main()
