from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[1]

CHECKER_PATH = ROOT / "scripts" / "check-workflow-pins.py"
CHECKER_SPEC = importlib.util.spec_from_file_location("check_workflow_pins", CHECKER_PATH)
assert CHECKER_SPEC and CHECKER_SPEC.loader
check_workflow_pins = importlib.util.module_from_spec(CHECKER_SPEC)
CHECKER_SPEC.loader.exec_module(check_workflow_pins)


NORMALIZER_PATH = ROOT / "scripts" / "normalize-license.py"
NORMALIZER_SPEC = importlib.util.spec_from_file_location("normalize_license", NORMALIZER_PATH)
assert NORMALIZER_SPEC and NORMALIZER_SPEC.loader
NORMALIZER = importlib.util.module_from_spec(NORMALIZER_SPEC)
NORMALIZER_SPEC.loader.exec_module(NORMALIZER)


class WorkflowPolicyTests(unittest.TestCase):
    @mock.patch.object(check_workflow_pins.subprocess, "run")
    def test_compose_skips_alias_of_built_image_and_keeps_external_image(self, run):
        run.return_value = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=(
                '{"services": {'
                '"builder": {"build": {}, "image": "local/app:test"},'
                '"alias": {"image": "local/app:test"},'
                '"external": {"image": "redis@sha256:' + "a" * 64 + '"}'
                '}}'
            ),
            stderr="",
        )

        refs = check_workflow_pins.compose_image_refs(ROOT / "docker-compose.yml")

        self.assertEqual([item[2] for item in refs], ["redis@sha256:" + "a" * 64])

    def test_compose_normalization_failure_is_an_error(self):
        with mock.patch.object(
            check_workflow_pins.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 1, "", "invalid compose"),
        ):
            with self.assertRaisesRegex(ValueError, "Cannot normalize Compose file"):
                check_workflow_pins.compose_image_refs(ROOT / "docker-compose.yml")


class LicenseNormalizationTests(unittest.TestCase):
    def test_normalizes_crlf_cr_trailing_whitespace_and_trailing_blank_lines(self):
        self.assertEqual(
            NORMALIZER.normalize_license("alpha  \r\nbeta\t\rcharlie \n \t\r\n"),
            "alpha\nbeta\ncharlie\n",
        )

    def test_empty_input_has_one_trailing_newline(self):
        self.assertEqual(NORMALIZER.normalize_license(""), "\n")


if __name__ == "__main__":
    unittest.main()
