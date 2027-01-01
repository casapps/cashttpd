from __future__ import annotations

import importlib.util
import pathlib
import re
import unittest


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
    def test_exempt_images_match_only_the_declared_forms(self):
        for reference in (
            "casjaysdev/rust", "casjaysdev/rust:latest", "python:slim",
            "node:slim", "debian:stable-slim",
        ):
            with self.subTest(reference=reference):
                self.assertTrue(check_workflow_pins.IMAGE_EXEMPTION.fullmatch(reference))
        for reference in ("python:latest", "casjaysdev/rust:stable", "redis"):
            with self.subTest(reference=reference):
                self.assertFalse(check_workflow_pins.IMAGE_EXEMPTION.fullmatch(reference))

    def test_digest_references_are_pinned_and_dynamic_refs_are_rejected(self):
        pinned = "redis@sha256:" + "a" * 64
        self.assertTrue(check_workflow_pins.IMAGE_DIGEST.search(pinned))
        self.assertFalse(check_workflow_pins.IMAGE_DIGEST.search("${IMAGE}"))

    def test_image_roots_exclude_dockerfiles_and_compose(self):
        self.assertEqual(check_workflow_pins.IMAGE_ROOTS,
                         (".github", ".gitea", ".forgejo", ".gitlab-ci.yml", "Jenkinsfile"))


class MakefilePolicyTests(unittest.TestCase):
    def test_local_targets_keep_lint_in_the_test_gate(self):
        source = (ROOT / "Makefile").read_text()
        phony = next(line for line in source.splitlines() if line.startswith(".PHONY:"))
        self.assertEqual(
            phony.split()[1:],
            ["build", "test", "lint", "release", "docker", "clean", "help"],
        )
        self.assertIn("test: lint", source)
        self.assertIn("cargo fmt --check && cargo clippy -- -D warnings", source)
        self.assertIn("--target $(TARGET)", source)
        self.assertIn('"$(CARGO_TARGET):/app/target"', source)
        self.assertIn("CARGO_TARGET_DIR=/app/target", source)

    def test_ci_workflows_do_not_call_make_targets(self):
        paths = [
            path
            for provider in (".github", ".gitea", ".forgejo")
            for path in (ROOT / provider / "workflows").glob("*.yml")
        ] + [ROOT / ".gitlab-ci.yml", ROOT / "Jenkinsfile"]
        for path in paths:
            source = path.read_text()
            with self.subTest(path=path):
                self.assertIsNone(
                    re.search(r"\bmake\s+(?:build|test|lint|release|docker|clean|help)\b", source)
                )


class ContainerHealthcheckTests(unittest.TestCase):
    def test_runtime_healthchecks_accept_client_errors_but_reject_server_errors(self):
        expected = (
            "import http.client; c=http.client.HTTPConnection('127.0.0.1',8080,timeout=2); "
            "c.request('GET','/'); r=c.getresponse(); raise SystemExit(r.status >= 500)"
        )
        for name in ("Dockerfile", "Dockerfile.dev"):
            source = (ROOT / "docker" / name).read_text()
            with self.subTest(name=name):
                self.assertIn(expected, source)


class ContainerWorkspaceOwnershipTests(unittest.TestCase):
    def test_action_workflows_clean_uploaded_staging_directories(self):
        for provider in (".github", ".gitea", ".forgejo"):
            for workflow in ("ci.yml", "release.yml"):
                path = ROOT / provider / "workflows" / workflow
                with self.subTest(path=path):
                    source = path.read_text()
                    self.assertIn("if: always()", source)
                    self.assertIn("rm -r -- binaries", source)

    def test_gitlab_release_jobs_restore_or_remove_workspace_outputs(self):
        source = (ROOT / ".gitlab-ci.yml").read_text()
        build_job = source.split("release-build:", 1)[1].split("release-sbom:", 1)[0]
        sbom_job = source.split("release-sbom:", 1)[1].split(".publish-image:", 1)[0]
        self.assertIn("trap restore_workspace_ownership EXIT", build_job)
        self.assertIn('chown -R "$workspace_owner" -- binaries', build_job)
        self.assertIn("trap restore_workspace_files EXIT", sbom_job)
        self.assertIn('chown -R "$workspace_owner" -- binaries', sbom_job)
        self.assertIn("rm -- bom.cdx.json", sbom_job)

    def test_jenkins_release_stages_restore_workspace_ownership(self):
        source = (ROOT / "Jenkinsfile").read_text()
        self.assertIn("post {\n                                    always {", source)
        self.assertIn('chown "$workspace_owner" -- binaries', source)
        self.assertIn('chown -R "$workspace_owner" -- binaries', source)
        self.assertIn("rm -- bom.cdx.json", source)


class LicenseExecutionEnvironmentTests(unittest.TestCase):
    def test_non_root_license_checks_use_a_writable_home(self):
        for provider in (".github", ".gitea", ".forgejo"):
            path = ROOT / provider / "workflows" / "ci.yml"
            source = path.read_text()
            license_job = source.split("license-compliance:", 1)[1].split("\n  build:", 1)[0]
            with self.subTest(path=path):
                self.assertIn('--user "$(id -u):$(id -g)"', license_job)
                self.assertIn("HOME=/tmp", license_job)
                self.assertIn("CARGO_HOME=/tmp/cargo", license_job)

        source = (ROOT / ".gitlab-ci.yml").read_text()
        license_job = source.split("license-compliance:", 1)[1].split("\nbuild:", 1)[0]
        self.assertIn('--user "$(id -u):$(id -g)"', license_job)
        self.assertIn("HOME=/tmp", license_job)
        self.assertIn("CARGO_HOME=/tmp/cargo", license_job)

        source = (ROOT / "Jenkinsfile").read_text()
        license_stage = source.split("stage('License Compliance')", 1)[1].split("stage('Security')", 1)[0]
        self.assertIn("export HOME=/tmp CARGO_HOME=/tmp/cargo", license_stage)


class TestConcurrencyPolicyTests(unittest.TestCase):
    def test_ci_runs_environment_mutating_rust_tests_serially(self):
        for provider in (".github", ".gitea", ".forgejo"):
            path = ROOT / provider / "workflows" / "ci.yml"
            with self.subTest(path=path):
                self.assertIn("RUST_TEST_THREADS=1 cargo test --workspace --all-features", path.read_text())

        self.assertIn(
            "RUST_TEST_THREADS=1 cargo test --workspace --all-features",
            (ROOT / ".gitlab-ci.yml").read_text(),
        )
        self.assertIn(
            "sh 'RUST_TEST_THREADS=1 cargo test --workspace --all-features'",
            (ROOT / "Jenkinsfile").read_text(),
        )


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
