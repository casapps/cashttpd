#!/usr/bin/env python3
"""Validate action revisions and immutable container image references."""

from __future__ import annotations

import pathlib
import json
import os
import re
import subprocess
import sys


ROOT = pathlib.Path(__file__).resolve().parent.parent
ACTION_ROOTS = (".github", ".gitea", ".forgejo")
IMAGE_ROOTS = (*ACTION_ROOTS, "docker", ".gitlab-ci.yml", "Jenkinsfile")
IMAGE_DIGEST = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
ACTION_SHA = re.compile(r"@[0-9a-fA-F]{40}$")
ALLOWED_TOOLCHAIN = "casjaysdev/rust:latest"


def project_compose_environment() -> dict[str, str]:
    environment = os.environ.copy()
    idea = ROOT / "IDEA.md"
    if idea.is_file():
        for key in ("project_name", "project_org", "internal_name", "internal_org"):
            match = re.search(rf"(?m)^{key}:[ \t]*([^\s]+)[ \t]*$", idea.read_text())
            if match:
                environment.setdefault(key.upper(), match.group(1))
    return environment


def existing_files(paths: tuple[str, ...]) -> list[pathlib.Path]:
    files: set[pathlib.Path] = set()
    for item in paths:
        path = ROOT / item
        if path.is_file():
            files.add(path)
        elif path.is_dir():
            files.update(candidate for candidate in path.rglob("*") if candidate.is_file())
    return sorted(files)


def action_and_docker_action_refs() -> tuple[list[tuple[pathlib.Path, int, str]], list[tuple[pathlib.Path, int, str]]]:
    actions: list[tuple[pathlib.Path, int, str]] = []
    images: list[tuple[pathlib.Path, int, str]] = []
    for path in existing_files(ACTION_ROOTS):
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            match = re.match(r"^\s*uses:\s*([^\s#]+)", line)
            if not match:
                continue
            reference = match.group(1).strip("'\"")
            if reference.startswith("docker://"):
                images.append((path, number, reference.removeprefix("docker://")))
            elif "@" not in reference or not ACTION_SHA.search(reference):
                actions.append((path, number, reference))
    return actions, images


def compose_image_refs(path: pathlib.Path) -> list[tuple[pathlib.Path, int, str]]:
    result = subprocess.run(
        ["docker", "compose", "--file", str(path), "config", "--format", "json"],
        capture_output=True,
        text=True,
        check=False,
        env=project_compose_environment(),
    )
    if result.returncode != 0:
        raise ValueError(f"Cannot normalize Compose file {path}: {result.stderr.strip()}")
    config = json.loads(result.stdout)
    services = config.get("services", {}).values()
    built_images = {
        service["image"]
        for service in services
        if "build" in service and service.get("image")
    }
    refs: list[tuple[pathlib.Path, int, str]] = []
    for service in config.get("services", {}).values():
        image = service.get("image")
        if "build" not in service and image and image not in built_images:
            refs.append((path, 1, image))
    return refs


def gitlab_service_refs(path: pathlib.Path) -> list[tuple[pathlib.Path, int, str]]:
    refs: list[tuple[pathlib.Path, int, str]] = []
    service_indent: int | None = None
    for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()
        if re.match(r"^services:\s*(?:#.*)?$", stripped):
            service_indent = indent
            continue
        if service_indent is None:
            continue
        if stripped and indent <= service_indent:
            service_indent = None
            continue
        match = re.match(r"^\s*-\s+(?:name:\s*)?([^\s,#]+)\s*$", line)
        if match:
            refs.append((path, number, match.group(1).strip("'\"")))
    return refs


def dockerfile_refs(path: pathlib.Path) -> list[tuple[pathlib.Path, int, str]]:
    refs: list[tuple[pathlib.Path, int, str]] = []
    stages: set[str] = set()
    for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if not re.match(r"(?i)^\s*FROM\s", line):
            continue
        parts = [part.strip("'\"") for part in line.split()[1:] if not part.startswith("--")]
        if not parts:
            continue
        image = parts[0]
        if image.lower() != "scratch" and image.lower() not in stages:
            refs.append((path, number, image))
        lowered = [part.lower() for part in parts]
        if "as" in lowered:
            index = lowered.index("as")
            if index + 1 < len(parts):
                stages.add(parts[index + 1].lower())
    return refs


def jenkins_refs(path: pathlib.Path) -> list[tuple[pathlib.Path, int, str]]:
    lines = path.read_text(errors="replace").splitlines()
    variables: dict[str, str] = {}
    refs: list[tuple[pathlib.Path, int, str]] = []
    for line in lines:
        match = re.match(r"^\s*([A-Z][A-Z0-9_]*)\s*=\s*['\"]([^'\"]+)['\"]", line)
        if match:
            variables[match.group(1)] = match.group(2)
    for number, line in enumerate(lines, 1):
        for match in re.finditer(r"docker\.image\(\s*['\"]([^'\"]+)", line):
            refs.append((path, number, match.group(1)))
        for match in re.finditer(r"\bdocker\s*\{\s*image\s+['\"]([^'\"]+)", line):
            image = match.group(1)
            image = re.sub(r"\$\{?(?:env\.)?([A-Z][A-Z0-9_]*)\}?", lambda found: variables.get(found.group(1), found.group(0)), image)
            refs.append((path, number, image))
    return refs


def image_refs() -> list[tuple[pathlib.Path, int, str]]:
    refs: list[tuple[pathlib.Path, int, str]] = []
    _, docker_actions = action_and_docker_action_refs()
    refs.extend(docker_actions)
    gitlab = ROOT / ".gitlab-ci.yml"
    if gitlab.exists():
        refs.extend(gitlab_service_refs(gitlab))
    for path in existing_files(IMAGE_ROOTS):
        if re.fullmatch(r"(?:docker-)?compose(?:[-.][^/]+)?\.ya?ml", path.name):
            refs.extend(compose_image_refs(path))
            continue
        if path.name.startswith("Dockerfile"):
            refs.extend(dockerfile_refs(path))
            continue
        if path.name == "Jenkinsfile":
            refs.extend(jenkins_refs(path))
            continue
        for number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            match = re.match(r"^\s*image:\s*([^\s,#]+)", line)
            if match:
                refs.append((path, number, match.group(1).strip("'\"")))
    return refs


def main() -> int:
    failures: list[str] = []
    actions, _ = action_and_docker_action_refs()
    for path, number, reference in actions:
        failures.append(f"{path.relative_to(ROOT)}:{number}: action is not pinned to a 40-character SHA: {reference}")
    try:
        references = image_refs()
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Workflow pin policy failed: {error}", file=sys.stderr)
        return 1
    for path, number, reference in references:
        if reference == ALLOWED_TOOLCHAIN:
            continue
        if "$" in reference or "${" in reference or not IMAGE_DIGEST.search(reference):
            failures.append(f"{path.relative_to(ROOT)}:{number}: image is not provably digest-pinned: {reference}")
    if failures:
        print("Workflow pin policy failed:", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("Workflow pin policy passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
