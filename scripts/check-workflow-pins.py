#!/usr/bin/env python3
"""Validate action revisions and immutable third-party CI image references."""

from __future__ import annotations

import pathlib
import re
import sys


ROOT = pathlib.Path(__file__).resolve().parent.parent
ACTION_ROOTS = (".github", ".gitea", ".forgejo")
IMAGE_ROOTS = (*ACTION_ROOTS, ".gitlab-ci.yml", "Jenkinsfile")
IMAGE_DIGEST = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
ACTION_SHA = re.compile(r"@[0-9a-fA-F]{40}$")
IMAGE_EXEMPTION = re.compile(
    r"(?:casjaysdev/[a-z0-9._-]+(?::latest)?|python:slim|node:slim|debian:stable-slim)"
)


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
    except OSError as error:
        print(f"Workflow pin policy failed: {error}", file=sys.stderr)
        return 1
    for path, number, reference in references:
        if IMAGE_EXEMPTION.fullmatch(reference):
            continue
        if not IMAGE_DIGEST.search(reference):
            failures.append(f"{path.relative_to(ROOT)}:{number}: image is not provably digest-pinned: {reference}")
    if failures:
        print("Workflow pin policy failed:", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("Workflow pin policy passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
