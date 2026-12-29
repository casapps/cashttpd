#!/usr/bin/env python3
"""Normalize generated license attribution text before comparison."""

from __future__ import annotations

import sys


def normalize_license(text: str) -> str:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    normalized = [line.rstrip() for line in lines]
    return "\n".join(normalized) + "\n"


if __name__ == "__main__":
    sys.stdout.write(normalize_license(sys.stdin.read()))
