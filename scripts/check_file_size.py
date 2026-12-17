#!/usr/bin/env python3
"""Refuse staged files that are too large or are model weights (ADR-0069 (d)).

Lefthook runs it on every commit with the staged file names:
`python3 -I scripts/check_file_size.py FILE...`. Weights never belong in git: they are pinned in
sandbox-images/model-pins.toml and cached outside the repository. Exit codes: 0 fine, 1 refused.
"""

import sys
from pathlib import Path

MAX_FILE_BYTES = 5 * 1024 * 1024
# Model weight formats, refused at any size.
WEIGHT_SUFFIXES = (".gguf", ".safetensors", ".bin", ".pt", ".pth", ".onnx", ".ckpt")
# Repository paths that may exceed MAX_FILE_BYTES. Add a path only with a reason in the commit.
ALLOWED_LARGE_FILES = frozenset()


def problem_with(path, size):
    """Return why a staged file is refused, or None when it is fine."""
    if Path(path).suffix.lower() in WEIGHT_SUFFIXES:
        return f"{path}: model weights never go in git; pin them in sandbox-images/model-pins.toml"
    if size > MAX_FILE_BYTES and path not in ALLOWED_LARGE_FILES:
        return (
            f"{path}: {size} bytes is over the {MAX_FILE_BYTES}-byte limit; keep it out of git or add it to "
            "ALLOWED_LARGE_FILES in scripts/check_file_size.py with a reason"
        )
    return None


def check(paths):
    """Return the list of problems for the given paths (missing paths are deletions and pass)."""
    problems = []
    for path in paths:
        file = Path(path)
        if not file.is_file():
            continue
        problem = problem_with(path, file.stat().st_size)
        if problem:
            problems.append(problem)
    return problems


def main(argv=None):
    """Print every problem and return the exit code."""
    problems = check(sys.argv[1:] if argv is None else argv)
    for problem in problems:
        print(f"check_file_size: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
