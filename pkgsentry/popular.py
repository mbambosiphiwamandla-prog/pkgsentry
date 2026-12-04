"""Popular package names used as the reference set for typosquat detection.

The lists are small, hand-picked and bundled so the tool works fully offline.
They are a sample of widely used packages, not a complete registry snapshot.
"""
import os

_DIR = os.path.join(os.path.dirname(__file__), "data")


def _load(name):
    path = os.path.join(_DIR, name)
    with open(path, encoding="utf-8") as fh:
        return {line.strip().lower() for line in fh if line.strip() and not line.startswith("#")}


def popular(ecosystem):
    return _load("popular_pypi.txt" if ecosystem == "pypi" else "popular_npm.txt")
