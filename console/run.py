#!/usr/bin/env python3
"""The console entry point: one import path, no packaging step.

`console/` is not installed -- the repository has one Python package that is
(`operator/`) and the console is a page served by a process, not a library.
So the two paths it needs are put on sys.path here and nowhere else, and
`make console` is this file.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "operator"))
sys.path.insert(0, HERE)

from umbra_console import server  # noqa: E402

if __name__ == "__main__":
    sys.exit(server.main())
