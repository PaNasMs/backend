#!/usr/bin/env python3
"""Check the staged Debian runtime, including extensionless executables."""
import re
import sys
from pathlib import Path


def check(stage):
    errors = []
    for path in sorted(stage.rglob('*')):
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(stage)
        if path.suffix in ('.py', '.pyc', '.pyo') or '__pycache__' in relative.parts:
            errors.append(str(relative))
            continue
        with path.open('rb') as stream:
            first = stream.readline(256)
        if first.startswith(b'#!') and re.search(rb'\bpython(?:[23](?:\.\d+)*)?\b', first):
            errors.append(str(relative))
    control = (stage / 'DEBIAN/control').read_text()
    depends = re.search(r'^Depends:\s*(.*(?:\n[ \t].*)*)', control, re.M)
    if depends and re.search(r'\bpython(?:3)?(?:-|\b)', depends[1]):
        errors.append('DEBIAN/control declares a Python dependency')
    return errors


if __name__ == '__main__':
    findings = check(Path(sys.argv[1]))
    if findings:
        sys.exit('Python runtime found in package:\n' + '\n'.join(findings))
