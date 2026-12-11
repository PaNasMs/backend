import runpy
import tempfile
import unittest
from pathlib import Path


check = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/check-runtime-payload.py'))['check']


class RuntimePayloadTest(unittest.TestCase):
    def test_extracted_payload_rejects_stale_runtime(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'DEBIAN').mkdir()
            control = root / 'DEBIAN/control'
            control.write_text('Package: example\nDepends: libc6, systemd\n')
            (root / 'admin').write_bytes(b'#!/bin/sh\nexec /usr/lib/example/admin "$@"\n')
            self.assertEqual(check(root), [])
            (root / 'admin').write_bytes(b'#!/usr/bin/env python3\n')
            (root / 'obsolete.py').touch()
            control.write_text('Package: example\nDepends: libc6,\n python3-dbus\n')
            self.assertEqual(check(root), ['admin', 'obsolete.py', 'DEBIAN/control declares a Python dependency'])
