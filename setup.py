"""Assemble the freeipa-plugin tree into the wheel as package data.

In a source checkout, freeipa-plugin/ lives next to ssh_keymgr/; in an installed
wheel, it is bundled under ssh_keymgr/_data/freeipa-plugin/ and resolved via
ssh_keymgr.get_freeipa_plugin_dir().
"""

import os
import shutil

from setuptools import setup
from setuptools.command.build_py import build_py

ROOT = os.path.dirname(os.path.abspath(__file__))

_DATA = (
    ("freeipa-plugin", "freeipa-plugin"),
)
_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store")


class build_py(build_py):
    def run(self):
        super().run()
        dest = os.path.join(self.build_lib, "ssh_keymgr", "_data")
        for src, rel in _DATA:
            s, d = os.path.join(ROOT, src), os.path.join(dest, rel)
            if os.path.isdir(s):
                if os.path.exists(d):
                    shutil.rmtree(d)
                shutil.copytree(s, d, ignore=_IGNORE)
            else:
                os.makedirs(os.path.dirname(d), exist_ok=True)
                shutil.copy2(s, d)


setup(cmdclass={"build_py": build_py})
