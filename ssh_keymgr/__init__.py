"""ssh-keymgr: Generate, audit, probe, and zero-downtime upgrade SSH keys and CAs."""

from __future__ import annotations

from pathlib import Path

__version__ = "0.1.0"


def get_freeipa_plugin_dir() -> Path:
    """Return path to the bundled freeipa-plugin directory (wheel or checkout)."""
    pkg_data = Path(__file__).resolve().parent / "_data" / "freeipa-plugin"
    if pkg_data.is_dir():
        return pkg_data
    checkout = Path(__file__).resolve().parent.parent / "freeipa-plugin"
    if checkout.is_dir():
        return checkout
    raise FileNotFoundError("freeipa-plugin directory not found in package or checkout.")
