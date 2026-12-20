#
# FreeIPA Client Plugin: Per-user SSH Resource convenience overrides
#
# Allows passing a local `.pub` / `-cert.pub` file path OR a `pkcs11:<selector>`
# token selector (with `--pkcs11provider`) to `--activepubkey`, `--pubkey`, and
# `--cert` on the CLI, reading public key material client-side before sending
# to the IPA server.
#
# Drop into: /usr/lib/python3.*/site-packages/ipaclient/plugins/usersshresource.py
#

import re
import subprocess
from pathlib import Path
from typing import Optional, Tuple

from ipaclient.frontend import MethodOverride
from ipalib.plugable import Registry

register = Registry()


def _maybe_read_pubkey_file(value: Optional[str]) -> Optional[str]:
    """If value points to an existing local .pub file, read its contents."""
    if not value:
        return value
    candidate = Path(value).expanduser()
    if candidate.is_file():
        return candidate.read_text(encoding="utf-8").strip()
    return value


def _extract_pkcs11_pubkey(provider: str, selector: str) -> Tuple[str, str]:
    """Extract (pubkey_line, pkcs11_uri) from a local PKCS#11 token via `ssh-keygen -D`."""
    proc = subprocess.run(
        ["ssh-keygen", "-D", str(Path(provider).expanduser().resolve())],
        universal_newlines=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise ValueError(f"Failed to read PKCS#11 provider '{provider}': {detail}")

    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        raise ValueError(f"No SSH public keys found on PKCS#11 provider '{provider}'.")

    chosen: Optional[str] = None
    if selector.isdigit():
        idx = int(selector)
        if 1 <= idx <= len(lines):
            chosen = lines[idx - 1]
        else:
            raise ValueError(f"PKCS#11 key index {idx} out of range (1..{len(lines)}).")
    elif selector:
        needle = selector.lower()
        matches = [ln for ln in lines if needle in ln.lower()]
        if len(matches) == 1:
            chosen = matches[0]
        elif not matches:
            raise ValueError(f"No PKCS#11 key matched '{selector}' on '{provider}'.")
        else:
            raise ValueError(f"Multiple PKCS#11 keys matched '{selector}'; pass a 1-based index.")
    elif len(lines) == 1:
        chosen = lines[0]
    else:
        raise ValueError(f"Multiple PKCS#11 keys found ({len(lines)}); specify pkcs11:<index|label>.")

    m_uri = re.search(r"(pkcs11:\S+)", chosen)
    return chosen, (m_uri.group(1) if m_uri else "")


def _resolve_key_input(value: Optional[str], options: dict) -> Optional[str]:
    """Resolve raw key text, local .pub file path, or pkcs11:<selector>."""
    if not value:
        return value
    if value.startswith("pkcs11:"):
        provider = options.get("ipasshkeypkcs11provider")
        if not provider:
            raise ValueError("--pkcs11provider is required when using a pkcs11: selector.")
        selector = value[len("pkcs11:") :]
        pubkey, uri = _extract_pkcs11_pubkey(provider, selector)
        if uri and not options.get("ipasshkeypkcs11uri"):
            options["ipasshkeypkcs11uri"] = uri
        if "ipasshkeystorage" not in options:
            options["ipasshkeystorage"] = "pkcs11"
        return pubkey
    return _maybe_read_pubkey_file(value)


@register(override=True, no_fail=True)
class usersshresource_add(MethodOverride):
    def forward(self, *keys, **options):
        if "ipasshresourceactivepubkey" in options:
            options["ipasshresourceactivepubkey"] = _maybe_read_pubkey_file(
                options["ipasshresourceactivepubkey"]
            )
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class usersshresource_mod(MethodOverride):
    def forward(self, *keys, **options):
        for attr in ("ipasshresourceactivepubkey", "ipasshresourcependingpubkey"):
            if attr in options:
                options[attr] = _maybe_read_pubkey_file(options[attr])
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class usersshresource_rotate(MethodOverride):
    def forward(self, *keys, **options):
        if "pubkey" in options:
            options["pubkey"] = _maybe_read_pubkey_file(options["pubkey"])
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class usersshkey_add(MethodOverride):
    def forward(self, *keys, **options):
        if "ipasshkeyactivepubkey" in options:
            options["ipasshkeyactivepubkey"] = _resolve_key_input(
                options["ipasshkeyactivepubkey"], options
            )
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class usersshkey_mod(MethodOverride):
    def forward(self, *keys, **options):
        for attr in ("ipasshkeyactivepubkey", "ipasshkeypendingpubkey"):
            if attr in options:
                options[attr] = _resolve_key_input(options[attr], options)
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class usersshkey_rotate(MethodOverride):
    def forward(self, *keys, **options):
        if "pubkey" in options:
            options["pubkey"] = _resolve_key_input(options["pubkey"], options)
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class usersshkey_setcert(MethodOverride):
    def forward(self, *keys, **options):
        if "cert" in options:
            options["cert"] = _maybe_read_pubkey_file(options["cert"])
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class sshca_add(MethodOverride):
    def forward(self, *keys, **options):
        if "ipasshcaactivepubkey" in options:
            options["ipasshcaactivepubkey"] = _maybe_read_pubkey_file(
                options["ipasshcaactivepubkey"]
            )
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class sshca_rotate(MethodOverride):
    def forward(self, *keys, **options):
        if "pubkey" in options:
            options["pubkey"] = _maybe_read_pubkey_file(options["pubkey"])
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class idoverrideusersshresource_add(MethodOverride):
    def forward(self, *keys, **options):
        if "ipasshresourceactivepubkey" in options:
            options["ipasshresourceactivepubkey"] = _maybe_read_pubkey_file(
                options["ipasshresourceactivepubkey"]
            )
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class idoverrideusersshresource_mod(MethodOverride):
    def forward(self, *keys, **options):
        for attr in ("ipasshresourceactivepubkey", "ipasshresourcependingpubkey"):
            if attr in options:
                options[attr] = _maybe_read_pubkey_file(options[attr])
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class idoverrideusersshresource_rotate(MethodOverride):
    def forward(self, *keys, **options):
        if "pubkey" in options:
            options["pubkey"] = _maybe_read_pubkey_file(options["pubkey"])
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class idoverrideusersshkey_add(MethodOverride):
    def forward(self, *keys, **options):
        if "ipasshkeyactivepubkey" in options:
            options["ipasshkeyactivepubkey"] = _resolve_key_input(
                options["ipasshkeyactivepubkey"], options
            )
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class idoverrideusersshkey_mod(MethodOverride):
    def forward(self, *keys, **options):
        for attr in ("ipasshkeyactivepubkey", "ipasshkeypendingpubkey"):
            if attr in options:
                options[attr] = _resolve_key_input(options[attr], options)
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class idoverrideusersshkey_rotate(MethodOverride):
    def forward(self, *keys, **options):
        if "pubkey" in options:
            options["pubkey"] = _resolve_key_input(options["pubkey"], options)
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class idoverrideusersshkey_setcert(MethodOverride):
    def forward(self, *keys, **options):
        if "cert" in options:
            options["cert"] = _maybe_read_pubkey_file(options["cert"])
        return super().forward(*keys, **options)
