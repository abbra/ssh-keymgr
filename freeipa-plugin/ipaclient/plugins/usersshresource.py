#
# FreeIPA Client Plugin: Per-user SSH Resource convenience overrides
#
# Allows passing a local `.pub` file path to --activepubkey / --pubkey on the
# CLI (reading the public key text client-side before sending to the IPA server).
#
# Drop into: /usr/lib/python3.*/site-packages/ipaclient/plugins/usersshresource.py
#

from __future__ import annotations

from pathlib import Path

from ipaclient.frontend import MethodOverride
from ipalib.plugable import Registry

register = Registry()


def _maybe_read_pubkey_file(value: str | None) -> str | None:
    """If value points to an existing local .pub file, read its contents."""
    if not value:
        return value
    candidate = Path(value).expanduser()
    if candidate.is_file():
        return candidate.read_text(encoding="utf-8").strip()
    return value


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
            options["ipasshkeyactivepubkey"] = _maybe_read_pubkey_file(
                options["ipasshkeyactivepubkey"]
            )
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class usersshkey_mod(MethodOverride):
    def forward(self, *keys, **options):
        for attr in ("ipasshkeyactivepubkey", "ipasshkeypendingpubkey"):
            if attr in options:
                options[attr] = _maybe_read_pubkey_file(options[attr])
        return super().forward(*keys, **options)


@register(override=True, no_fail=True)
class usersshkey_rotate(MethodOverride):
    def forward(self, *keys, **options):
        if "pubkey" in options:
            options["pubkey"] = _maybe_read_pubkey_file(options["pubkey"])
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
