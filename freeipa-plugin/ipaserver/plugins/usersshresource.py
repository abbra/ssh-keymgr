#
# FreeIPA Server Plugin: Per-user SSH Resource & Zero-Downtime Key Lifecycle
#
# Stores ONLY resource metadata and SSH *public* keys as child entries under
# each IPA user (cn=<resource>,uid=<user>,cn=users,cn=accounts,$SUFFIX).
# Private keys never leave the user's workstation.
#
# Drop into: /usr/lib/python3.*/site-packages/ipaserver/plugins/usersshresource.py
#

import base64
import datetime as dt
import hashlib
import re
import struct
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple, Union

from ipalib import Command, errors, output
from ipalib.parameters import Bool, Int, Str, StrEnum
from ipalib.plugable import Registry
from ipalib.text import _
from ipalib.util import SSHPublicKey
from ipapython.dn import DN
from ipaserver.plugins.baseldap import (
    LDAPCreate,
    LDAPDelete,
    LDAPObject,
    LDAPQuery,
    LDAPRetrieve,
    LDAPSearch,
    LDAPUpdate,
    entry_to_dict,
)

__doc__ = _("""
User SSH Resources

Manage per-user collections of SSH resources and their public key rotation
lifecycle (active + pending dual-key upgrades) directly under IPA user entries.

Users can manage their own collection of resources via self-service ACIs, while
administrators can manage resources across users via standard IPA permissions.

EXAMPLES:

 Add a resource with an Ed25519 public key:
   ipa usersshresource-add alice github-work --hostname=github.com \\
       --sshuser=git --deploymethod=manual --profile=ed25519 \\
       --activepubkey="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI..."

 List all resources belonging to a user:
   ipa usersshresource-find alice

 Start a zero-downtime key rotation (dual-key mode):
   ipa usersshresource-rotate alice github-work \\
       --profile=pq-hybrid --pubkey="ssh-mldsa44-ed25519 AAAAC3..."

 Finalize rotation after verifying the new key works:
   ipa usersshresource-finalize alice github-work

 Roll back an in-progress rotation:
   ipa usersshresource-rollback alice github-work

 Audit a user's resources against key strength and age policies:
   ipa usersshresource-audit alice

 Generate an OpenSSH client config snippet for a user's resources:
   ipa usersshresource-sshconfig alice
""")

register = Registry()

# ---------------------------------------------------------------------------
# Policy Constants & Cryptographic Validation Helpers
# ---------------------------------------------------------------------------

PROFILE_KEY_TYPES: Dict[str, Tuple[str, ...]] = {
    "ed25519": ("ssh-ed25519",),
    "ed25519-sk": ("sk-ssh-ed25519@openssh.com",),
    "pq-hybrid": ("ssh-mldsa44-ed25519",),
    "rsa-legacy": ("ssh-rsa",),
}

DEFAULT_MIN_RSA_BITS = 3072
DEFAULT_MAX_AGE_DAYS = 365

RESOURCE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SINGLE_LINE_RE = re.compile(r"^[^\r\n]+$")


class ResourcePreset(NamedTuple):
    name: str
    display_name: str
    hostnames: Tuple[str, ...]
    default_user: str
    default_port: int
    deploy_method: str
    supported_profiles: Tuple[str, ...]
    recommended_profile: str
    keys_ui_url: str
    docs_url: str
    notes: str


RESOURCE_PRESETS: Dict[str, ResourcePreset] = {
    "codeberg": ResourcePreset(
        name="codeberg",
        display_name="Codeberg (Forgejo)",
        hostnames=("codeberg.org",),
        default_user="git",
        default_port=22,
        deploy_method="manual",
        supported_profiles=("ed25519", "ed25519-sk", "rsa-legacy"),
        recommended_profile="ed25519",
        keys_ui_url="https://codeberg.org/user/settings/keys",
        docs_url="https://docs.codeberg.org/security/ssh-key/",
        notes="Forgejo/Go SSH server may omit RFC 8308 server-sig-algs; Ed25519 and FIDO2 ed25519-sk are supported.",
    ),
    "github": ResourcePreset(
        name="github",
        display_name="GitHub",
        hostnames=("github.com", "ssh.github.com"),
        default_user="git",
        default_port=22,
        deploy_method="manual",
        supported_profiles=("ed25519", "ed25519-sk", "rsa-legacy"),
        recommended_profile="ed25519",
        keys_ui_url="https://github.com/settings/keys",
        docs_url="https://docs.github.com/en/authentication/connecting-to-github-with-ssh",
        notes="Supports Ed25519, FIDO2 ed25519-sk, and RSA (SHA-2 signatures).",
    ),
    "gitlab": ResourcePreset(
        name="gitlab",
        display_name="GitLab.com",
        hostnames=("gitlab.com",),
        default_user="git",
        default_port=22,
        deploy_method="manual",
        supported_profiles=("ed25519", "ed25519-sk", "rsa-legacy"),
        recommended_profile="ed25519",
        keys_ui_url="https://gitlab.com/-/user_settings/ssh_keys",
        docs_url="https://docs.gitlab.com/user/ssh/",
        notes="Supports Ed25519, FIDO2 ed25519-sk, and RSA (3072+/4096 recommended).",
    ),
    "bitbucket": ResourcePreset(
        name="bitbucket",
        display_name="Bitbucket Cloud",
        hostnames=("bitbucket.org",),
        default_user="git",
        default_port=22,
        deploy_method="manual",
        supported_profiles=("ed25519", "rsa-legacy"),
        recommended_profile="ed25519",
        keys_ui_url="https://bitbucket.org/account/settings/ssh-keys/",
        docs_url="https://support.atlassian.com/bitbucket-cloud/docs/configure-ssh-and-two-step-verification/",
        notes="Supports Ed25519 and RSA; FIDO2 (-sk) keys are not supported.",
    ),
    "sourcehut": ResourcePreset(
        name="sourcehut",
        display_name="SourceHut (git.sr.ht)",
        hostnames=("git.sr.ht",),
        default_user="git",
        default_port=22,
        deploy_method="manual",
        supported_profiles=("ed25519", "ed25519-sk", "rsa-legacy"),
        recommended_profile="ed25519",
        keys_ui_url="https://meta.sr.ht/keys",
        docs_url="https://man.sr.ht/git.sr.ht/",
        notes="Supports Ed25519, FIDO2 ed25519-sk, and RSA.",
    ),
    "forgejo": ResourcePreset(
        name="forgejo",
        display_name="Self-hosted Forgejo / Gitea",
        hostnames=(),
        default_user="git",
        default_port=22,
        deploy_method="manual",
        supported_profiles=("ed25519", "ed25519-sk", "rsa-legacy"),
        recommended_profile="ed25519",
        keys_ui_url="<instance>/user/settings/keys",
        docs_url="https://forgejo.org/docs/latest/user/ssh-setup/",
        notes="Built-in Go SSH server may omit RFC 8308 server-sig-algs; specify --hostname for your instance.",
    ),
}


def resolve_preset(preset_name: Optional[str] = None, hostname: Optional[str] = None) -> Optional[ResourcePreset]:
    """Resolve a ResourcePreset explicitly by name or implicitly by known hostname."""
    if preset_name:
        if preset_name not in RESOURCE_PRESETS:
            raise ValueError(
                f"Unknown preset '{preset_name}'. Available: {', '.join(RESOURCE_PRESETS)}"
            )
        return RESOURCE_PRESETS[preset_name]
    if hostname:
        host_lower = hostname.strip().lower()
        for preset in RESOURCE_PRESETS.values():
            if host_lower in preset.hostnames:
                return preset
    return None


def validate_profile_for_preset(profile: str, preset: Optional[ResourcePreset]) -> None:
    """Ensure the chosen key profile is supported by the matched forge preset."""
    if preset and profile not in preset.supported_profiles:
        raise ValueError(
            f"Profile '{profile}' is not supported by preset '{preset.name}' "
            f"(supported: {', '.join(preset.supported_profiles)}). See {preset.docs_url}"
        )


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def _read_ssh_string(buf: bytes, offset: int) -> Tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise ValueError("Truncated SSH key blob")
    (length,) = struct.unpack(">I", buf[offset : offset + 4])
    offset += 4
    if offset + length > len(buf):
        raise ValueError("Truncated SSH key field")
    return buf[offset : offset + length], offset + length


def _rsa_modulus_bits(raw_blob: bytes) -> Optional[int]:
    """Extract exact RSA modulus bit length from RFC 4253 ssh-rsa wire blob."""
    try:
        key_type, off = _read_ssh_string(raw_blob, 0)
        if key_type != b"ssh-rsa":
            return None
        _e, off = _read_ssh_string(raw_blob, off)
        n_bytes, _ = _read_ssh_string(raw_blob, off)
        return int.from_bytes(n_bytes, "big").bit_length()
    except ValueError:
        return None


def parse_openssh_cert(cert_str: str) -> Dict[str, Any]:
    """Parse an OpenSSH certificate (-cert.pub) wire blob into serial, key_id, principals, and UTC validity."""
    parts = cert_str.strip().split()
    if len(parts) < 2:
        raise ValueError("Invalid OpenSSH certificate format.")
    cert_algo = parts[0]
    if "cert" not in cert_algo:
        raise ValueError(f"Not an OpenSSH certificate algorithm: '{cert_algo}'")

    try:
        blob = base64.b64decode(parts[1], validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid base64 in OpenSSH certificate: {exc}") from exc

    algo_bytes, off = _read_ssh_string(blob, 0)
    if algo_bytes.decode("ascii", errors="replace") != cert_algo:
        raise ValueError("Certificate wire algorithm does not match prefix.")

    # Nonce
    _nonce, off = _read_ssh_string(blob, off)

    # Algorithm-specific public key fields preceding serial
    if cert_algo in {"ssh-ed25519-cert-v01@openssh.com", "ssh-mldsa44-ed25519-cert"}:
        _pk, off = _read_ssh_string(blob, off)
    elif cert_algo == "sk-ssh-ed25519-cert-v01@openssh.com":
        _pk, off = _read_ssh_string(blob, off)
        _app, off = _read_ssh_string(blob, off)
    elif cert_algo == "ssh-rsa-cert-v01@openssh.com":
        _e, off = _read_ssh_string(blob, off)
        _n, off = _read_ssh_string(blob, off)
    elif cert_algo.startswith("ecdsa-sha2-") and cert_algo.endswith("-cert-v01@openssh.com"):
        _curve, off = _read_ssh_string(blob, off)
        _q, off = _read_ssh_string(blob, off)
    elif cert_algo == "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com":
        _curve, off = _read_ssh_string(blob, off)
        _q, off = _read_ssh_string(blob, off)
        _app, off = _read_ssh_string(blob, off)
    else:
        raise ValueError(f"Unsupported OpenSSH certificate algorithm: '{cert_algo}'")

    if off + 12 > len(blob):
        raise ValueError("Truncated OpenSSH certificate metadata.")
    serial, cert_type_code = struct.unpack(">QI", blob[off : off + 12])
    off += 12
    cert_type = {1: "user", 2: "host"}.get(cert_type_code)
    if not cert_type:
        raise ValueError(f"Unknown OpenSSH certificate type code: {cert_type_code}")

    key_id_bytes, off = _read_ssh_string(blob, off)
    principals_blob, off = _read_ssh_string(blob, off)
    principals: List[str] = []
    poff = 0
    while poff < len(principals_blob):
        pbytes, poff = _read_ssh_string(principals_blob, poff)
        principals.append(pbytes.decode("utf-8", errors="replace"))

    if off + 16 > len(blob):
        raise ValueError("Truncated OpenSSH certificate validity window.")
    valid_after_ts, valid_before_ts = struct.unpack(">QQ", blob[off : off + 16])

    valid_after = (
        dt.datetime.fromtimestamp(valid_after_ts, tz=dt.timezone.utc)
        if valid_after_ts > 0
        else None
    )
    # 0xFFFFFFFFFFFFFFFF means "forever" in OpenSSH
    valid_before = (
        dt.datetime.fromtimestamp(valid_before_ts, tz=dt.timezone.utc)
        if valid_before_ts < 0xFFFFFFFFFFFFFFFF
        else None
    )

    digest = hashlib.sha256(blob).digest()
    fp = "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")
    normalized = f"{cert_algo} {parts[1]}" + (f" {' '.join(parts[2:])}" if len(parts) > 2 else "")

    return {
        "normalized": normalized,
        "algorithm": cert_algo,
        "cert_type": cert_type,
        "serial": serial,
        "key_id": key_id_bytes.decode("utf-8", errors="replace"),
        "principals": principals,
        "valid_after": valid_after,
        "valid_before": valid_before,
        "fingerprint": fp,
    }


def parse_and_inspect_pubkey(pubkey_str: str) -> Dict[str, Any]:
    """Parse an OpenSSH public key and return normalized text, type, bits, and SHA256 fingerprint."""
    try:
        parsed = SSHPublicKey(pubkey_str.strip())
    except (ValueError, TypeError, UnicodeDecodeError) as exc:
        raise ValueError(f"Invalid SSH public key: {exc}") from exc

    key_type = parsed.keytype()
    normalized = parsed.openssh()
    # Extract wire-format blob directly (works even when authorized_keys options are present)
    raw_blob = parsed._key
    digest = hashlib.sha256(raw_blob).digest()
    sha256_fp = "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")

    bits: Optional[int] = None
    if key_type == "ssh-rsa":
        bits = _rsa_modulus_bits(raw_blob)
    elif key_type in {"ssh-ed25519", "sk-ssh-ed25519@openssh.com"}:
        bits = 256
    elif key_type == "ecdsa-sha2-nistp256":
        bits = 256
    elif key_type == "ecdsa-sha2-nistp384":
        bits = 384
    elif key_type == "ecdsa-sha2-nistp521":
        bits = 521

    return {
        "normalized": normalized,
        "key_type": key_type,
        "bits": bits,
        "fingerprint": sha256_fp,
    }


def validate_pubkey_strength(
    pubkey_str: str,
    *,
    profile: Optional[str] = None,
    min_rsa_bits: int = DEFAULT_MIN_RSA_BITS,
) -> Dict[str, Any]:
    """Validate public key syntax, minimum cryptographic strength, and profile match."""
    info = parse_and_inspect_pubkey(pubkey_str)
    key_type = info["key_type"]
    bits = info["bits"]

    if key_type == "ssh-dss":
        raise ValueError("Deprecated DSA (ssh-dss) keys are prohibited.")

    if key_type == "ssh-rsa" and (bits is None or bits < min_rsa_bits):
        raise ValueError(
            f"Weak RSA key ({bits or '?'} bits); minimum allowed is {min_rsa_bits} bits."
        )

    if profile is not None:
        if profile not in PROFILE_KEY_TYPES:
            raise ValueError(f"Unknown key profile: {profile}")
        allowed = PROFILE_KEY_TYPES[profile]
        if key_type not in allowed:
            raise ValueError(
                f"Public key type '{key_type}' does not match profile '{profile}' "
                f"(expected: {', '.join(allowed)})."
            )

    return info


def _first_val(entry: Dict[str, Any], attr: str, default: Any = None) -> Any:
    val = entry.get(attr)
    if isinstance(val, (list, tuple)):
        return val[0] if val else default
    return val if val is not None else default


def _find_entries_or_empty(ldap: Any, **kwargs: Any) -> List[Any]:
    """Wrap ldap.find_entries() and return [] when EmptyResult is raised."""
    try:
        entries, _truncated = ldap.find_entries(**kwargs)
        return entries
    except errors.EmptyResult:
        return []


def _entry_to_result(entry: Any, **options: Any) -> Dict[str, Any]:
    """Convert LDAPEntry to dict for LDAPQuery commands returning output.standard_entry."""
    if hasattr(entry, "dn"):
        return entry_to_dict(entry, **options)
    return dict(entry)


def _get_api_object(api: Any, name: str) -> Any:
    try:
        return api.Object[name]
    except TypeError:
        return getattr(api.Object, name)


def _parent_dn(cmd: Any, *parent_keys: Any) -> Any:
    obj = getattr(cmd, "obj", None)
    parent_name = getattr(obj, "parent_object", "user")
    return _get_api_object(cmd.api, parent_name).get_dn(*parent_keys)


def _key_dn(cmd: Any, *args: Any) -> Any:
    obj = getattr(cmd, "obj", None)
    key_obj_name = getattr(obj, "_key_object_name", "usersshkey")
    return _get_api_object(cmd.api, key_obj_name).get_dn(*args)


def _parse_timestamp(value: Any) -> Optional[dt.datetime]:
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    if isinstance(value, str) and value:
        # Handle GeneralizedTime (YYYYMMDDHHMMSSZ) or ISO-8601 on Python 3.6+
        if re.match(r"^\d{14}Z$", value):
            return dt.datetime.strptime(value, "%Y%m%d%H%M%SZ").replace(tzinfo=dt.timezone.utc)
        s = value.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+0000"
        elif re.search(r"[+-]\d{2}:\d{2}$", s):
            s = s[:-3] + s[-2:]
        for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S"):
            try:
                parsed = dt.datetime.strptime(s, fmt)
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)
            except ValueError:
                continue
        return None
    return None


def audit_resource_entry(
    entry: Dict[str, Any],
    *,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
    min_rsa_bits: int = DEFAULT_MIN_RSA_BITS,
    now: Optional[dt.datetime] = None,
    key_entries: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[str]:
    """Return human-readable audit findings for a single ipaUserSshResource entry."""
    findings: List[str] = []
    now = now or utc_now()

    active_pub = _first_val(entry, "ipasshresourceactivepubkey")
    pending_pub = _first_val(entry, "ipasshresourcependingpubkey")
    profile = _first_val(entry, "ipasshresourceprofile", "ed25519")
    created_raw = _first_val(entry, "ipasshresourceactivekeycreated")
    key_refs = list(entry.get("ipasshresourcekeyref") or [])
    preset = resolve_preset(
        _first_val(entry, "ipasshresourcepreset"),
        _first_val(entry, "ipasshresourcehost"),
    )

    if preset and profile not in preset.supported_profiles:
        findings.append(
            f"ERROR: Target profile '{profile}' is not supported by preset '{preset.name}' "
            f"(supported: {', '.join(preset.supported_profiles)}; see {preset.docs_url})."
        )

    def _audit_key_blob(label: str, pub: Optional[str], created: Any, target_prof: str, pend: Optional[str]) -> None:
        if not pub:
            findings.append(f"WARN: {label} has no active public key registered.")
        else:
            try:
                info = parse_and_inspect_pubkey(pub)
            except ValueError as exc:
                findings.append(f"ERROR: {label} active public key is invalid: {exc}")
            else:
                key_type = info["key_type"]
                bits = info["bits"] or 0
                if key_type == "ssh-dss":
                    findings.append(f"ERROR: {label} uses deprecated DSA key — rotate immediately.")
                elif key_type == "ssh-rsa" and bits < min_rsa_bits:
                    findings.append(
                        f"ERROR: {label} uses weak RSA key ({bits} bits < {min_rsa_bits} minimum) — rotate."
                    )

                if preset and target_prof not in preset.supported_profiles:
                    findings.append(
                        f"ERROR: {label} profile '{target_prof}' is not supported by preset '{preset.name}'."
                    )

                expected = PROFILE_KEY_TYPES.get(target_prof, ())
                if expected and key_type not in expected:
                    findings.append(
                        f"WARN: {label} active key type '{key_type}' does not match target profile "
                        f"'{target_prof}' — upgrade recommended."
                    )
                elif target_prof == "rsa-legacy":
                    findings.append(f"WARN: {label} uses legacy profile 'rsa-legacy'.")

        created_dt = _parse_timestamp(created)
        if created_dt is not None:
            age_days = (now - created_dt).days
            if age_days > max_age_days:
                findings.append(
                    f"WARN: {label} active key age is {age_days} days (policy max: {max_age_days} days) — rotate."
                )

        if pend:
            findings.append(
                f"INFO: {label} zero-downtime rotation in progress (pending key set; run finalize or rollback)."
            )

    if not active_pub and not key_refs:
        findings.append("WARN: No active public key or reusable key reference configured.")
    if active_pub:
        _audit_key_blob("Inline key", active_pub, created_raw, profile, pending_pub)

    for kref in key_refs:
        kentry = (key_entries or {}).get(kref)
        if not kentry:
            findings.append(f"ERROR: Referenced reusable key '{kref}' not found under user.")
            continue
        _audit_key_blob(
            f"Reusable key '{kref}'",
            _first_val(kentry, "ipasshkeyactivepubkey"),
            _first_val(kentry, "ipasshkeyactivekeycreated"),
            _first_val(kentry, "ipasshkeyprofile", "ed25519"),
            _first_val(kentry, "ipasshkeypendingpubkey"),
        )
        cert_valid_before = _parse_timestamp(_first_val(kentry, "ipasshkeycertvalidbefore"))
        if cert_valid_before is not None:
            remaining = (cert_valid_before - now).total_seconds()
            if remaining <= 0:
                findings.append(
                    f"ERROR: Reusable key '{kref}' SSH certificate EXPIRED at {cert_valid_before.isoformat()} — re-sign."
                )
            elif remaining < 86400:
                hours = int(remaining // 3600)
                findings.append(
                    f"WARN: Reusable key '{kref}' SSH certificate expires in {hours}h ({cert_valid_before.isoformat()})."
                )

    return findings


def render_user_ssh_config(
    entries: List[Dict[str, Any]],
    *,
    key_dir: str = "~/.ssh/keymgr/keys",
    key_entries: Optional[Dict[str, Dict[str, Any]]] = None,
) -> str:
    """Render an OpenSSH client config snippet from a user's ipaUserSshResource and ipaUserSshKey entries."""
    lines = [
        "# Generated from FreeIPA user SSH resources",
        "# Private keys remain local on your workstation.",
        "",
    ]
    sorted_entries = sorted(entries, key=lambda e: str(_first_val(e, "cn", "")))
    for entry in sorted_entries:
        name = _first_val(entry, "cn", "")
        host = _first_val(entry, "ipasshresourcehost", "")
        ssh_user = _first_val(entry, "ipasshresourceuser")
        port = _first_val(entry, "ipasshresourceport")
        proxy_jump = _first_val(entry, "ipasshresourceproxyjump")
        profile = _first_val(entry, "ipasshresourceprofile", "ed25519")
        active_pub = _first_val(entry, "ipasshresourceactivepubkey")
        pending_pub = _first_val(entry, "ipasshresourcependingpubkey")
        key_refs = list(entry.get("ipasshresourcekeyref") or [])
        extras = entry.get("ipasshresourceextraconfig") or []

        lines.append(f"Host {name}")
        if host:
            lines.append(f"    HostName {host}")
        if ssh_user:
            lines.append(f"    User {ssh_user}")
        if port and int(port) != 22:
            lines.append(f"    Port {port}")
        if proxy_jump:
            lines.append(f"    ProxyJump {proxy_jump}")
        lines.append("    IdentitiesOnly yes")

        uses_pq_hybrid = profile == "pq-hybrid"
        pkcs11_providers: List[str] = []

        for kref in key_refs:
            kentry = (key_entries or {}).get(kref) or {}
            kprof = _first_val(kentry, "ipasshkeyprofile", "ed25519")
            kstorage = _first_val(kentry, "ipasshkeystorage", "file")
            kprov = _first_val(kentry, "ipasshkeypkcs11provider")
            if kprof == "pq-hybrid":
                uses_pq_hybrid = True
            if kstorage == "pkcs11" and kprov and kprov not in pkcs11_providers:
                pkcs11_providers.append(kprov)

            suffix = ".pub" if kstorage == "pkcs11" else ""
            tag = "pkcs11" if kstorage == "pkcs11" else kprof
            if _first_val(kentry, "ipasshkeypendingpubkey"):
                lines.append(f"    # Rotation in progress for reusable key '{kref}': pending first, active fallback")
                lines.append(f"    IdentityFile {key_dir}/{kref}_{tag}_pending{suffix}")
            lines.append(f"    IdentityFile {key_dir}/{kref}_{tag}_active{suffix}")
            if _first_val(kentry, "ipasshkeycert"):
                lines.append(f"    CertificateFile {key_dir}/{kref}_{tag}_active-cert.pub")

        if pending_pub:
            lines.append("    # Rotation in progress: pending key tried first, active key as fallback")
            lines.append(f"    IdentityFile {key_dir}/{name}_{profile}_pending")
        if active_pub:
            lines.append(f"    IdentityFile {key_dir}/{name}_{profile}_active")

        for prov in pkcs11_providers:
            lines.append(f"    PKCS11Provider {prov}")
        if uses_pq_hybrid:
            lines.append("    PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert")

        for extra in extras:
            lines.append(f"    {extra}")
        lines.append("")

    return "\n".join(lines)


def _validate_resource_name(ugettext, value):
    if not RESOURCE_NAME_RE.match(value):
        return _(
            "must be 1-64 characters: ASCII letters, digits, '.', '_', or '-'"
        )
    return None


def _validate_single_line(ugettext, value):
    if not SINGLE_LINE_RE.match(value):
        return _("must be a single line without newline characters")
    return None


def _validate_pubkey_param(ugettext, value):
    try:
        validate_pubkey_strength(value)
    except ValueError as exc:
        return str(exc)
    return None


def _escape_auth_opt_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def format_resource_authorized_key(
    pubkey: str,
    resource_entry: Dict[str, Any],
    *,
    key_name: Optional[str] = None,
) -> str:
    """Apply resource-level or per-key authorized_keys options (forced command, restrict, etc.) to `pubkey`."""
    forced_cmd = _first_val(resource_entry, "ipasshresourceforcedcommand")
    raw_opts = list(resource_entry.get("ipasshresourcekeyoptions") or [])

    per_key_opts: List[str] = []
    global_opts: List[str] = []
    for item in raw_opts:
        if not item:
            continue
        # Per-key format: "<keyname>:<authorized_keys_options>" (only when prefix matches a valid key name
        # and does not start with an option containing '=' before ':')
        if ":" in item and "=" not in item.split(":", 1)[0]:
            kprefix, krest = item.split(":", 1)
            if RESOURCE_NAME_RE.match(kprefix):
                if key_name and kprefix == key_name and krest.strip():
                    per_key_opts.append(krest.strip())
                continue
        global_opts.append(item.strip())

    opts: List[str] = []
    if per_key_opts:
        opts.extend(per_key_opts)
    else:
        if forced_cmd:
            has_explicit_restrict = any(
                "restrict" in o.lower() or "no-port-forwarding" in o.lower()
                for o in global_opts
            )
            if not has_explicit_restrict:
                opts.append("restrict")
            opts.append(f'command="{_escape_auth_opt_value(forced_cmd)}"')
        opts.extend(global_opts)

    if not opts:
        return pubkey.strip()
    return f"{','.join(opts)} {pubkey.strip()}"


def _is_truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return bool(value)


def _key_is_ipa_synced(ldap: Any, parent_dn: Any, key_name: str, key_entry: Dict[str, Any]) -> bool:
    """Return True if a reusable key has syncipa=True or is referenced by any deploymethod=ipa resource."""
    if _is_truthy(_first_val(key_entry, "ipasshkeysyncipa", False)):
        return True
    res_entries = _find_entries_or_empty(
        ldap,
        filter="(objectclass=ipaUserSshResource)",
        attrs_list=["ipasshresourcedeploymethod", "ipasshresourcekeyref"],
        base_dn=parent_dn,
        scope=ldap.SCOPE_ONELEVEL,
    )
    for res in res_entries:
        if (
            _first_val(res, "ipasshresourcedeploymethod") == "ipa"
            and key_name in (res.get("ipasshresourcekeyref") or [])
        ):
            return True
    return False


def _owned_by(entry: Dict[str, Any], owner_attr: str, parent_dn: Any) -> bool:
    """True if the entry's owner attribute points at `parent_dn` (ignores planted look-alike children)."""
    return str(_first_val(entry, owner_attr, "")).lower() == str(parent_dn).lower()


def _collect_user_ipa_managed_pubkeys(
    ldap: Any,
    parent_dn: Any,
    *,
    exclude_dn: Any = None,
) -> Set[str]:
    """Collect all active/pending pubkeys currently required in ipasshpubkey by user's IPA-synced entries."""
    needed: Set[str] = set()
    res_entries = _find_entries_or_empty(
        ldap,
        filter="(objectclass=ipaUserSshResource)",
        attrs_list=[
            "ipasshresourceowner",
            "ipasshresourcedeploymethod",
            "ipasshresourcekeyref",
            "ipasshresourceforcedcommand",
            "ipasshresourcekeyoptions",
            "ipasshresourceactivepubkey",
            "ipasshresourcependingpubkey",
        ],
        base_dn=parent_dn,
        scope=ldap.SCOPE_ONELEVEL,
    )
    res_entries = [r for r in res_entries if _owned_by(r, "ipasshresourceowner", parent_dn)]
    key_entries = _find_entries_or_empty(
        ldap,
        filter="(objectclass=ipaUserSshKey)",
        attrs_list=[
            "cn",
            "ipasshkeyowner",
            "ipasshkeysyncipa",
            "ipasshkeyactivepubkey",
            "ipasshkeypendingpubkey",
        ],
        base_dn=parent_dn,
        scope=ldap.SCOPE_ONELEVEL,
    )
    key_entries = [k for k in key_entries if _owned_by(k, "ipasshkeyowner", parent_dn)]
    key_map = {str(_first_val(k, "cn", "")): k for k in key_entries}

    for res in res_entries:
        res_dn = getattr(res, "dn", None) or res.get("dn")
        if exclude_dn is not None and res_dn == exclude_dn:
            continue
        if _first_val(res, "ipasshresourcedeploymethod") != "ipa":
            continue
        for attr in ("ipasshresourceactivepubkey", "ipasshresourcependingpubkey"):
            pub = _first_val(res, attr)
            if pub:
                needed.add(format_resource_authorized_key(pub, res))
        for kref in (res.get("ipasshresourcekeyref") or []):
            kentry = key_map.get(kref)
            if not kentry:
                continue
            for attr in ("ipasshkeyactivepubkey", "ipasshkeypendingpubkey"):
                pub = _first_val(kentry, attr)
                if pub:
                    needed.add(format_resource_authorized_key(pub, res, key_name=kref))

    for kname, kentry in key_map.items():
        k_dn = getattr(kentry, "dn", None) or kentry.get("dn")
        if exclude_dn is not None and k_dn == exclude_dn:
            continue
        if _is_truthy(_first_val(kentry, "ipasshkeysyncipa", False)):
            for attr in ("ipasshkeyactivepubkey", "ipasshkeypendingpubkey"):
                pub = _first_val(kentry, attr)
                if pub:
                    needed.add(pub)

    return needed


def _sync_user_ipasshpubkey(
    ldap: Any,
    user_dn: Any,
    *,
    add_keys: Union[List[str], Tuple[str, ...]] = (),
    remove_keys: Union[List[str], Tuple[str, ...]] = (),
    exclude_dn: Any = None,
) -> None:
    """Safely add/remove public keys in the IPA user's ipasshpubkey attribute for SSSD delivery.

    - Preserves any unrelated keys the user already has in ipasshpubkey.
    - Ensures the ipaSshUser objectClass is present when adding keys.
    - Refuses to remove a key if another IPA-synced resource/key of the same user still needs it.
    """
    to_add = [k for k in add_keys if k]
    to_remove = [k for k in remove_keys if k]
    if not to_add and not to_remove:
        return

    try:
        user_entry = ldap.get_entry(user_dn, ["objectclass", "ipasshpubkey"])
    except Exception:
        return

    current = [
        k.decode("utf-8") if isinstance(k, bytes) else k
        for k in (user_entry.get("ipasshpubkey") or [])
    ]
    changed = False

    if to_add:
        ocs = [
            oc.decode("utf-8") if isinstance(oc, bytes) else oc
            for oc in (user_entry.get("objectclass") or [])
        ]
        if ocs and not any(oc.lower() == "ipasshuser" for oc in ocs):
            ocs.append("ipaSshUser")
            user_entry["objectclass"] = ocs
            changed = True
        for key in to_add:
            if key not in current:
                current.append(key)
                changed = True

    if to_remove:
        still_needed = _collect_user_ipa_managed_pubkeys(ldap, user_dn, exclude_dn=exclude_dn)
        for key in to_remove:
            if key in current and key not in still_needed:
                current.remove(key)
                changed = True

    if changed:
        user_entry["ipasshpubkey"] = current
        try:
            ldap.update_entry(user_entry)
        except errors.EmptyModlist:
            pass


def _annotate_entry(entry: Dict[str, Any]) -> None:
    """Attach computed fingerprint, rotation-state, and preset UI URL attributes for display."""
    active_pub = _first_val(entry, "ipasshresourceactivepubkey")
    pending_pub = _first_val(entry, "ipasshresourcependingpubkey")
    preset = resolve_preset(
        _first_val(entry, "ipasshresourcepreset"),
        _first_val(entry, "ipasshresourcehost"),
    )

    if preset:
        entry["keysuiurl"] = [preset.keys_ui_url]
        entry["presetdocsurl"] = [preset.docs_url]

    if active_pub:
        try:
            info = parse_and_inspect_pubkey(active_pub)
            entry["activekeyfingerprint"] = [f"{info['fingerprint']} ({info['key_type']})"]
        except ValueError:
            entry["activekeyfingerprint"] = ["<invalid key>"]

    if pending_pub:
        try:
            info = parse_and_inspect_pubkey(pending_pub)
            entry["pendingkeyfingerprint"] = [f"{info['fingerprint']} ({info['key_type']})"]
        except ValueError:
            entry["pendingkeyfingerprint"] = ["<invalid key>"]
        entry["rotationstate"] = ["rotating (dual-key)"]
    else:
        entry["rotationstate"] = ["active"]


# ---------------------------------------------------------------------------
# FreeIPA LDAPObject & Commands
# ---------------------------------------------------------------------------

@register()
class usersshresource(LDAPObject):
    """Per-user SSH resource and public key lifecycle object."""

    parent_object = "user"
    _key_object_name = "usersshkey"
    object_name = _("user SSH resource")
    object_name_plural = _("user SSH resources")
    object_class = ["ipaUserSshResource"]
    permission_filter_objectclasses = ["ipaUserSshResource"]
    search_attributes = [
        "cn",
        "description",
        "ipasshresourcepreset",
        "ipasshresourcehost",
        "ipasshresourceuser",
        "ipasshresourceprofile",
    ]
    default_attributes = [
        "cn",
        "description",
        "ipasshresourceowner",
        "ipasshresourcepreset",
        "ipasshresourcekeyref",
        "ipasshresourceforcedcommand",
        "ipasshresourcekeyoptions",
        "ipasshresourcehost",
        "ipasshresourceuser",
        "ipasshresourceport",
        "ipasshresourceproxyjump",
        "ipasshresourceprofile",
        "ipasshresourcedeploymethod",
        "ipasshresourceactivepubkey",
        "ipasshresourceactivekeycreated",
        "ipasshresourcependingpubkey",
        "ipasshresourcependingkeycreated",
        "ipasshresourceretiredkeyfp",
        "ipasshresourceextraconfig",
    ]
    managed_permissions = {
        "System: Read User SSH Resources": {
            "ipapermright": {"read", "search", "compare"},
            "ipapermdefaultattr": {
                "cn",
                "objectclass",
                "description",
                "ipasshresourceowner",
                "ipasshresourcepreset",
                "ipasshresourcekeyref",
                "ipasshresourceforcedcommand",
                "ipasshresourcekeyoptions",
                "ipasshresourcehost",
                "ipasshresourceuser",
                "ipasshresourceport",
                "ipasshresourceproxyjump",
                "ipasshresourceprofile",
                "ipasshresourcedeploymethod",
                "ipasshresourceactivepubkey",
                "ipasshresourceactivekeycreated",
                "ipasshresourcependingpubkey",
                "ipasshresourcependingkeycreated",
                "ipasshresourceretiredkeyfp",
                "ipasshresourceextraconfig",
            },
            "default_privileges": {"User Administrators"},
        },
        "System: Manage User SSH Resources": {
            "ipapermright": {"add", "delete", "write"},
            "ipapermdefaultattr": {
                "cn",
                "objectclass",
                "description",
                "ipasshresourceowner",
                "ipasshresourcepreset",
                "ipasshresourcekeyref",
                "ipasshresourceforcedcommand",
                "ipasshresourcekeyoptions",
                "ipasshresourcehost",
                "ipasshresourceuser",
                "ipasshresourceport",
                "ipasshresourceproxyjump",
                "ipasshresourceprofile",
                "ipasshresourcedeploymethod",
                "ipasshresourceactivepubkey",
                "ipasshresourceactivekeycreated",
                "ipasshresourcependingpubkey",
                "ipasshresourcependingkeycreated",
                "ipasshresourceretiredkeyfp",
                "ipasshresourceextraconfig",
            },
            "default_privileges": {"User Administrators"},
        },
    }

    label = _("User SSH Resources")
    label_singular = _("User SSH Resource")

    takes_params = (
        Str(
            "cn",
            _validate_resource_name,
            cli_name="name",
            label=_("Resource name"),
            primary_key=True,
        ),
        Str(
            "description?",
            cli_name="desc",
            label=_("Description"),
        ),
        StrEnum(
            "ipasshresourcepreset?",
            cli_name="preset",
            label=_("Resource preset"),
            values=tuple(RESOURCE_PRESETS.keys()),
        ),
        Str(
            "ipasshresourcekeyref*",
            _validate_resource_name,
            cli_name="key",
            label=_("Reusable SSH key references"),
        ),
        Str(
            "ipasshresourceforcedcommand?",
            _validate_single_line,
            cli_name="forcedcommand",
            label=_("Forced command restriction"),
        ),
        Str(
            "ipasshresourcekeyoptions*",
            _validate_single_line,
            cli_name="keyoption",
            label=_("Authorized keys options (global or '<key>:<opts>')"),
        ),
        Str(
            "ipasshresourcehost?",
            _validate_single_line,
            cli_name="hostname",
            label=_("Remote hostname"),
        ),
        Str(
            "ipasshresourceuser?",
            _validate_single_line,
            cli_name="sshuser",
            label=_("Remote SSH user"),
        ),
        Int(
            "ipasshresourceport?",
            cli_name="port",
            label=_("SSH port"),
            minvalue=1,
            maxvalue=65535,
            default=22,
            autofill=True,
        ),
        Str(
            "ipasshresourceproxyjump?",
            _validate_single_line,
            cli_name="proxyjump",
            label=_("ProxyJump bastion"),
        ),
        StrEnum(
            "ipasshresourceprofile?",
            cli_name="profile",
            label=_("Key strength profile"),
            values=("ed25519", "ed25519-sk", "pq-hybrid", "rsa-legacy"),
            default="ed25519",
            autofill=True,
        ),
        StrEnum(
            "ipasshresourcedeploymethod?",
            cli_name="deploymethod",
            label=_("Deployment method"),
            values=("ipa", "ssh", "manual"),
        ),
        Str(
            "ipasshresourceactivepubkey?",
            _validate_pubkey_param,
            cli_name="activepubkey",
            label=_("Active SSH public key"),
        ),
        Str(
            "ipasshresourcependingpubkey?",
            _validate_pubkey_param,
            cli_name="pendingpubkey",
            label=_("Pending SSH public key"),
            flags={"no_create"},
        ),
        Str(
            "ipasshresourceextraconfig*",
            _validate_single_line,
            cli_name="extraconfig",
            label=_("Extra SSH config directives"),
        ),
        Str(
            "activekeyfingerprint?",
            label=_("Active key fingerprint"),
            flags={"no_create", "no_update", "no_search"},
        ),
        Str(
            "pendingkeyfingerprint?",
            label=_("Pending key fingerprint"),
            flags={"no_create", "no_update", "no_search"},
        ),
        Str(
            "rotationstate?",
            label=_("Rotation state"),
            flags={"no_create", "no_update", "no_search"},
        ),
        Str(
            "keysuiurl?",
            label=_("Keys management UI URL"),
            flags={"no_create", "no_update", "no_search"},
        ),
        Str(
            "presetdocsurl?",
            label=_("Preset documentation URL"),
            flags={"no_create", "no_update", "no_search"},
        ),
    )


@register()
class usersshresource_add(LDAPCreate):
    __doc__ = _("Add a new SSH resource under an IPA user.")
    msg_summary = _('Added user SSH resource "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys, **options):
        parent_dn = _parent_dn(self, *keys[:-1])
        entry_attrs["ipasshresourceowner"] = parent_dn

        preset = resolve_preset(
            _first_val(entry_attrs, "ipasshresourcepreset"),
            _first_val(entry_attrs, "ipasshresourcehost"),
        )
        if preset:
            entry_attrs.setdefault("ipasshresourcepreset", preset.name)
            if not _first_val(entry_attrs, "ipasshresourcehost") and preset.hostnames:
                entry_attrs["ipasshresourcehost"] = preset.hostnames[0]
            if not _first_val(entry_attrs, "ipasshresourceuser"):
                entry_attrs["ipasshresourceuser"] = preset.default_user
            if not _first_val(entry_attrs, "ipasshresourcedeploymethod"):
                entry_attrs["ipasshresourcedeploymethod"] = preset.deploy_method
            if not _first_val(entry_attrs, "ipasshresourceprofile"):
                entry_attrs["ipasshresourceprofile"] = preset.recommended_profile
        else:
            entry_attrs.setdefault("ipasshresourcedeploymethod", "ssh")

        if not _first_val(entry_attrs, "ipasshresourcehost"):
            raise errors.ValidationError(
                name="hostname",
                error=_("Remote hostname is required unless a preset with a default hostname is used."),
            )

        profile = _first_val(entry_attrs, "ipasshresourceprofile", "ed25519")
        try:
            validate_profile_for_preset(profile, preset)
        except ValueError as exc:
            raise errors.ValidationError(name="profile", error=str(exc)) from exc

        key_refs = entry_attrs.get("ipasshresourcekeyref") or []
        if isinstance(key_refs, str):
            key_refs = [key_refs]
        for kref in key_refs:
            kdn = _key_dn(self, *keys[:-1], kref)
            try:
                kentry = ldap.get_entry(kdn, ["ipasshkeyprofile"])
            except Exception as exc:
                raise errors.ValidationError(
                    name="key",
                    error=_("Referenced reusable key '%(key)s' does not exist for this user.") % {"key": kref},
                ) from exc
            kprof = _first_val(kentry, "ipasshkeyprofile", "ed25519")
            try:
                validate_profile_for_preset(kprof, preset)
            except ValueError as exc:
                raise errors.ValidationError(name="key", error=f"Key '{kref}': {exc}") from exc

        active_pub = _first_val(entry_attrs, "ipasshresourceactivepubkey")
        if active_pub:
            try:
                info = validate_pubkey_strength(active_pub, profile=profile)
            except ValueError as exc:
                raise errors.ValidationError(name="activepubkey", error=str(exc)) from exc
            entry_attrs["ipasshresourceactivepubkey"] = info["normalized"]
            entry_attrs["ipasshresourceactivekeycreated"] = utc_now()
        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        if _first_val(entry_attrs, "ipasshresourcedeploymethod") == "ipa":
            parent_dn = _parent_dn(self, *keys[:-1])
            pubs_to_add: List[str] = []
            active_pub = _first_val(entry_attrs, "ipasshresourceactivepubkey")
            if active_pub:
                pubs_to_add.append(format_resource_authorized_key(active_pub, entry_attrs))
            for kref in (entry_attrs.get("ipasshresourcekeyref") or []):
                kdn = _key_dn(self, *keys[:-1], kref)
                try:
                    kentry = ldap.get_entry(kdn, ["ipasshkeyactivepubkey", "ipasshkeypendingpubkey"])
                    for attr in ("ipasshkeyactivepubkey", "ipasshkeypendingpubkey"):
                        p = _first_val(kentry, attr)
                        if p:
                            pubs_to_add.append(
                                format_resource_authorized_key(p, entry_attrs, key_name=kref)
                            )
                except Exception:
                    pass
            _sync_user_ipasshpubkey(ldap, parent_dn, add_keys=pubs_to_add)
        _annotate_entry(entry_attrs)
        return dn


@register()
class usersshresource_mod(LDAPUpdate):
    __doc__ = _("Modify a user's SSH resource.")
    msg_summary = _('Modified user SSH resource "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys, **options):
        # Prevent changing ownership via --setattr
        if "ipasshresourceowner" in entry_attrs:
            raise errors.ValidationError(
                name="ipasshresourceowner",
                error=_("Resource owner cannot be modified."),
            )

        existing = ldap.get_entry(
            dn,
            ["ipasshresourceprofile", "ipasshresourcepreset", "ipasshresourcehost"],
        )
        profile = _first_val(
            entry_attrs,
            "ipasshresourceprofile",
            _first_val(existing, "ipasshresourceprofile", "ed25519"),
        )
        preset = resolve_preset(
            _first_val(entry_attrs, "ipasshresourcepreset", _first_val(existing, "ipasshresourcepreset")),
            _first_val(entry_attrs, "ipasshresourcehost", _first_val(existing, "ipasshresourcehost")),
        )
        try:
            validate_profile_for_preset(profile, preset)
        except ValueError as exc:
            raise errors.ValidationError(name="profile", error=str(exc)) from exc

        if "ipasshresourcekeyref" in entry_attrs:
            key_refs = entry_attrs.get("ipasshresourcekeyref") or []
            if isinstance(key_refs, str):
                key_refs = [key_refs]
            for kref in key_refs:
                kdn = _key_dn(self, *keys[:-1], kref)
                try:
                    kentry = ldap.get_entry(kdn, ["ipasshkeyprofile"])
                except Exception as exc:
                    raise errors.ValidationError(
                        name="key",
                        error=_("Referenced reusable key '%(key)s' does not exist for this user.") % {"key": kref},
                    ) from exc
                kprof = _first_val(kentry, "ipasshkeyprofile", "ed25519")
                try:
                    validate_profile_for_preset(kprof, preset)
                except ValueError as exc:
                    raise errors.ValidationError(name="key", error=f"Key '{kref}': {exc}") from exc

        active_pub = _first_val(entry_attrs, "ipasshresourceactivepubkey")
        if active_pub:
            try:
                info = validate_pubkey_strength(active_pub, profile=profile)
            except ValueError as exc:
                raise errors.ValidationError(name="activepubkey", error=str(exc)) from exc
            entry_attrs["ipasshresourceactivepubkey"] = info["normalized"]
            entry_attrs["ipasshresourceactivekeycreated"] = utc_now()

        pending_pub = _first_val(entry_attrs, "ipasshresourcependingpubkey")
        if pending_pub:
            try:
                info = validate_pubkey_strength(pending_pub, profile=profile)
            except ValueError as exc:
                raise errors.ValidationError(name="pendingpubkey", error=str(exc)) from exc
            entry_attrs["ipasshresourcependingpubkey"] = info["normalized"]
            entry_attrs["ipasshresourcependingkeycreated"] = utc_now()

        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        if _first_val(entry_attrs, "ipasshresourcedeploymethod") == "ipa":
            parent_dn = _parent_dn(self, *keys[:-1])
            pubs_to_add: List[str] = []
            active_pub = _first_val(entry_attrs, "ipasshresourceactivepubkey")
            if active_pub:
                pubs_to_add.append(format_resource_authorized_key(active_pub, entry_attrs))
            for kref in (entry_attrs.get("ipasshresourcekeyref") or []):
                kdn = _key_dn(self, *keys[:-1], kref)
                try:
                    kentry = ldap.get_entry(kdn, ["ipasshkeyactivepubkey", "ipasshkeypendingpubkey"])
                    for attr in ("ipasshkeyactivepubkey", "ipasshkeypendingpubkey"):
                        p = _first_val(kentry, attr)
                        if p:
                            pubs_to_add.append(
                                format_resource_authorized_key(p, entry_attrs, key_name=kref)
                            )
                except Exception:
                    pass
            _sync_user_ipasshpubkey(ldap, parent_dn, add_keys=pubs_to_add)
        _annotate_entry(entry_attrs)
        return dn


@register()
class usersshresource_del(LDAPDelete):
    __doc__ = _("Delete a user's SSH resource.")
    msg_summary = _('Deleted user SSH resource "%(value)s"')

    def pre_callback(self, ldap, dn, *keys, **options):
        try:
            existing = ldap.get_entry(
                dn,
                [
                    "ipasshresourcedeploymethod",
                    "ipasshresourceforcedcommand",
                    "ipasshresourcekeyoptions",
                    "ipasshresourceactivepubkey",
                    "ipasshresourcependingpubkey",
                ],
            )
        except Exception:
            return dn
        if _first_val(existing, "ipasshresourcedeploymethod") == "ipa":
            parent_dn = _parent_dn(self, *keys[:-1])
            to_remove = [
                format_resource_authorized_key(p, existing)
                for p in (
                    _first_val(existing, "ipasshresourceactivepubkey"),
                    _first_val(existing, "ipasshresourcependingpubkey"),
                )
                if p
            ]
            _sync_user_ipasshpubkey(ldap, parent_dn, remove_keys=to_remove, exclude_dn=dn)
        return dn


@register()
class usersshresource_show(LDAPRetrieve):
    __doc__ = _("Display information about a user's SSH resource.")

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        _annotate_entry(entry_attrs)
        return dn


@register()
class usersshresource_find(LDAPSearch):
    __doc__ = _("Search for SSH resources belonging to a user.")
    msg_summary = _("%(count)d user SSH resource(s) matched")

    def post_callback(self, ldap, entries, truncated, *args, **options):
        for entry in entries:
            _annotate_entry(entry)
        return truncated


@register()
class usersshresource_rotate(LDAPQuery):
    __doc__ = _(
        "Phase 1 of zero-downtime upgrade: attach a new pending public key "
        "while keeping the existing active key intact."
    )
    has_output = output.standard_entry
    msg_summary = _('Started dual-key rotation for "%(value)s"')

    takes_options = (
        Str(
            "pubkey",
            _validate_pubkey_param,
            label=_("New SSH public key"),
        ),
        StrEnum(
            "profile?",
            label=_("Target key strength profile"),
            values=("ed25519", "ed25519-sk", "pq-hybrid", "rsa-legacy"),
        ),
    )

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)

        if _first_val(entry, "ipasshresourcependingpubkey"):
            raise errors.ValidationError(
                name="pubkey",
                error=_(
                    "A rotation is already in progress for this resource. "
                    "Run usersshresource-finalize or usersshresource-rollback first."
                ),
            )

        target_profile = options.get("profile") or _first_val(entry, "ipasshresourceprofile", "ed25519")
        preset = resolve_preset(
            _first_val(entry, "ipasshresourcepreset"),
            _first_val(entry, "ipasshresourcehost"),
        )
        try:
            validate_profile_for_preset(target_profile, preset)
        except ValueError as exc:
            raise errors.ValidationError(name="profile", error=str(exc)) from exc

        try:
            info = validate_pubkey_strength(options["pubkey"], profile=target_profile)
        except ValueError as exc:
            raise errors.ValidationError(name="pubkey", error=str(exc)) from exc

        entry["ipasshresourceprofile"] = [target_profile]
        entry["ipasshresourcependingpubkey"] = [info["normalized"]]
        entry["ipasshresourcependingkeycreated"] = [utc_now()]
        ldap.update_entry(entry)

        if _first_val(entry, "ipasshresourcedeploymethod") == "ipa":
            parent_dn = _parent_dn(self, *keys[:-1])
            _sync_user_ipasshpubkey(
                ldap,
                parent_dn,
                add_keys=[format_resource_authorized_key(info["normalized"], entry)],
            )

        _annotate_entry(entry)
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


@register()
class usersshresource_finalize(LDAPQuery):
    __doc__ = _(
        "Phase 3 of zero-downtime upgrade: promote pending public key to active "
        "and record the retired key fingerprint."
    )
    has_output = output.standard_entry
    msg_summary = _('Finalized key rotation for "%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)

        pending_pub = _first_val(entry, "ipasshresourcependingpubkey")
        if not pending_pub:
            raise errors.ValidationError(
                name="cn",
                error=_("No pending rotation to finalize for this resource."),
            )

        now = utc_now()
        old_pub = _first_val(entry, "ipasshresourceactivepubkey")
        retired = list(entry.get("ipasshresourceretiredkeyfp") or [])
        if old_pub:
            try:
                old_info = parse_and_inspect_pubkey(old_pub)
                retired.append(f"{old_info['fingerprint']} ({old_info['key_type']}) @ {now.isoformat()}")
            except ValueError:
                retired.append(f"<unparseable> @ {now.isoformat()}")

        pending_created = _first_val(entry, "ipasshresourcependingkeycreated") or now
        entry["ipasshresourceactivepubkey"] = [pending_pub]
        entry["ipasshresourceactivekeycreated"] = [pending_created]
        entry["ipasshresourcependingpubkey"] = []
        entry["ipasshresourcependingkeycreated"] = []
        if retired:
            entry["ipasshresourceretiredkeyfp"] = retired
        ldap.update_entry(entry)

        if _first_val(entry, "ipasshresourcedeploymethod") == "ipa":
            parent_dn = _parent_dn(self, *keys[:-1])
            _sync_user_ipasshpubkey(
                ldap,
                parent_dn,
                add_keys=[format_resource_authorized_key(pending_pub, entry)],
                remove_keys=[format_resource_authorized_key(old_pub, entry)] if old_pub else [],
            )

        _annotate_entry(entry)
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


@register()
class usersshresource_rollback(LDAPQuery):
    __doc__ = _("Abort a pending key rotation while keeping the active key intact.")
    has_output = output.standard_entry
    msg_summary = _('Rolled back pending key rotation for "%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)

        pending_pub = _first_val(entry, "ipasshresourcependingpubkey")
        if not pending_pub:
            raise errors.ValidationError(
                name="cn",
                error=_("No pending rotation to roll back for this resource."),
            )

        entry["ipasshresourcependingpubkey"] = []
        entry["ipasshresourcependingkeycreated"] = []
        ldap.update_entry(entry)

        if _first_val(entry, "ipasshresourcedeploymethod") == "ipa":
            parent_dn = _parent_dn(self, *keys[:-1])
            _sync_user_ipasshpubkey(
                ldap,
                parent_dn,
                remove_keys=[format_resource_authorized_key(pending_pub, entry)],
            )

        _annotate_entry(entry)
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


@register()
class usersshresource_audit(LDAPQuery):
    __doc__ = _("Audit a user's SSH resources against key strength, profile, and age policy.")

    takes_args = ()
    takes_options = (
        Int(
            "max_age_days?",
            label=_("Maximum key age in days"),
            minvalue=1,
            default=DEFAULT_MAX_AGE_DAYS,
            autofill=True,
        ),
        Int(
            "min_rsa_bits?",
            label=_("Minimum RSA key size in bits"),
            minvalue=2048,
            default=DEFAULT_MIN_RSA_BITS,
            autofill=True,
        ),
    )

    has_output = (
        output.summary,
        output.Output("result", dict, doc=_("Mapping of resource name to audit findings")),
    )

    def get_args(self):
        # Accept only the ancestor primary key(s) (e.g. uid, or idview + ipaanchoruuid)
        for key in self.obj.get_ancestor_primary_keys():
            yield key

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        parent_dn = _parent_dn(self, *keys)
        entries = _find_entries_or_empty(
            ldap,
            filter="(objectclass=ipaUserSshResource)",
            attrs_list=self.obj.default_attributes,
            base_dn=parent_dn,
            scope=ldap.SCOPE_ONELEVEL,
        )
        key_list = _find_entries_or_empty(
            ldap,
            filter="(objectclass=ipaUserSshKey)",
            attrs_list=usersshkey.default_attributes,
            base_dn=parent_dn,
            scope=ldap.SCOPE_ONELEVEL,
        )
        key_map = {str(_first_val(k, "cn", "")): k for k in key_list}

        report: Dict[str, List[str]] = {}
        issue_count = 0
        for entry in entries:
            name = str(_first_val(entry, "cn", ""))
            findings = audit_resource_entry(
                entry,
                max_age_days=options["max_age_days"],
                min_rsa_bits=options["min_rsa_bits"],
                key_entries=key_map,
            )
            report[name] = findings or ["OK"]
            if findings:
                issue_count += 1

        return {
            "result": report,
            "summary": _(
                "Audited %(total)d resource(s): %(issues)d with findings"
            ) % {"total": len(report), "issues": issue_count},
        }


@register()
class usersshresource_sshconfig(LDAPQuery):
    __doc__ = _("Generate an OpenSSH client config snippet for a user's SSH resources.")

    takes_args = ()
    takes_options = (
        Str(
            "key_dir?",
            _validate_single_line,
            label=_("Local private key directory"),
            default="~/.ssh/keymgr/keys",
            autofill=True,
        ),
    )

    has_output = (
        output.Output("result", str, doc=_("Generated OpenSSH client config")),
    )

    def get_args(self):
        for key in self.obj.get_ancestor_primary_keys():
            yield key

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        parent_dn = _parent_dn(self, *keys)
        entries = _find_entries_or_empty(
            ldap,
            filter="(objectclass=ipaUserSshResource)",
            attrs_list=self.obj.default_attributes,
            base_dn=parent_dn,
            scope=ldap.SCOPE_ONELEVEL,
        )
        key_list = _find_entries_or_empty(
            ldap,
            filter="(objectclass=ipaUserSshKey)",
            attrs_list=usersshkey.default_attributes,
            base_dn=parent_dn,
            scope=ldap.SCOPE_ONELEVEL,
        )
        key_map = {str(_first_val(k, "cn", "")): k for k in key_list}
        cfg = render_user_ssh_config(entries, key_dir=options["key_dir"], key_entries=key_map)
        return {"result": cfg}


# ---------------------------------------------------------------------------
# Reusable Per-User SSH Key Object (shared across multiple resources)
# ---------------------------------------------------------------------------

def _annotate_key_entry(entry: Dict[str, Any]) -> None:
    active_pub = _first_val(entry, "ipasshkeyactivepubkey")
    pending_pub = _first_val(entry, "ipasshkeypendingpubkey")
    if active_pub:
        try:
            info = parse_and_inspect_pubkey(active_pub)
            entry["activekeyfingerprint"] = [f"{info['fingerprint']} ({info['key_type']})"]
        except ValueError:
            entry["activekeyfingerprint"] = ["<invalid key>"]
    if pending_pub:
        try:
            info = parse_and_inspect_pubkey(pending_pub)
            entry["pendingkeyfingerprint"] = [f"{info['fingerprint']} ({info['key_type']})"]
        except ValueError:
            entry["pendingkeyfingerprint"] = ["<invalid key>"]
        entry["rotationstate"] = ["rotating (dual-key)"]
    else:
        entry["rotationstate"] = ["active"]


@register()
class usersshkey(LDAPObject):
    """Reusable per-user SSH public key that can be attached to multiple resources."""

    parent_object = "user"
    object_name = _("user SSH key")
    object_name_plural = _("user SSH keys")
    object_class = ["ipaUserSshKey"]
    permission_filter_objectclasses = ["ipaUserSshKey"]
    search_attributes = ["cn", "description", "ipasshkeyprofile"]
    default_attributes = [
        "cn",
        "description",
        "ipasshkeyowner",
        "ipasshkeyprofile",
        "ipasshkeysyncipa",
        "ipasshkeystorage",
        "ipasshkeypkcs11provider",
        "ipasshkeypkcs11uri",
        "ipasshkeyactivepubkey",
        "ipasshkeyactivekeycreated",
        "ipasshkeypendingpubkey",
        "ipasshkeypendingkeycreated",
        "ipasshkeyretiredkeyfp",
        "ipasshkeycert",
        "ipasshkeycertca",
        "ipasshkeycertvalidbefore",
    ]
    managed_permissions = {
        "System: Read User SSH Keys": {
            "ipapermright": {"read", "search", "compare"},
            "ipapermdefaultattr": {
                "cn",
                "objectclass",
                "description",
                "ipasshkeyowner",
                "ipasshkeyprofile",
                "ipasshkeysyncipa",
                "ipasshkeystorage",
                "ipasshkeypkcs11provider",
                "ipasshkeypkcs11uri",
                "ipasshkeyactivepubkey",
                "ipasshkeyactivekeycreated",
                "ipasshkeypendingpubkey",
                "ipasshkeypendingkeycreated",
                "ipasshkeyretiredkeyfp",
                "ipasshkeycert",
                "ipasshkeycertca",
                "ipasshkeycertvalidbefore",
            },
            "default_privileges": {"User Administrators"},
        },
        "System: Manage User SSH Keys": {
            "ipapermright": {"add", "delete", "write"},
            "ipapermdefaultattr": {
                "cn",
                "objectclass",
                "description",
                "ipasshkeyowner",
                "ipasshkeyprofile",
                "ipasshkeysyncipa",
                "ipasshkeystorage",
                "ipasshkeypkcs11provider",
                "ipasshkeypkcs11uri",
                "ipasshkeyactivepubkey",
                "ipasshkeyactivekeycreated",
                "ipasshkeypendingpubkey",
                "ipasshkeypendingkeycreated",
                "ipasshkeyretiredkeyfp",
                "ipasshkeycert",
                "ipasshkeycertca",
                "ipasshkeycertvalidbefore",
            },
            "default_privileges": {"User Administrators"},
        },
    }

    label = _("User SSH Keys")
    label_singular = _("User SSH Key")

    takes_params = (
        Str(
            "cn",
            _validate_resource_name,
            cli_name="name",
            label=_("Key name"),
            primary_key=True,
        ),
        Str(
            "description?",
            cli_name="desc",
            label=_("Description"),
        ),
        StrEnum(
            "ipasshkeyprofile?",
            cli_name="profile",
            label=_("Key strength profile"),
            values=("ed25519", "ed25519-sk", "pq-hybrid", "rsa-legacy"),
            default="ed25519",
            autofill=True,
        ),
        Bool(
            "ipasshkeysyncipa?",
            cli_name="syncipa",
            label=_("Sync to user ipasshpubkey (SSSD)"),
            default=False,
        ),
        StrEnum(
            "ipasshkeystorage?",
            cli_name="storage",
            label=_("Key backing storage"),
            values=("file", "pkcs11"),
            default="file",
            autofill=True,
        ),
        Str(
            "ipasshkeypkcs11provider?",
            _validate_single_line,
            cli_name="pkcs11provider",
            label=_("PKCS#11 provider library path"),
        ),
        Str(
            "ipasshkeypkcs11uri?",
            _validate_single_line,
            cli_name="pkcs11uri",
            label=_("PKCS#11 token URI"),
        ),
        Str(
            "ipasshkeyactivepubkey",
            _validate_pubkey_param,
            cli_name="activepubkey",
            label=_("Active SSH public key"),
        ),
        Str(
            "ipasshkeypendingpubkey?",
            _validate_pubkey_param,
            cli_name="pendingpubkey",
            label=_("Pending SSH public key"),
            flags={"no_create"},
        ),
        Str(
            "activekeyfingerprint?",
            label=_("Active key fingerprint"),
            flags={"no_create", "no_update", "no_search"},
        ),
        Str(
            "pendingkeyfingerprint?",
            label=_("Pending key fingerprint"),
            flags={"no_create", "no_update", "no_search"},
        ),
        Str(
            "rotationstate?",
            label=_("Rotation state"),
            flags={"no_create", "no_update", "no_search"},
        ),
    )


@register()
class usersshkey_add(LDAPCreate):
    __doc__ = _("Add a reusable SSH public key under an IPA user.")
    msg_summary = _('Added reusable user SSH key "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys, **options):
        parent_dn = _parent_dn(self, *keys[:-1])
        entry_attrs["ipasshkeyowner"] = parent_dn
        storage = _first_val(entry_attrs, "ipasshkeystorage", "file")
        if storage == "pkcs11" and not _first_val(entry_attrs, "ipasshkeypkcs11provider"):
            raise errors.ValidationError(
                name="pkcs11provider",
                error=_("PKCS#11 provider library path is required when storage is 'pkcs11'."),
            )
        profile = _first_val(entry_attrs, "ipasshkeyprofile", "ed25519")
        active_pub = _first_val(entry_attrs, "ipasshkeyactivepubkey")
        try:
            info = validate_pubkey_strength(active_pub, profile=profile)
        except ValueError as exc:
            raise errors.ValidationError(name="activepubkey", error=str(exc)) from exc
        entry_attrs["ipasshkeyactivepubkey"] = info["normalized"]
        entry_attrs["ipasshkeyactivekeycreated"] = utc_now()
        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        if _is_truthy(_first_val(entry_attrs, "ipasshkeysyncipa", False)):
            parent_dn = _parent_dn(self, *keys[:-1])
            active_pub = _first_val(entry_attrs, "ipasshkeyactivepubkey")
            if active_pub:
                _sync_user_ipasshpubkey(ldap, parent_dn, add_keys=[active_pub])
        _annotate_key_entry(entry_attrs)
        return dn


@register()
class usersshkey_mod(LDAPUpdate):
    __doc__ = _("Modify a reusable user SSH key.")
    msg_summary = _('Modified reusable user SSH key "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys, **options):
        if "ipasshkeyowner" in entry_attrs:
            raise errors.ValidationError(
                name="ipasshkeyowner",
                error=_("Key owner cannot be modified."),
            )
        existing = ldap.get_entry(dn, ["ipasshkeyprofile"])
        profile = _first_val(
            entry_attrs,
            "ipasshkeyprofile",
            _first_val(existing, "ipasshkeyprofile", "ed25519"),
        )
        active_pub = _first_val(entry_attrs, "ipasshkeyactivepubkey")
        if active_pub:
            try:
                info = validate_pubkey_strength(active_pub, profile=profile)
            except ValueError as exc:
                raise errors.ValidationError(name="activepubkey", error=str(exc)) from exc
            entry_attrs["ipasshkeyactivepubkey"] = info["normalized"]
            entry_attrs["ipasshkeyactivekeycreated"] = utc_now()
        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        if _is_truthy(_first_val(entry_attrs, "ipasshkeysyncipa", False)):
            parent_dn = _parent_dn(self, *keys[:-1])
            active_pub = _first_val(entry_attrs, "ipasshkeyactivepubkey")
            if active_pub:
                _sync_user_ipasshpubkey(ldap, parent_dn, add_keys=[active_pub])
        _annotate_key_entry(entry_attrs)
        return dn


@register()
class usersshkey_del(LDAPDelete):
    __doc__ = _("Delete a reusable user SSH key.")
    msg_summary = _('Deleted reusable user SSH key "%(value)s"')

    def pre_callback(self, ldap, dn, *keys, **options):
        parent_dn = _parent_dn(self, *keys[:-1])
        # Prevent deleting a reusable key while resources still reference it
        res_entries = _find_entries_or_empty(
            ldap,
            filter="(objectclass=ipaUserSshResource)",
            attrs_list=["cn", "ipasshresourcekeyref"],
            base_dn=parent_dn,
            scope=ldap.SCOPE_ONELEVEL,
        )
        referencing = [
            str(_first_val(r, "cn", ""))
            for r in res_entries
            if keys[-1] in (r.get("ipasshresourcekeyref") or [])
        ]
        if referencing:
            raise errors.ValidationError(
                name="cn",
                error=_(
                    "Reusable key '%(key)s' is still referenced by resource(s): %(res)s. "
                    "Remove the key reference from those resources first."
                ) % {"key": keys[-1], "res": ", ".join(sorted(referencing))},
            )

        try:
            existing = ldap.get_entry(
                dn,
                ["ipasshkeysyncipa", "ipasshkeyactivepubkey", "ipasshkeypendingpubkey"],
            )
        except Exception:
            return dn
        if _key_is_ipa_synced(ldap, parent_dn, keys[-1], existing):
            to_remove = [
                p for p in (
                    _first_val(existing, "ipasshkeyactivepubkey"),
                    _first_val(existing, "ipasshkeypendingpubkey"),
                )
                if p
            ]
            _sync_user_ipasshpubkey(ldap, parent_dn, remove_keys=to_remove, exclude_dn=dn)
        return dn


@register()
class usersshkey_show(LDAPRetrieve):
    __doc__ = _("Display information about a reusable user SSH key.")

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        _annotate_key_entry(entry_attrs)
        return dn


@register()
class usersshkey_find(LDAPSearch):
    __doc__ = _("Search for reusable SSH keys belonging to a user.")
    msg_summary = _("%(count)d user SSH key(s) matched")

    def post_callback(self, ldap, entries, truncated, *args, **options):
        for entry in entries:
            _annotate_key_entry(entry)
        return truncated


@register()
class usersshkey_rotate(LDAPQuery):
    __doc__ = _("Start zero-downtime dual-key rotation for a reusable SSH key across all resources using it.")
    has_output = output.standard_entry
    msg_summary = _('Started dual-key rotation for reusable key "%(value)s"')

    takes_options = (
        Str("pubkey", _validate_pubkey_param, label=_("New SSH public key")),
        StrEnum(
            "profile?",
            label=_("Target key strength profile"),
            values=("ed25519", "ed25519-sk", "pq-hybrid", "rsa-legacy"),
        ),
    )

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)
        if _first_val(entry, "ipasshkeypendingpubkey"):
            raise errors.ValidationError(
                name="pubkey",
                error=_("A rotation is already in progress for this reusable key."),
            )

        target_profile = options.get("profile") or _first_val(entry, "ipasshkeyprofile", "ed25519")
        # Ensure every resource referencing this reusable key supports target_profile
        parent_dn = _parent_dn(self, *keys[:-1])
        res_entries = _find_entries_or_empty(
            ldap,
            filter="(objectclass=ipaUserSshResource)",
            attrs_list=["cn", "ipasshresourcepreset", "ipasshresourcehost", "ipasshresourcekeyref"],
            base_dn=parent_dn,
            scope=ldap.SCOPE_ONELEVEL,
        )
        for res in res_entries:
            if keys[-1] in (res.get("ipasshresourcekeyref") or []):
                preset = resolve_preset(
                    _first_val(res, "ipasshresourcepreset"),
                    _first_val(res, "ipasshresourcehost"),
                )
                try:
                    validate_profile_for_preset(target_profile, preset)
                except ValueError as exc:
                    rname = _first_val(res, "cn", "")
                    raise errors.ValidationError(
                        name="profile",
                        error=f"Resource '{rname}' uses key '{keys[-1]}': {exc}",
                    ) from exc

        try:
            info = validate_pubkey_strength(options["pubkey"], profile=target_profile)
        except ValueError as exc:
            raise errors.ValidationError(name="pubkey", error=str(exc)) from exc

        entry["ipasshkeyprofile"] = [target_profile]
        entry["ipasshkeypendingpubkey"] = [info["normalized"]]
        entry["ipasshkeypendingkeycreated"] = [utc_now()]
        ldap.update_entry(entry)

        if _key_is_ipa_synced(ldap, parent_dn, keys[-1], entry):
            _sync_user_ipasshpubkey(ldap, parent_dn, add_keys=[info["normalized"]])

        _annotate_key_entry(entry)
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


@register()
class usersshkey_finalize(LDAPQuery):
    __doc__ = _("Finalize rotation of a reusable SSH key across all resources using it.")
    has_output = output.standard_entry
    msg_summary = _('Finalized rotation for reusable key "%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)
        pending_pub = _first_val(entry, "ipasshkeypendingpubkey")
        if not pending_pub:
            raise errors.ValidationError(
                name="cn",
                error=_("No pending rotation to finalize for this reusable key."),
            )

        now = utc_now()
        old_pub = _first_val(entry, "ipasshkeyactivepubkey")
        retired = list(entry.get("ipasshkeyretiredkeyfp") or [])
        if old_pub:
            try:
                old_info = parse_and_inspect_pubkey(old_pub)
                retired.append(f"{old_info['fingerprint']} ({old_info['key_type']}) @ {now.isoformat()}")
            except ValueError:
                retired.append(f"<unparseable> @ {now.isoformat()}")

        pending_created = _first_val(entry, "ipasshkeypendingkeycreated") or now
        entry["ipasshkeyactivepubkey"] = [pending_pub]
        entry["ipasshkeyactivekeycreated"] = [pending_created]
        entry["ipasshkeypendingpubkey"] = []
        entry["ipasshkeypendingkeycreated"] = []
        if retired:
            entry["ipasshkeyretiredkeyfp"] = retired
        ldap.update_entry(entry)

        if hasattr(self, "api") and self.api is not None:
            parent_dn = _parent_dn(self, *keys[:-1])
            if _key_is_ipa_synced(ldap, parent_dn, keys[-1], entry):
                _sync_user_ipasshpubkey(
                    ldap,
                    parent_dn,
                    add_keys=[pending_pub],
                    remove_keys=[old_pub] if old_pub else [],
                )

        _annotate_key_entry(entry)
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


@register()
class usersshkey_rollback(LDAPQuery):
    __doc__ = _("Roll back a pending rotation of a reusable SSH key.")
    has_output = output.standard_entry
    msg_summary = _('Rolled back pending rotation for reusable key "%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)
        pending_pub = _first_val(entry, "ipasshkeypendingpubkey")
        if not pending_pub:
            raise errors.ValidationError(
                name="cn",
                error=_("No pending rotation to roll back for this reusable key."),
            )

        entry["ipasshkeypendingpubkey"] = []
        entry["ipasshkeypendingkeycreated"] = []
        ldap.update_entry(entry)

        if hasattr(self, "api") and self.api is not None:
            parent_dn = _parent_dn(self, *keys[:-1])
            if _key_is_ipa_synced(ldap, parent_dn, keys[-1], entry):
                _sync_user_ipasshpubkey(ldap, parent_dn, remove_keys=[pending_pub])

        _annotate_key_entry(entry)
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


@register()
class usersshkey_setcert(LDAPQuery):
    __doc__ = _("Attach a signed OpenSSH user certificate (-cert.pub) to a reusable SSH key.")
    has_output = output.standard_entry
    msg_summary = _('Attached SSH certificate to reusable key "%(value)s"')

    takes_options = (
        Str("cert", label=_("Signed OpenSSH user certificate (-cert.pub)")),
        Str("ca?", _validate_resource_name, label=_("Signing SSH CA name (ipaSshCA)")),
    )

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)

        try:
            cinfo = parse_openssh_cert(options["cert"])
        except ValueError as exc:
            raise errors.ValidationError(name="cert", error=str(exc)) from exc

        if cinfo["cert_type"] != "user":
            raise errors.ValidationError(
                name="cert",
                error=_("Expected a user certificate, got '%(ctype)s' certificate.") % {"ctype": cinfo["cert_type"]},
            )

        entry["ipasshkeycert"] = [cinfo["normalized"]]
        if options.get("ca"):
            entry["ipasshkeycertca"] = [options["ca"]]
        if cinfo["valid_before"] is not None:
            entry["ipasshkeycertvalidbefore"] = [cinfo["valid_before"]]
        else:
            entry["ipasshkeycertvalidbefore"] = []
        ldap.update_entry(entry)

        _annotate_key_entry(entry)
        entry["certserial"] = [str(cinfo["serial"])]
        entry["certprincipals"] = cinfo["principals"]
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


# ---------------------------------------------------------------------------
# Trusted SSH Certificate Authorities (public keys only; zero-downtime rollover)
# ---------------------------------------------------------------------------

def _annotate_ca_entry(entry: Dict[str, Any]) -> None:
    active_pub = _first_val(entry, "ipasshcaactivepubkey")
    pending_pub = _first_val(entry, "ipasshcapendingpubkey")
    if active_pub:
        try:
            info = parse_and_inspect_pubkey(active_pub)
            entry["activekeyfingerprint"] = [f"{info['fingerprint']} ({info['key_type']})"]
        except ValueError:
            entry["activekeyfingerprint"] = ["<invalid key>"]
    if pending_pub:
        try:
            info = parse_and_inspect_pubkey(pending_pub)
            entry["pendingkeyfingerprint"] = [f"{info['fingerprint']} ({info['key_type']})"]
        except ValueError:
            entry["pendingkeyfingerprint"] = ["<invalid key>"]
        entry["rotationstate"] = ["rotating (dual-CA)"]
    else:
        entry["rotationstate"] = ["active"]


@register()
class sshca(LDAPObject):
    """Trusted SSH Certificate Authority public key (never stores CA private keys)."""

    container_dn = DN(("cn", "sshcas"), ("cn", "etc"))
    object_name = _("SSH Certificate Authority")
    object_name_plural = _("SSH Certificate Authorities")
    object_class = ["ipaSshCA"]
    permission_filter_objectclasses = ["ipaSshCA"]
    search_attributes = ["cn", "description", "ipasshcatype", "ipasshcaprofile"]
    default_attributes = [
        "cn",
        "description",
        "ipasshcatype",
        "ipasshcaprofile",
        "ipasshcaactivepubkey",
        "ipasshcapendingpubkey",
        "ipasshcaretiredkeyfp",
    ]
    managed_permissions = {
        "System: Read SSH CAs": {
            "ipapermbindruletype": "all",
            "ipapermright": {"read", "search", "compare"},
            "ipapermdefaultattr": {
                "cn",
                "objectclass",
                "description",
                "ipasshcatype",
                "ipasshcaprofile",
                "ipasshcaactivepubkey",
                "ipasshcapendingpubkey",
                "ipasshcaretiredkeyfp",
            },
        },
        "System: Manage SSH CAs": {
            "ipapermright": {"add", "delete", "write"},
            "ipapermdefaultattr": {
                "cn",
                "objectclass",
                "description",
                "ipasshcatype",
                "ipasshcaprofile",
                "ipasshcaactivepubkey",
                "ipasshcapendingpubkey",
                "ipasshcaretiredkeyfp",
            },
            "default_privileges": {"Host Administrators"},
        },
    }

    label = _("SSH Certificate Authorities")
    label_singular = _("SSH Certificate Authority")

    takes_params = (
        Str("cn", _validate_resource_name, cli_name="name", label=_("CA name"), primary_key=True),
        Str("description?", cli_name="desc", label=_("Description")),
        StrEnum(
            "ipasshcatype",
            cli_name="catype",
            label=_("CA type"),
            values=("user", "host"),
            default="user",
            autofill=True,
        ),
        StrEnum(
            "ipasshcaprofile?",
            cli_name="profile",
            label=_("CA key strength profile"),
            values=("ed25519", "ed25519-sk", "pq-hybrid", "rsa-legacy"),
            default="ed25519",
            autofill=True,
        ),
        Str(
            "ipasshcaactivepubkey",
            _validate_pubkey_param,
            cli_name="pubkey",
            label=_("Active CA public key"),
        ),
        Str(
            "ipasshcapendingpubkey?",
            _validate_pubkey_param,
            cli_name="pendingpubkey",
            label=_("Pending CA public key"),
            flags={"no_create"},
        ),
    )


@register()
class sshca_add(LDAPCreate):
    __doc__ = _("Register a trusted SSH Certificate Authority public key.")
    msg_summary = _('Added SSH CA "%(value)s"')

    def pre_callback(self, ldap, dn, entry_attrs, attrs_list, *keys, **options):
        profile = _first_val(entry_attrs, "ipasshcaprofile", "ed25519")
        pub = _first_val(entry_attrs, "ipasshcaactivepubkey")
        try:
            info = validate_pubkey_strength(pub, profile=profile)
        except ValueError as exc:
            raise errors.ValidationError(name="pubkey", error=str(exc)) from exc
        entry_attrs["ipasshcaactivepubkey"] = info["normalized"]
        return dn

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        _annotate_ca_entry(entry_attrs)
        return dn


@register()
class sshca_mod(LDAPUpdate):
    __doc__ = _("Modify a trusted SSH Certificate Authority.")
    msg_summary = _('Modified SSH CA "%(value)s"')

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        _annotate_ca_entry(entry_attrs)
        return dn


@register()
class sshca_del(LDAPDelete):
    __doc__ = _("Delete a trusted SSH Certificate Authority.")
    msg_summary = _('Deleted SSH CA "%(value)s"')


@register()
class sshca_show(LDAPRetrieve):
    __doc__ = _("Display information about a trusted SSH CA.")

    def post_callback(self, ldap, dn, entry_attrs, *keys, **options):
        _annotate_ca_entry(entry_attrs)
        return dn


@register()
class sshca_find(LDAPSearch):
    __doc__ = _("Search for trusted SSH CAs.")
    msg_summary = _("%(count)d SSH CA(s) matched")

    def post_callback(self, ldap, entries, truncated, *args, **options):
        for entry in entries:
            _annotate_ca_entry(entry)
        return truncated


@register()
class sshca_rotate(LDAPQuery):
    __doc__ = _("Start zero-downtime dual-CA rollover by attaching a pending CA public key.")
    has_output = output.standard_entry
    msg_summary = _('Started dual-CA rotation for "%(value)s"')

    takes_options = (
        Str("pubkey", _validate_pubkey_param, label=_("New pending CA public key")),
        StrEnum(
            "profile?",
            label=_("Target CA key strength profile"),
            values=("ed25519", "ed25519-sk", "pq-hybrid", "rsa-legacy"),
        ),
    )

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)
        if _first_val(entry, "ipasshcapendingpubkey"):
            raise errors.ValidationError(
                name="pubkey",
                error=_("A CA rotation is already in progress. Run sshca-finalize or sshca-rollback first."),
            )
        target_profile = options.get("profile") or _first_val(entry, "ipasshcaprofile", "ed25519")
        try:
            info = validate_pubkey_strength(options["pubkey"], profile=target_profile)
        except ValueError as exc:
            raise errors.ValidationError(name="pubkey", error=str(exc)) from exc

        entry["ipasshcaprofile"] = [target_profile]
        entry["ipasshcapendingpubkey"] = [info["normalized"]]
        ldap.update_entry(entry)
        _annotate_ca_entry(entry)
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


@register()
class sshca_finalize(LDAPQuery):
    __doc__ = _("Promote pending SSH CA public key to active and log retired CA fingerprint.")
    has_output = output.standard_entry
    msg_summary = _('Finalized dual-CA rotation for "%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)
        pending_pub = _first_val(entry, "ipasshcapendingpubkey")
        if not pending_pub:
            raise errors.ValidationError(name="cn", error=_("No pending CA rotation to finalize."))

        old_pub = _first_val(entry, "ipasshcaactivepubkey")
        retired = list(entry.get("ipasshcaretiredkeyfp") or [])
        if old_pub:
            try:
                old_info = parse_and_inspect_pubkey(old_pub)
                retired.append(f"{old_info['fingerprint']} ({old_info['key_type']}) @ {utc_now().isoformat()}")
            except ValueError:
                retired.append(f"<unparseable> @ {utc_now().isoformat()}")

        entry["ipasshcaactivepubkey"] = [pending_pub]
        entry["ipasshcapendingpubkey"] = []
        if retired:
            entry["ipasshcaretiredkeyfp"] = retired
        ldap.update_entry(entry)
        _annotate_ca_entry(entry)
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


@register()
class sshca_rollback(LDAPQuery):
    __doc__ = _("Abort a pending SSH CA rotation.")
    has_output = output.standard_entry
    msg_summary = _('Rolled back pending CA rotation for "%(value)s"')

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)
        if not _first_val(entry, "ipasshcapendingpubkey"):
            raise errors.ValidationError(name="cn", error=_("No pending CA rotation to roll back."))
        entry["ipasshcapendingpubkey"] = []
        ldap.update_entry(entry)
        _annotate_ca_entry(entry)
        return {"result": _entry_to_result(entry, **options), "value": keys[-1]}


@register()
class sshca_trustedkeys(LDAPQuery):
    __doc__ = _("Export TrustedUserCAKeys or @cert-authority lines (includes both active and pending during rotation).")

    takes_options = (
        Str("pattern?", _validate_single_line, label=_("Host pattern for @cert-authority (host CAs)")),
    )
    has_output = (
        output.Output("result", str, doc=_("Trusted CA public key lines")),
    )

    def execute(self, *keys, **options):
        ldap = self.obj.backend
        dn = self.obj.get_dn(*keys)
        entry = ldap.get_entry(dn, self.obj.default_attributes)
        pubs: List[str] = []
        if _first_val(entry, "ipasshcapendingpubkey"):
            pubs.append(_first_val(entry, "ipasshcapendingpubkey"))
        if _first_val(entry, "ipasshcaactivepubkey"):
            pubs.append(_first_val(entry, "ipasshcaactivepubkey"))

        pattern = options.get("pattern")
        if pattern:
            lines = [f"@cert-authority {pattern} {p}" for p in pubs]
        else:
            lines = pubs
        return {"result": "\n".join(lines)}


@register()
class usersshresource_presets(Command):
    __doc__ = _(
        "Display predefined Git forge resource presets and their documented "
        "supported SSH key profiles."
    )
    has_output = (
        output.summary,
        output.Output("result", dict, doc=_("Mapping of preset name to preset metadata")),
    )

    def execute(self, **options):
        result: Dict[str, Dict[str, Any]] = {}
        for name, preset in RESOURCE_PRESETS.items():
            result[name] = {
                "display_name": preset.display_name,
                "hostnames": list(preset.hostnames),
                "default_user": preset.default_user,
                "default_port": preset.default_port,
                "deploy_method": preset.deploy_method,
                "supported_profiles": list(preset.supported_profiles),
                "recommended_profile": preset.recommended_profile,
                "keys_ui_url": preset.keys_ui_url,
                "docs_url": preset.docs_url,
                "notes": preset.notes,
            }
        return {
            "result": result,
            "summary": _("%(count)d predefined resource preset(s) available") % {"count": len(result)},
        }


# ---------------------------------------------------------------------------
# ID User Override SSH Keys, Certificates & Resources
# ---------------------------------------------------------------------------

@register()
class idoverrideusersshkey(usersshkey):
    """Per-ID-override reusable SSH public key and certificate lifecycle object."""

    parent_object = "idoverrideuser"
    object_name = _("ID override user SSH key")
    object_name_plural = _("ID override user SSH keys")
    label = _("ID Override User SSH Keys")
    label_singular = _("ID Override User SSH Key")
    managed_permissions = {
        "System: Read ID Override User SSH Keys": {
            "ipapermright": {"read", "search", "compare"},
            "ipapermdefaultattr": {
                "cn",
                "description",
                "objectclass",
                "ipasshkeyowner",
                "ipasshkeyprofile",
                "ipasshkeysyncipa",
                "ipasshkeystorage",
                "ipasshkeypkcs11provider",
                "ipasshkeypkcs11uri",
                "ipasshkeyactivepubkey",
                "ipasshkeyactivekeycreated",
                "ipasshkeypendingpubkey",
                "ipasshkeypendingkeycreated",
                "ipasshkeyretiredkeyfp",
                "ipasshkeycert",
                "ipasshkeycertca",
                "ipasshkeycertvalidbefore",
            },
            "default_privileges": {"User Administrators"},
        },
        "System: Manage ID Override User SSH Keys": {
            "ipapermright": {"add", "delete", "write"},
            "ipapermdefaultattr": {
                "cn",
                "description",
                "objectclass",
                "ipasshkeyowner",
                "ipasshkeyprofile",
                "ipasshkeysyncipa",
                "ipasshkeystorage",
                "ipasshkeypkcs11provider",
                "ipasshkeypkcs11uri",
                "ipasshkeyactivepubkey",
                "ipasshkeyactivekeycreated",
                "ipasshkeypendingpubkey",
                "ipasshkeypendingkeycreated",
                "ipasshkeyretiredkeyfp",
                "ipasshkeycert",
                "ipasshkeycertca",
                "ipasshkeycertvalidbefore",
            },
            "default_privileges": {"User Administrators"},
        },
    }


@register()
class idoverrideusersshkey_add(usersshkey_add):
    __doc__ = _("Add a reusable SSH public key under an ID user override.")


@register()
class idoverrideusersshkey_mod(usersshkey_mod):
    __doc__ = _("Modify a reusable ID override user SSH key.")


@register()
class idoverrideusersshkey_del(usersshkey_del):
    __doc__ = _("Delete a reusable ID override user SSH key.")


@register()
class idoverrideusersshkey_show(usersshkey_show):
    __doc__ = _("Display information about a reusable ID override user SSH key.")


@register()
class idoverrideusersshkey_find(usersshkey_find):
    __doc__ = _("Search for reusable SSH keys belonging to an ID user override.")


@register()
class idoverrideusersshkey_rotate(usersshkey_rotate):
    __doc__ = _("Start zero-downtime dual-key rotation for an ID override user SSH key.")


@register()
class idoverrideusersshkey_finalize(usersshkey_finalize):
    __doc__ = _("Finalize dual-key rotation for an ID override user SSH key.")


@register()
class idoverrideusersshkey_rollback(usersshkey_rollback):
    __doc__ = _("Roll back pending key rotation for an ID override user SSH key.")


@register()
class idoverrideusersshkey_setcert(usersshkey_setcert):
    __doc__ = _("Attach a signed OpenSSH user certificate to an ID override user SSH key.")


@register()
class idoverrideusersshresource(usersshresource):
    """Per-ID-override SSH resource and public key lifecycle object."""

    parent_object = "idoverrideuser"
    _key_object_name = "idoverrideusersshkey"
    object_name = _("ID override user SSH resource")
    object_name_plural = _("ID override user SSH resources")
    label = _("ID Override User SSH Resources")
    label_singular = _("ID Override User SSH Resource")
    managed_permissions = {
        "System: Read ID Override User SSH Resources": {
            "ipapermright": {"read", "search", "compare"},
            "ipapermdefaultattr": {
                "cn",
                "description",
                "objectclass",
                "ipasshresourceowner",
                "ipasshresourcepreset",
                "ipasshresourcekeyref",
                "ipasshresourceforcedcommand",
                "ipasshresourcekeyoptions",
                "ipasshresourcehost",
                "ipasshresourceuser",
                "ipasshresourceport",
                "ipasshresourceproxyjump",
                "ipasshresourceprofile",
                "ipasshresourcedeploymethod",
                "ipasshresourceactivepubkey",
                "ipasshresourceactivekeycreated",
                "ipasshresourcependingpubkey",
                "ipasshresourcependingkeycreated",
                "ipasshresourceretiredkeyfp",
                "ipasshresourceextraconfig",
            },
            "default_privileges": {"User Administrators"},
        },
        "System: Manage ID Override User SSH Resources": {
            "ipapermright": {"add", "delete", "write"},
            "ipapermdefaultattr": {
                "cn",
                "description",
                "objectclass",
                "ipasshresourceowner",
                "ipasshresourcepreset",
                "ipasshresourcekeyref",
                "ipasshresourceforcedcommand",
                "ipasshresourcekeyoptions",
                "ipasshresourcehost",
                "ipasshresourceuser",
                "ipasshresourceport",
                "ipasshresourceproxyjump",
                "ipasshresourceprofile",
                "ipasshresourcedeploymethod",
                "ipasshresourceactivepubkey",
                "ipasshresourceactivekeycreated",
                "ipasshresourcependingpubkey",
                "ipasshresourcependingkeycreated",
                "ipasshresourceretiredkeyfp",
                "ipasshresourceextraconfig",
            },
            "default_privileges": {"User Administrators"},
        },
    }


@register()
class idoverrideusersshresource_add(usersshresource_add):
    __doc__ = _("Add a new SSH resource under an ID user override.")


@register()
class idoverrideusersshresource_mod(usersshresource_mod):
    __doc__ = _("Modify an ID override user SSH resource.")


@register()
class idoverrideusersshresource_del(usersshresource_del):
    __doc__ = _("Delete an ID override user SSH resource.")


@register()
class idoverrideusersshresource_show(usersshresource_show):
    __doc__ = _("Display information about an ID override user SSH resource.")


@register()
class idoverrideusersshresource_find(usersshresource_find):
    __doc__ = _("Search for SSH resources belonging to an ID user override.")


@register()
class idoverrideusersshresource_rotate(usersshresource_rotate):
    __doc__ = _("Start zero-downtime dual-key rotation for an ID override user SSH resource.")


@register()
class idoverrideusersshresource_finalize(usersshresource_finalize):
    __doc__ = _("Finalize dual-key rotation for an ID override user SSH resource.")


@register()
class idoverrideusersshresource_rollback(usersshresource_rollback):
    __doc__ = _("Roll back pending key rotation for an ID override user SSH resource.")


@register()
class idoverrideusersshresource_audit(usersshresource_audit):
    __doc__ = _("Audit an ID override user's SSH resources against key strength and age policies.")


@register()
class idoverrideusersshresource_sshconfig(usersshresource_sshconfig):
    __doc__ = _("Generate an OpenSSH client config snippet for an ID override user's SSH resources.")
