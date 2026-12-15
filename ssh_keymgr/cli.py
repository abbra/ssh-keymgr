#!/usr/bin/env python3
"""
ssh-keymgr: Generate, audit, and zero-downtime upgrade SSH keys across resources.

Design goals:
- Follow current cryptographic recommendations (Ed25519 default, FIDO2 hardware
  keys, post-quantum hybrid ML-DSA-44 + Ed25519 on OpenSSH 10.6+, strong bcrypt
  KDF rounds, strict file permissions, IdentitiesOnly yes).
- Upgrade existing keys without breaking access using a 3-phase dual-key
  rotation lifecycle:
    1. rotate   -> generate new key and list BOTH [new, old] in SSH config
    2. deploy   -> (optional for SSH hosts) install new public key remotely
    3. verify   -> test authentication strictly with the new key
    4. finalize -> drop old key from SSH config (and optionally remote host),
                   archive old key safely (or rollback at any time before finalize)
- Standard library only (Python 3.6+).
"""

import argparse
import datetime as dt
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, NamedTuple, Optional, Set, Tuple, Union


# ---------------------------------------------------------------------------
# Security Profiles & Policy Defaults
# ---------------------------------------------------------------------------

class KeyProfile(NamedTuple):
    name: str
    ssh_type: str               # Argument to `ssh-keygen -t`
    query_name: str             # Name reported by `ssh -Q key-plain`
    sig_algs: Tuple[str, ...]   # RFC 8308 server-sig-algs that satisfy this profile
    bits: Optional[int]         # Argument to `-b` (None = algorithm default)
    kdf_rounds: int             # Argument to `-a` (bcrypt KDF rounds)
    description: str
    extra_args: Tuple[str, ...] = ()
    recommended: bool = True
    hardware: bool = False


PROFILES: Dict[str, KeyProfile] = {
    "ed25519": KeyProfile(
        name="ed25519",
        ssh_type="ed25519",
        query_name="ssh-ed25519",
        sig_algs=("ssh-ed25519",),
        bits=None,
        kdf_rounds=100,
        description="Recommended universal default: Ed25519 (256-bit EdDSA, RFC 8709).",
        recommended=True,
    ),
    "ed25519-sk": KeyProfile(
        name="ed25519-sk",
        ssh_type="ed25519-sk",
        query_name="sk-ssh-ed25519@openssh.com",
        sig_algs=("sk-ssh-ed25519@openssh.com",),
        bits=None,
        kdf_rounds=100,
        description="Hardware-backed FIDO2/U2F Ed25519 key (requires physical security key).",
        extra_args=("-O", "verify-required"),
        recommended=True,
        hardware=True,
    ),
    "pq-hybrid": KeyProfile(
        name="pq-hybrid",
        ssh_type="mldsa44-ed25519",
        query_name="ssh-mldsa44-ed25519",
        sig_algs=("ssh-mldsa44-ed25519",),
        bits=None,
        kdf_rounds=100,
        description="Post-quantum hybrid ML-DSA-44 + Ed25519 (requires OpenSSH 10.6+ on client & server).",
        recommended=True,
    ),
    "rsa-legacy": KeyProfile(
        name="rsa-legacy",
        ssh_type="rsa",
        query_name="ssh-rsa",
        sig_algs=("rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"),
        bits=4096,
        kdf_rounds=100,
        description="Legacy fallback only: 4096-bit RSA for old servers lacking Ed25519.",
        recommended=False,
    ),
}

# Preference order for software key profiles (strongest first)
SOFTWARE_PROFILE_RANK: Tuple[str, ...] = ("pq-hybrid", "ed25519", "rsa-legacy")

PQ_KEX_PREFIXES: Tuple[str, ...] = ("mlkem", "sntrup761")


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
    """Look up a ResourcePreset explicitly by name or implicitly by hostname."""
    if preset_name:
        if preset_name not in RESOURCE_PRESETS:
            raise KeyMgrError(
                f"Unknown preset {preset_name!r}. Available: {', '.join(RESOURCE_PRESETS)}"
            )
        return RESOURCE_PRESETS[preset_name]
    if hostname:
        host_lower = hostname.strip().lower()
        for preset in RESOURCE_PRESETS.values():
            if host_lower in preset.hostnames:
                return preset
    return None

DEFAULT_POLICY: Dict[str, Any] = {
    "default_profile": "ed25519",
    "max_age_days": 365,
    "min_rsa_bits": 3072,
    "kdf_rounds": 100,
}

RESOURCE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SAFE_CONFIG_VALUE_RE = re.compile(r"^[^\r\n]+$")


class KeyMgrError(Exception):
    """User-facing operational error."""


# ---------------------------------------------------------------------------
# Utility Helpers
# ---------------------------------------------------------------------------

def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def parse_iso_dt(value: str) -> dt.datetime:
    """Parse ISO-8601 timestamps (with Z, ±HH:MM offset, or naive) on Python 3.6+."""
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+0000"
    elif re.search(r"[+-]\d{2}:\d{2}$", s):
        s = s[:-3] + s[-2:]
    for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return dt.datetime.strptime(s, fmt)
        except ValueError:
            continue
    raise ValueError(f"Unsupported ISO datetime format: {value!r}")


def validate_resource_name(name: str) -> str:
    if not RESOURCE_NAME_RE.match(name):
        raise KeyMgrError(
            f"Invalid resource name {name!r}. Use 1-64 characters: letters, digits, '.', '_', '-'."
        )
    return name


def validate_config_value(label: str, value: str) -> str:
    if not SAFE_CONFIG_VALUE_RE.match(value):
        raise KeyMgrError(f"Invalid {label}: must be a single line without newlines.")
    return value


def ssh_config_quote(value: str) -> str:
    """Quote an ssh_config argument only when it contains whitespace or a double quote."""
    if re.search(r'[\s"]', value):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return value


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def atomic_write(path: Path, content: str, mode: int = 0o600) -> None:
    ensure_private_dir(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.chmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def run_cmd(
    cmd: List[str],
    *,
    capture: bool = True,
    check: bool = True,
    input_text: Optional[str] = None,
) -> subprocess.CompletedProcess:
    try:
        kwargs: Dict[str, Any] = {
            "universal_newlines": True,
            "input": input_text,
            "check": check,
        }
        if capture:
            kwargs["stdout"] = subprocess.PIPE
            kwargs["stderr"] = subprocess.PIPE
        return subprocess.run(cmd, **kwargs)
    except FileNotFoundError as exc:
        raise KeyMgrError(f"Required executable not found: {cmd[0]}") from exc
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or "").strip()
        stdout = (exc.stdout or "").strip()
        detail = stderr or stdout or f"exit code {exc.returncode}"
        raise KeyMgrError(f"Command failed ({' '.join(cmd)}): {detail}") from exc


# Remote script: reads a public key ("type base64 [comment]") from stdin and drops every
# ~/.ssh/authorized_keys line carrying that key blob, whatever options it was deployed with.
# A missing file is a no-op; an awk failure must not replace the file.
REMOTE_REMOVE_KEY_SCRIPT = (
    "F=~/.ssh/authorized_keys; [ -f \"$F\" ] || exit 0; "
    "umask 077 && KEY=$(cat) && "
    "TMP=$(mktemp ~/.ssh/authorized_keys.XXXXXX) && "
    "{ awk -v k=\"$KEY\" 'BEGIN{split(k,a,\" \"); b=a[2]} "
    "{for(i=1;i<=NF;i++) if($i==b) next} 1' \"$F\" > \"$TMP\" || { rm -f \"$TMP\"; exit 1; }; } && "
    "mv \"$TMP\" \"$F\" && chmod 600 \"$F\""
)


def supported_key_types() -> Set[str]:
    proc = run_cmd(["ssh", "-Q", "key-plain"], capture=True, check=False)
    if proc.returncode != 0:
        return set()
    return {line.strip() for line in proc.stdout.splitlines() if line.strip()}


def inspect_key_file(key_path: Path) -> Dict[str, Any]:
    """Return algorithm, bits, fingerprint, comment, permissions, and passphrase status."""
    if not key_path.exists():
        return {"exists": False}

    st = key_path.stat()
    mode = stat.S_IMODE(st.st_mode)

    pub_path = Path(f"{key_path}.pub")
    target = pub_path if pub_path.exists() else key_path
    proc = run_cmd(["ssh-keygen", "-l", "-E", "sha256", "-f", str(target)], check=False)
    bits: Optional[int] = None
    fingerprint = ""
    key_type = "unknown"
    comment = ""
    if proc.returncode == 0 and proc.stdout.strip():
        # Format: "<bits> <SHA256:...> <comment...> (<TYPE>)"
        line = proc.stdout.strip().splitlines()[0]
        match = re.match(r"^(\d+)\s+(\S+)\s+(.*?)\s+\(([^)]+)\)$", line)
        if match:
            bits = int(match.group(1))
            fingerprint = match.group(2)
            comment = match.group(3)
            key_type = match.group(4).upper()

    # Non-destructively check whether the private key has an empty passphrase.
    # For -sk keys, ssh-keygen -y may still succeed without passphrase or fail
    # if hardware interaction is required; handle cleanly.
    unencrypted = False
    if key_path.exists():
        pw_check = run_cmd(
            ["ssh-keygen", "-y", "-P", "", "-f", str(key_path)],
            capture=True,
            check=False,
        )
        unencrypted = pw_check.returncode == 0

    return {
        "exists": True,
        "mode": mode,
        "bits": bits,
        "fingerprint": fingerprint,
        "key_type": key_type,
        "comment": comment,
        "unencrypted": unencrypted,
    }


def read_public_key(key_path: Path) -> str:
    if str(key_path).endswith(".pub") and key_path.exists():
        return key_path.read_text(encoding="utf-8").strip()
    pub_path = Path(f"{key_path}.pub")
    if pub_path.exists():
        return pub_path.read_text(encoding="utf-8").strip()
    raise KeyMgrError(f"Public key file not found: {pub_path}")


def _escape_auth_opt_value(value: str) -> str:
    """Escape backslashes and double quotes for OpenSSH authorized_keys option values."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def format_authorized_key_line(pubkey: str, restriction: Optional[Dict[str, Any]]) -> str:
    """Prepend OpenSSH authorized_keys options (restrict, from, command, extra) to a public key."""
    if not restriction:
        return pubkey.strip()
    opts: List[str] = []
    if restriction.get("restrict"):
        opts.append("restrict")
    if restriction.get("from"):
        opts.append(f'from="{_escape_auth_opt_value(restriction["from"])}"')
    if restriction.get("command"):
        opts.append(f'command="{_escape_auth_opt_value(restriction["command"])}"')
    for extra in restriction.get("options", []):
        if extra and extra not in opts:
            opts.append(extra)
    if not opts:
        return pubkey.strip()
    return f"{','.join(opts)} {pubkey.strip()}"


def get_key_restriction(res: Dict[str, Any], key_name: str) -> Optional[Dict[str, Any]]:
    """Return the effective authorized_keys restriction for `key_name` on `res`."""
    restrictions = res.get("key_restrictions") or {}
    if key_name in restrictions:
        return restrictions[key_name]
    if "*" in restrictions:
        return restrictions["*"]
    return None


def build_restriction_from_args(args: argparse.Namespace) -> Optional[Dict[str, Any]]:
    """Build a restriction dict from CLI flags, or None if no restriction flags were given."""
    forced_cmd = getattr(args, "forced_command", None)
    from_hosts = getattr(args, "from_hosts", None)
    auth_opts = getattr(args, "auth_options", None) or []
    restrict_flag = getattr(args, "restrict", None)

    if forced_cmd is None and from_hosts is None and not auth_opts and restrict_flag is None:
        return None

    # Default `restrict` to True when --forced-command is specified unless --no-restrict was passed
    if restrict_flag is None:
        restrict_val = bool(forced_cmd)
    else:
        restrict_val = bool(restrict_flag)

    rec: Dict[str, Any] = {
        "restrict": restrict_val,
        "command": validate_config_value("forced-command", forced_cmd) if forced_cmd else None,
        "from": validate_config_value("from-hosts", from_hosts) if from_hosts else None,
        "options": [validate_config_value("auth-option", o) for o in auth_opts],
    }
    return rec


# ---------------------------------------------------------------------------
# PKCS#11 Smartcard / Token Helpers
# ---------------------------------------------------------------------------

DEFAULT_PKCS11_PROVIDERS: Tuple[str, ...] = (
    "/usr/lib64/pkcs11/opensc-pkcs11.so",
    "/usr/lib64/opensc-pkcs11.so",
    "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
    "/usr/lib64/pkcs11/p11-kit-proxy.so",
    "/usr/lib64/pkcs11/libkryoptic_pkcs11.so",
)

PKCS11_KEYGEN_TYPE_MAP: Dict[str, Tuple[str, str]] = {
    "ed25519": ("EC:edwards25519", "ed25519"),
    "ecdsa-256": ("EC:prime256v1", "ed25519"),
    "ecdsa-384": ("EC:secp384r1", "ed25519"),
    "rsa-3072": ("rsa:3072", "rsa-legacy"),
    "rsa-4096": ("rsa:4096", "rsa-legacy"),
}


def resolve_pkcs11_provider(explicit: Optional[str] = None) -> Path:
    """Resolve and validate a PKCS#11 provider shared library path."""
    candidate = explicit or os.environ.get("SSH_KEYMGR_PKCS11_PROVIDER")
    if candidate:
        p = Path(candidate).expanduser().resolve()
        if not p.is_file():
            raise KeyMgrError(f"PKCS#11 provider library not found: {p}")
        return p
    for default_path in DEFAULT_PKCS11_PROVIDERS:
        p = Path(default_path)
        if p.is_file():
            return p.resolve()
    raise KeyMgrError(
        "No PKCS#11 provider library found. Specify --provider /path/to/module.so "
        "or set SSH_KEYMGR_PKCS11_PROVIDER."
    )


def enumerate_pkcs11_keys(provider: Path) -> List[Dict[str, Any]]:
    """Enumerate SSH-compatible public keys exposed by a PKCS#11 provider via `ssh-keygen -D`."""
    proc = run_cmd(["ssh-keygen", "-D", str(provider)], capture=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise KeyMgrError(f"Failed to enumerate PKCS#11 keys from {provider}: {detail}")

    results: List[Dict[str, Any]] = []
    for idx, raw_line in enumerate(proc.stdout.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        algo, blob = parts[0], parts[1]
        comment = parts[2] if len(parts) > 2 else ""

        # Extract optional PKCS#11 URI and label from comment
        uri = ""
        label = comment
        m_uri = re.search(r"(pkcs11:\S+)", comment)
        if m_uri:
            uri = m_uri.group(1)
            label = comment[: m_uri.start()].strip()

        # Inspect fingerprint & bit length via ssh-keygen -l -f -
        fp_proc = run_cmd(
            ["ssh-keygen", "-l", "-E", "sha256", "-f", "-"],
            capture=True,
            check=False,
            input_text=line + "\n",
        )
        bits: Optional[int] = None
        fingerprint = ""
        key_type = algo.upper()
        if fp_proc.returncode == 0 and fp_proc.stdout.strip():
            m = re.match(r"^(\d+)\s+(\S+)\s+(.*?)\s+\(([^)]+)\)$", fp_proc.stdout.strip().splitlines()[0])
            if m:
                bits = int(m.group(1))
                fingerprint = m.group(2)
                key_type = m.group(4).upper()

        results.append({
            "index": idx,
            "algo": algo,
            "key_type": key_type,
            "bits": bits,
            "fingerprint": fingerprint,
            "label": label,
            "uri": uri,
            "comment": comment,
            "pubkey": line,
            "provider": str(provider),
        })
    return results


def select_pkcs11_key(
    keys: List[Dict[str, Any]],
    *,
    index: Optional[int] = None,
    match: Optional[str] = None,
) -> Dict[str, Any]:
    """Select one key from `enumerate_pkcs11_keys()` by 1-based index or substring match."""
    if not keys:
        raise KeyMgrError("No SSH-compatible public keys found on the PKCS#11 token.")
    if index is not None:
        for k in keys:
            if k["index"] == index:
                return k
        raise KeyMgrError(f"PKCS#11 key index {index} out of range (1..{len(keys)}).")
    if match:
        needle = match.lower()
        matched = [
            k for k in keys
            if needle in k["pubkey"].lower()
            or needle in k["fingerprint"].lower()
            or needle in k["label"].lower()
            or needle in k["uri"].lower()
        ]
        if len(matched) == 1:
            return matched[0]
        if not matched:
            raise KeyMgrError(f"No PKCS#11 key matched {match!r}. Run 'pkcs11-list' to inspect token keys.")
        raise KeyMgrError(
            f"Multiple PKCS#11 keys matched {match!r} ({len(matched)} matches). "
            "Use --index N or a more specific --match."
        )
    if len(keys) == 1:
        return keys[0]
    raise KeyMgrError(
        f"Token exposes {len(keys)} keys; specify --index N or --match <label|fingerprint|algo>. "
        "Run 'pkcs11-list' to view them."
    )


def infer_profile_from_algo(algo: str) -> str:
    if algo == "ssh-ed25519":
        return "ed25519"
    if algo == "sk-ssh-ed25519@openssh.com":
        return "ed25519-sk"
    if algo == "ssh-mldsa44-ed25519":
        return "pq-hybrid"
    if algo == "ssh-rsa":
        return "rsa-legacy"
    return "ed25519"


def inspect_cert_file(cert_path: Path) -> Dict[str, Any]:
    """Inspect an OpenSSH certificate (-cert.pub) via `ssh-keygen -L`."""
    if not cert_path.exists():
        return {"exists": False}
    proc = run_cmd(["ssh-keygen", "-L", "-f", str(cert_path)], capture=True, check=False)
    if proc.returncode != 0:
        return {"exists": True, "valid_format": False, "raw": proc.stderr.strip()}

    raw = proc.stdout
    info: Dict[str, Any] = {
        "exists": True,
        "valid_format": True,
        "raw": raw,
        "type": "",
        "key_id": "",
        "serial": None,
        "signing_ca": "",
        "valid_from": None,
        "valid_to": None,
        "principals": [],
    }
    in_principals = False
    for line in raw.splitlines():
        stripped = line.strip()
        if stripped.startswith("Type:"):
            info["type"] = stripped.split(":", 1)[1].strip()
            in_principals = False
        elif stripped.startswith("Signing CA:"):
            info["signing_ca"] = stripped.split(":", 1)[1].strip()
            in_principals = False
        elif stripped.startswith("Key ID:"):
            info["key_id"] = stripped.split(":", 1)[1].strip().strip('"')
            in_principals = False
        elif stripped.startswith("Serial:"):
            try:
                info["serial"] = int(stripped.split(":", 1)[1].strip())
            except ValueError:
                pass
            in_principals = False
        elif stripped.startswith("Valid:"):
            m = re.search(r"from\s+(\S+)\s+to\s+(\S+)", stripped)
            if m:
                info["valid_from"] = m.group(1)
                info["valid_to"] = m.group(2)
            in_principals = False
        elif stripped.startswith("Principals:"):
            rest = stripped.split(":", 1)[1].strip()
            if rest and rest != "(none)":
                info["principals"].append(rest)
            in_principals = (rest != "(none)")
        elif stripped.startswith(("Critical Options:", "Extensions:")):
            in_principals = False
        elif in_principals and stripped:
            info["principals"].append(stripped)

    return info


# ---------------------------------------------------------------------------
# Remote Capability Probing (RFC 8308 ext-info / KEXINIT)
# ---------------------------------------------------------------------------

class ProbeResult:
    def __init__(
        self,
        target: str,
        remote_software: Optional[str] = None,
        negotiated_kex: Optional[str] = None,
        server_kex_algs: Optional[List[str]] = None,
        server_host_key_algs: Optional[List[str]] = None,
        server_sig_algs: Optional[List[str]] = None,
        ext_info_received: bool = False,
        error: Optional[str] = None,
    ) -> None:
        self.target = target
        self.remote_software = remote_software
        self.negotiated_kex = negotiated_kex
        self.server_kex_algs: List[str] = list(server_kex_algs) if server_kex_algs else []
        self.server_host_key_algs: List[str] = list(server_host_key_algs) if server_host_key_algs else []
        self.server_sig_algs: List[str] = list(server_sig_algs) if server_sig_algs else []
        self.ext_info_received = ext_info_received
        self.error = error


def parse_ssh_probe_output(target: str, stderr: str) -> ProbeResult:
    """Parse `ssh -vv` output to extract remote software, KEX, and server-sig-algs."""
    result = ProbeResult(target=target)
    in_server_kexinit = False

    for raw_line in stderr.splitlines():
        line = raw_line.strip()

        m_ver = re.search(r"Remote protocol version [^,]+, remote software version (.+)$", line)
        if m_ver:
            result.remote_software = m_ver.group(1).strip()
            continue

        if "peer server KEXINIT proposal" in line:
            in_server_kexinit = True
            continue
        if "local client KEXINIT proposal" in line:
            in_server_kexinit = False
            continue

        if in_server_kexinit:
            m_kex = re.search(r"KEX algorithms:\s*(.+)$", line)
            if m_kex:
                result.server_kex_algs = [a.strip() for a in m_kex.group(1).split(",") if a.strip()]
                continue
            m_hk = re.search(r"host key algorithms:\s*(.+)$", line)
            if m_hk:
                result.server_host_key_algs = [a.strip() for a in m_hk.group(1).split(",") if a.strip()]
                continue

        m_neg_kex = re.search(r"kex:\s*algorithm:\s*(\S+)", line)
        if m_neg_kex:
            result.negotiated_kex = m_neg_kex.group(1).strip()
            continue

        if "SSH2_MSG_EXT_INFO received" in line:
            result.ext_info_received = True
            continue

        m_sig = re.search(r"server-sig-algs=<([^>]*)>", line)
        if m_sig:
            result.ext_info_received = True
            result.server_sig_algs = [a.strip() for a in m_sig.group(1).split(",") if a.strip()]
            continue

    # Detect connection / host-key verification errors when no banner/KEX was completed
    if not result.remote_software and not result.server_sig_algs and not result.server_host_key_algs:
        err_lines = [
            ln.strip()
            for ln in stderr.splitlines()
            if ln.strip() and not ln.strip().startswith("debug") and not ln.strip().startswith("OpenSSH_")
        ]
        result.error = "; ".join(err_lines[-3:]) if err_lines else "Unable to connect or complete SSH handshake."

    return result


def parse_openssh_version(remote_software: Optional[str]) -> Optional[Tuple[int, int]]:
    """Extract (major, minor) from an OpenSSH banner like 'OpenSSH_10.6' or 'OpenSSH_10.6p1'."""
    if not remote_software:
        return None
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", remote_software)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def evaluate_probe(
    probe: ProbeResult,
    policy: Dict[str, Any],
    local_supported: Set[str],
    resource: Optional[Dict[str, Any]] = None,
    preset: Optional[ResourcePreset] = None,
    keys_map: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate a ProbeResult against local OpenSSH support, profiles, preset docs, and policy."""
    server_sigs = set(probe.server_sig_algs)
    profile_status: Dict[str, Dict[str, Any]] = {}
    used_preset_fallback = False

    for pname, prof in PROFILES.items():
        client_ok = (not local_supported) or (prof.query_name in local_supported)
        source = "server-sig-algs"
        if probe.server_sig_algs:
            matched_algs = [a for a in prof.sig_algs if a in server_sigs]
            server_ok: Optional[bool] = bool(matched_algs)
        elif preset is not None:
            matched_algs = []
            server_ok = pname in preset.supported_profiles
            source = f"preset:{preset.name}"
            used_preset_fallback = True
        else:
            matched_algs = []
            server_ok = None  # Server did not advertise RFC 8308 server-sig-algs
            source = "unknown"

        if not client_ok:
            verdict = "CLIENT_UNSUPPORTED"
        elif server_ok is True:
            verdict = "COMPATIBLE"
        elif server_ok is False:
            verdict = "SERVER_UNSUPPORTED"
        else:
            verdict = "UNKNOWN"

        profile_status[pname] = {
            "client_supported": client_ok,
            "server_supported": server_ok,
            "matched_sig_algs": matched_algs,
            "source": source,
            "verdict": verdict,
            "recommended": prof.recommended,
            "hardware": prof.hardware,
        }

    # Best mutually compatible software profile
    best_software: Optional[str] = None
    for pname in SOFTWARE_PROFILE_RANK:
        if profile_status[pname]["verdict"] == "COMPATIBLE":
            best_software = pname
            break

    fido2_supported = profile_status["ed25519-sk"]["verdict"] == "COMPATIBLE"
    pq_kex = bool(
        probe.negotiated_kex
        and any(probe.negotiated_kex.startswith(p) for p in PQ_KEX_PREFIXES)
    )

    policy_default = policy["default_profile"]
    target_profile = (resource.get("profile") if resource else None) or policy_default
    target_verdict = profile_status[target_profile]["verdict"]

    warnings: List[str] = []
    recommendations: List[str] = []

    if probe.error and not used_preset_fallback:
        warnings.append(f"Handshake failed: {probe.error}")
    else:
        if probe.error and used_preset_fallback:
            warnings.append(
                f"Live SSH handshake did not complete ({probe.error}); "
                f"using documented capabilities from preset '{preset.name}'."
            )
        elif not probe.server_sig_algs:
            if used_preset_fallback and preset is not None:
                recommendations.append(
                    f"Server omitted RFC 8308 server-sig-algs; evaluated using documented "
                    f"preset '{preset.name}' ({preset.docs_url})."
                )
            else:
                warnings.append(
                    "Server did not advertise RFC 8308 server-sig-algs (legacy server or ext-info disabled); "
                    "cannot verify user-auth key algorithms authoritatively."
                )
        if target_verdict == "SERVER_UNSUPPORTED":
            warnings.append(
                f"Target profile '{target_profile}' is NOT supported by the remote server."
            )
            if best_software:
                recommendations.append(
                    f"Best mutually supported software profile is '{best_software}'."
                )
        elif target_verdict == "CLIENT_UNSUPPORTED":
            warnings.append(
                f"Target profile '{target_profile}' is NOT supported by your local OpenSSH client."
            )

        if best_software == "rsa-legacy" and "ssh-rsa" in server_sigs and not (
            {"rsa-sha2-256", "rsa-sha2-512"} & server_sigs
        ):
            warnings.append(
                "Server only advertises legacy SHA-1 ssh-rsa (no rsa-sha2-256/512); "
                "server SSH software upgrade is strongly recommended."
            )

        openssh_ver = parse_openssh_version(probe.remote_software)
        if (
            openssh_ver is not None
            and openssh_ver >= (10, 6)
            and probe.server_sig_algs
            and profile_status["pq-hybrid"]["verdict"] == "SERVER_UNSUPPORTED"
        ):
            recommendations.append(
                f"Remote server is {probe.remote_software} (capable of pq-hybrid), but "
                "'ssh-mldsa44-ed25519' is disabled in its active PubkeyAcceptedAlgorithms "
                "(e.g., via system crypto-policies). Enable BEFORE 40-redhat-crypto-policies.conf / 50-redhat.conf "
                "(OpenSSH is first-match-wins), e.g. in /etc/ssh/sshd_config.d/00-pq-hybrid.conf: "
                "PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert"
            )

        if resource and best_software:
            active_profs: Set[str] = set()
            if keys_map is not None:
                for kn in resource.get("key_names", []):
                    ap = ((keys_map.get(kn) or {}).get("active_key") or {}).get("profile")
                    if ap:
                        active_profs.add(ap)

            if target_verdict == "COMPATIBLE" and target_profile not in active_profs:
                recommendations.append(
                    f"Upgrade '{resource['name']}' safely with: "
                    f"ssh-keymgr rotate {resource['name']} --profile {target_profile}"
                )
            elif (
                best_software == "pq-hybrid"
                and target_profile != "pq-hybrid"
                and "pq-hybrid" not in active_profs
            ):
                recommendations.append(
                    f"Server supports post-quantum hybrid keys! Optional upgrade: "
                    f"ssh-keymgr rotate {resource['name']} --profile pq-hybrid"
                )
        elif not resource and best_software:
            recommendations.append(
                f"Suggested profile for this host: '{best_software}'"
                + (" (FIDO2 hardware keys 'ed25519-sk' also supported)" if fido2_supported else "")
            )

    policy_compatible = (not probe.error or used_preset_fallback) and (target_verdict == "COMPATIBLE")
    return {
        "target": probe.target,
        "preset": preset.name if preset else None,
        "preset_docs_url": preset.docs_url if preset else None,
        "preset_keys_ui_url": preset.keys_ui_url if preset else None,
        "used_preset_fallback": used_preset_fallback,
        "remote_software": probe.remote_software,
        "negotiated_kex": probe.negotiated_kex,
        "pq_kex": pq_kex,
        "ext_info_received": probe.ext_info_received,
        "server_sig_algs": probe.server_sig_algs,
        "server_host_key_algs": probe.server_host_key_algs,
        "policy_default": policy_default,
        "target_profile": target_profile,
        "target_verdict": target_verdict,
        "policy_compatible": policy_compatible,
        "best_software_profile": best_software,
        "fido2_supported": fido2_supported,
        "profiles": profile_status,
        "warnings": warnings,
        "recommendations": recommendations,
        "error": probe.error,
    }


# ---------------------------------------------------------------------------
# Manager State & SSH Config Generation
# ---------------------------------------------------------------------------

class KeyManager:
    def __init__(self, base_dir: Path) -> None:
        self.base_dir = base_dir.expanduser().resolve()
        self.keys_dir = self.base_dir / "keys"
        self.cas_dir = self.base_dir / "cas"
        self.archive_dir = self.base_dir / "archive"
        self.inventory_path = self.base_dir / "inventory.json"
        self.ssh_config_path = self.base_dir / "ssh_config"

    def init_storage(self) -> None:
        ensure_private_dir(self.base_dir)
        ensure_private_dir(self.keys_dir)
        ensure_private_dir(self.cas_dir)
        ensure_private_dir(self.archive_dir)
        if not self.inventory_path.exists():
            data = {
                "schema_version": 1,
                "policy": dict(DEFAULT_POLICY),
                "cas": {},
                "keys": {},
                "resources": {},
            }
            self.save_inventory(data)
            self.write_ssh_config(data)

    def load_inventory(self) -> Dict[str, Any]:
        if not self.inventory_path.exists():
            self.init_storage()
        with self.inventory_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("schema_version", 1)
        data.setdefault("policy", dict(DEFAULT_POLICY))
        for k, v in DEFAULT_POLICY.items():
            data["policy"].setdefault(k, v)
        data.setdefault("cas", {})
        data.setdefault("keys", {})
        data.setdefault("resources", {})
        return data

    def save_inventory(self, data: Dict[str, Any]) -> None:
        content = json.dumps(data, indent=2, sort_keys=True) + "\n"
        atomic_write(self.inventory_path, content, mode=0o600)

    def resources_using_key(self, data: Dict[str, Any], key_name: str) -> List[str]:
        return sorted(
            rname for rname, res in data["resources"].items()
            if key_name in res.get("key_names", [])
        )

    def resolve_key_target(
        self,
        data: Dict[str, Any],
        target: str,
        explicit_key: Optional[str] = None,
    ) -> Tuple[str, List[str]]:
        """Resolve a key name from either a key name or a resource name (+ optional --key)."""
        if explicit_key:
            kname = validate_resource_name(explicit_key)
            if kname not in data["keys"]:
                raise KeyMgrError(f"Unknown key: {kname}")
            if target in data["resources"] and kname not in data["resources"][target].get("key_names", []):
                raise KeyMgrError(f"Key '{kname}' is not attached to resource '{target}'.")
            return kname, self.resources_using_key(data, kname)

        if target in data["keys"] and target not in data["resources"]:
            return target, self.resources_using_key(data, target)

        if target in data["resources"]:
            knames = data["resources"][target].get("key_names", [])
            if len(knames) == 1:
                return knames[0], self.resources_using_key(data, knames[0])
            if not knames:
                raise KeyMgrError(f"Resource '{target}' has no attached keys.")
            # Prefer a key that currently has a pending rotation if unambiguous
            rotating = [k for k in knames if data["keys"].get(k, {}).get("pending_key")]
            if len(rotating) == 1:
                return rotating[0], self.resources_using_key(data, rotating[0])
            raise KeyMgrError(
                f"Resource '{target}' uses multiple keys ({', '.join(knames)}). "
                "Specify --key <key_name> or target the key name directly."
            )

        if target in data["keys"]:
            return target, self.resources_using_key(data, target)

        raise KeyMgrError(f"Unknown key or resource: {target}")

    def render_ssh_config(self, data: Dict[str, Any]) -> str:
        lines = [
            "# Managed by ssh-keymgr — DO NOT EDIT MANUALLY.",
            f"# Generated at {utc_now_iso()}",
            "# Include this file near the top of ~/.ssh/config:",
            f"#   Include {ssh_config_quote(str(self.ssh_config_path))}",
            "",
        ]
        keys_map = data.get("keys", {})
        for name in sorted(data["resources"]):
            res = data["resources"][name]
            lines.append(f"Host {name}")
            if res.get("hostname"):
                lines.append(f"    HostName {res['hostname']}")
            if res.get("user"):
                lines.append(f"    User {res['user']}")
            if res.get("port") and int(res["port"]) != 22:
                lines.append(f"    Port {res['port']}")
            if res.get("proxy_jump"):
                lines.append(f"    ProxyJump {res['proxy_jump']}")

            lines.append("    IdentitiesOnly yes")

            # Emit IdentityFile for every key attached to this resource.
            # During rotation of any key, its pending (new) key is listed FIRST
            # so OpenSSH automatically prefers it as soon as the remote accepts
            # it, while active (old) key remains as a seamless fallback.
            uses_pq_hybrid = False
            pkcs11_providers: List[str] = []
            for kname in res.get("key_names", []):
                kobj = keys_map.get(kname)
                if not kobj:
                    continue
                pending = kobj.get("pending_key")
                active = kobj.get("active_key")
                if (
                    kobj.get("profile") == "pq-hybrid"
                    or (active and active.get("profile") == "pq-hybrid")
                    or (pending and pending.get("profile") == "pq-hybrid")
                ):
                    uses_pq_hybrid = True
                for slot_rec in (pending, active):
                    if slot_rec and slot_rec.get("storage") == "pkcs11" and slot_rec.get("provider"):
                        if slot_rec["provider"] not in pkcs11_providers:
                            pkcs11_providers.append(slot_rec["provider"])
                if pending:
                    lines.append(
                        f"    # Rotation in progress for key '{kname}': new key tried first, old key as fallback"
                    )
                    lines.append(f"    IdentityFile {ssh_config_quote(pending['path'])}")
                    if pending.get("cert", {}).get("cert_path"):
                        lines.append(f"    CertificateFile {ssh_config_quote(pending['cert']['cert_path'])}")
                if active:
                    lines.append(f"    IdentityFile {ssh_config_quote(active['path'])}")
                    if active.get("cert", {}).get("cert_path"):
                        lines.append(f"    CertificateFile {ssh_config_quote(active['cert']['cert_path'])}")

            for prov in pkcs11_providers:
                lines.append(f"    PKCS11Provider {ssh_config_quote(prov)}")
            if uses_pq_hybrid:
                lines.append("    PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert")

            for extra in res.get("extra_config", []):
                lines.append(f"    {extra}")
            lines.append("")

        return "\n".join(lines)

    def write_ssh_config(self, data: Dict[str, Any]) -> None:
        atomic_write(self.ssh_config_path, self.render_ssh_config(data), mode=0o600)

    def generate_key(
        self,
        resource_name: str,
        profile_name: str,
        version: int,
        *,
        kdf_rounds: int,
        no_passphrase: bool = False,
        extra_keygen_args: Optional[List[str]] = None,
        target_dir: Optional[Path] = None,
    ) -> Dict[str, Any]:
        if profile_name not in PROFILES:
            raise KeyMgrError(
                f"Unknown profile {profile_name!r}. Available: {', '.join(PROFILES)}"
            )
        profile = PROFILES[profile_name]

        supported = supported_key_types()
        if supported and profile.query_name not in supported:
            raise KeyMgrError(
                f"Profile {profile_name!r} ({profile.query_name}) is not supported by "
                f"the local OpenSSH client. Supported types: {', '.join(sorted(supported))}"
            )

        out_dir = target_dir or self.keys_dir
        ensure_private_dir(out_dir)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
        key_filename = f"{resource_name}_{profile.name}_{stamp}_v{version}"
        key_path = out_dir / key_filename
        if key_path.exists():
            raise KeyMgrError(f"Key file already exists: {key_path}")

        comment = f"{resource_name}@{profile.name}-{stamp}-v{version}"
        rounds = max(kdf_rounds, profile.kdf_rounds)

        cmd = [
            "ssh-keygen",
            "-t", profile.ssh_type,
            "-a", str(rounds),
            "-C", comment,
            "-f", str(key_path),
        ]
        if profile.bits is not None:
            cmd.extend(["-b", str(profile.bits)])
        cmd.extend(profile.extra_args)
        if extra_keygen_args:
            cmd.extend(extra_keygen_args)
        if no_passphrase:
            cmd.extend(["-N", ""])

        print(f"Generating {profile.name} key for '{resource_name}' -> {key_path}")
        if no_passphrase:
            print("WARNING: Generating key WITHOUT a passphrase (--no-passphrase).")
        else:
            print("Enter a strong passphrase when prompted by ssh-keygen:")

        # Interactive when passphrase is requested (capture=False)
        run_cmd(cmd, capture=no_passphrase, check=True)

        os.chmod(key_path, 0o600)
        pub_path = Path(f"{key_path}.pub")
        if pub_path.exists():
            os.chmod(pub_path, 0o644)

        info = inspect_key_file(key_path)
        return {
            "version": version,
            "profile": profile.name,
            "path": str(key_path),
            "pub_path": str(pub_path),
            "fingerprint": info.get("fingerprint", ""),
            "key_type": info.get("key_type", ""),
            "bits": info.get("bits"),
            "created_at": utc_now_iso(),
        }

    def next_version(self, resource: Dict[str, Any]) -> int:
        versions = [0]
        for slot in ("active_key", "pending_key"):
            if resource.get(slot):
                versions.append(int(resource[slot].get("version", 0)))
        for old in resource.get("retired_keys", []):
            versions.append(int(old.get("version", 0)))
        return max(versions) + 1

    # ------------------------------------------------------------------
    # Subcommand Implementations
    # ------------------------------------------------------------------

    def cmd_profiles(self) -> None:
        supported = supported_key_types()
        print("Available security profiles:\n")
        for prof in PROFILES.values():
            is_supported = (not supported) or (prof.query_name in supported)
            status = "supported" if is_supported else "UNSUPPORTED by local OpenSSH"
            rec = "recommended" if prof.recommended else "legacy-only"
            print(f"  {prof.name:<12} [{rec}, {status}]")
            print(f"               type={prof.ssh_type}, kdf_rounds={prof.kdf_rounds}"
                  + (f", bits={prof.bits}" if prof.bits else ""))
            print(f"               {prof.description}\n")

    def cmd_presets(self) -> None:
        print("Available predefined resource presets (Git forges):\n")
        for preset in RESOURCE_PRESETS.values():
            hosts = ", ".join(preset.hostnames) if preset.hostnames else "(custom --hostname)"
            print(f"  {preset.name:<12} {preset.display_name}")
            print(f"               hostnames:  {hosts}")
            print(f"               defaults:   user={preset.default_user}, port={preset.default_port}, deploy={preset.deploy_method}")
            print(f"               supported:  {', '.join(preset.supported_profiles)} (recommended: {preset.recommended_profile})")
            print(f"               keys UI:    {preset.keys_ui_url}")
            print(f"               docs:       {preset.docs_url}")
            print(f"               notes:      {preset.notes}\n")

    def cmd_key_add(self, args: argparse.Namespace) -> None:
        """Create a standalone reusable named SSH keypair."""
        data = self.load_inventory()
        kname = validate_resource_name(args.name)
        if kname in data["keys"]:
            raise KeyMgrError(f"Key {kname!r} already exists. Use 'rotate {kname}' to upgrade it.")

        profile_name = args.profile or data["policy"]["default_profile"]
        key_rec = self.generate_key(
            kname,
            profile_name,
            version=1,
            kdf_rounds=int(data["policy"]["kdf_rounds"]),
            no_passphrase=args.no_passphrase,
        )
        now = utc_now_iso()
        data["keys"][kname] = {
            "name": kname,
            "profile": profile_name,
            "allow_no_passphrase": bool(args.no_passphrase),
            "active_key": key_rec,
            "pending_key": None,
            "retired_keys": [],
            "created_at": now,
            "updated_at": now,
        }
        self.save_inventory(data)

        pub = read_public_key(Path(key_rec["path"]))
        print(f"\nCreated reusable key '{kname}' (profile: {profile_name}, fingerprint: {key_rec['fingerprint']}).")
        print(f"Attach to resources with: ssh-keymgr attach <resource> {kname}")
        print("\nPublic key:")
        print(f"  {pub}")

    def cmd_key_import(self, args: argparse.Namespace) -> None:
        """Import an existing key file as a reusable named key."""
        data = self.load_inventory()
        kname = validate_resource_name(args.name)
        if kname in data["keys"]:
            raise KeyMgrError(f"Key {kname!r} already exists.")

        src_key = Path(args.key_path).expanduser().resolve()
        if not src_key.exists():
            raise KeyMgrError(f"Key file does not exist: {src_key}")

        if args.in_place:
            managed_key_path = src_key
        else:
            ensure_private_dir(self.keys_dir)
            managed_key_path = self.keys_dir / f"{kname}_imported_v1"
            shutil.copy2(src_key, managed_key_path)
            os.chmod(managed_key_path, 0o600)
            src_pub = Path(f"{src_key}.pub")
            if src_pub.exists():
                dst_pub = Path(f"{managed_key_path}.pub")
                shutil.copy2(src_pub, dst_pub)
                os.chmod(dst_pub, 0o644)

        info = inspect_key_file(managed_key_path)
        mtime = dt.datetime.fromtimestamp(src_key.stat().st_mtime, tz=dt.timezone.utc).replace(microsecond=0)
        target_profile = args.profile or data["policy"]["default_profile"]
        if target_profile not in PROFILES:
            raise KeyMgrError(f"Unknown target profile: {target_profile}")

        now = utc_now_iso()
        data["keys"][kname] = {
            "name": kname,
            "profile": target_profile,
            "allow_no_passphrase": False,
            "active_key": {
                "version": 1,
                "profile": "imported",
                "path": str(managed_key_path),
                "pub_path": str(Path(f"{managed_key_path}.pub")),
                "fingerprint": info.get("fingerprint", ""),
                "key_type": info.get("key_type", ""),
                "bits": info.get("bits"),
                "created_at": mtime.isoformat(),
            },
            "pending_key": None,
            "retired_keys": [],
            "created_at": now,
            "updated_at": now,
        }
        self.save_inventory(data)
        print(f"Imported reusable key '{kname}' from {managed_key_path} ({info.get('key_type')}, {info.get('bits')} bits).")
        print(f"Attach to resources with: ssh-keymgr attach <resource> {kname}")

    def cmd_key_list(self) -> None:
        data = self.load_inventory()
        keys = data.get("keys", {})
        if not keys:
            print("No managed keys yet. Use 'key-add', 'key-import', or 'add'.")
            return

        header = f"{'KEY':<18} {'PROFILE':<12} {'KEY TYPE':<16} {'AGE(d)':<7} {'STATE':<20} {'USED BY'}"
        print(header)
        print("-" * len(header))
        now = dt.datetime.now(dt.timezone.utc)
        for kname in sorted(keys):
            kobj = keys[kname]
            active = kobj.get("active_key") or {}
            created = active.get("created_at")
            age_days = (now - parse_iso_dt(created)).days if created else -1
            state = "ROTATING (dual-key)" if kobj.get("pending_key") else "active"
            used_by = ", ".join(self.resources_using_key(data, kname)) or "(unattached)"
            print(
                f"{kname:<18} {kobj.get('profile', ''):<12} "
                f"{active.get('key_type', '?'):<16} {age_days:<7} {state:<20} {used_by}"
            )

    def _dispose_key_files(self, kobj: Dict[str, Any], *, delete_files: bool = False) -> None:
        """Archive (default) or delete managed key/cert files for a key entry."""
        for slot in ("active_key", "pending_key"):
            rec = kobj.get(slot)
            if not rec:
                continue
            key_path = Path(rec["path"])
            if key_path.parent != self.keys_dir:
                continue  # Never touch external --in-place keys outside managed keys_dir
            candidates = [key_path, Path(f"{key_path}.pub")]
            cert_path_str = (rec.get("cert") or {}).get("cert_path")
            if cert_path_str:
                candidates.append(Path(cert_path_str))
            for p in candidates:
                if not p.exists():
                    continue
                if delete_files:
                    p.unlink()
                else:
                    ensure_private_dir(self.archive_dir)
                    dst = self.archive_dir / f"removed_{p.name}"
                    shutil.move(str(p), str(dst))
                    os.chmod(dst, 0o444 if p.name.endswith(".pub") else 0o400)

    def cmd_key_remove(self, args: argparse.Namespace) -> None:
        """Remove a reusable key (archiving its files by default)."""
        data = self.load_inventory()
        kname = validate_resource_name(args.name)
        if kname not in data["keys"]:
            raise KeyMgrError(f"Unknown key: {kname}")

        used_by = self.resources_using_key(data, kname)
        if used_by and not args.force:
            raise KeyMgrError(
                f"Key '{kname}' is still attached to resource(s): {', '.join(used_by)}. "
                "Detach it first or pass --force."
            )

        for rname in used_by:
            res = data["resources"][rname]
            res["key_names"] = [k for k in res.get("key_names", []) if k != kname]
            res["updated_at"] = utc_now_iso()

        kobj = data["keys"].pop(kname)
        self._dispose_key_files(kobj, delete_files=args.delete_files)
        self.save_inventory(data)
        self.write_ssh_config(data)
        action = "Deleted" if args.delete_files else "Archived"
        print(f"Removed key '{kname}' ({action.lower()} managed key files).")

    def cmd_update(self, args: argparse.Namespace) -> None:
        """Update properties of an existing managed resource and regenerate SSH config."""
        data = self.load_inventory()
        rname = validate_resource_name(args.name)
        if rname not in data["resources"]:
            raise KeyMgrError(f"Unknown resource: {rname}")

        res = data["resources"][rname]
        changed: List[str] = []

        if args.hostname is not None:
            res["hostname"] = validate_config_value("hostname", args.hostname)
            changed.append("hostname")
        if args.user is not None:
            res["user"] = validate_config_value("user", args.user) if args.user else None
            changed.append("user")
        if args.port is not None:
            if not (1 <= args.port <= 65535):
                raise KeyMgrError("--port must be between 1 and 65535.")
            res["port"] = args.port
            changed.append("port")
        if args.proxy_jump is not None:
            res["proxy_jump"] = validate_config_value("proxy-jump", args.proxy_jump) if args.proxy_jump else None
            changed.append("proxy_jump")
        if args.clear_preset:
            res["preset"] = None
            changed.append("preset")
        elif args.preset is not None:
            resolve_preset(args.preset)  # validate name
            res["preset"] = args.preset
            changed.append("preset")
        if args.deploy_method is not None:
            res["deploy_method"] = args.deploy_method
            changed.append("deploy_method")
        if args.verify_cmd is not None:
            res["verify_cmd"] = validate_config_value("verify-cmd", args.verify_cmd) if args.verify_cmd else None
            changed.append("verify_cmd")
        if args.profile is not None:
            res["profile"] = args.profile
            changed.append("profile")

        if args.clear_extra_config:
            res["extra_config"] = []
            changed.append("extra_config")
        elif args.extra_config is not None:
            res["extra_config"] = [validate_config_value("extra-config", item) for item in args.extra_config]
            changed.append("extra_config")
        if args.add_extra_config:
            extras = list(res.get("extra_config", []))
            for item in args.add_extra_config:
                val = validate_config_value("extra-config", item)
                if val not in extras:
                    extras.append(val)
            res["extra_config"] = extras
            if "extra_config" not in changed:
                changed.append("extra_config")

        res["updated_at"] = utc_now_iso()
        restriction = build_restriction_from_args(args)
        scope_key = getattr(args, "restrict_key", None)
        if getattr(args, "clear_restrictions", False):
            if scope_key:
                (res.get("key_restrictions") or {}).pop(scope_key, None)
            else:
                res["key_restrictions"] = {}
            changed.append("key_restrictions")
        elif restriction is not None:
            if scope_key and scope_key not in res.get("key_names", []):
                raise KeyMgrError(f"Key '{scope_key}' is not attached to resource '{rname}'.")
            target_scope = scope_key or "*"
            res.setdefault("key_restrictions", {})[target_scope] = restriction
            changed.append("key_restrictions")

        if not changed:
            raise KeyMgrError("No properties specified to update. Run 'ssh-keymgr update --help' for options.")

        # Validate resulting profile & attached keys against preset (if any)
        preset = resolve_preset(res.get("preset"), res.get("hostname"))
        if preset:
            prof = res.get("profile")
            if prof and prof not in preset.supported_profiles:
                raise KeyMgrError(
                    f"Profile '{prof}' is not supported by preset '{preset.name}' "
                    f"({', '.join(preset.supported_profiles)}). See {preset.docs_url}"
                )
            for kname in res.get("key_names", []):
                kprof = (data["keys"].get(kname) or {}).get("profile")
                if kprof and kprof not in preset.supported_profiles:
                    raise KeyMgrError(
                        f"Attached key '{kname}' (profile '{kprof}') is not supported by preset '{preset.name}'."
                    )

        if res.get("updated_at") is None:
            res["updated_at"] = utc_now_iso()
        self.save_inventory(data)
        self.write_ssh_config(data)
        print(f"Updated resource '{rname}' ({', '.join(changed)}) and regenerated {self.ssh_config_path}.")

    def cmd_remove(self, args: argparse.Namespace) -> None:
        """Delete a managed resource and update generated SSH config."""
        data = self.load_inventory()
        rname = validate_resource_name(args.name)
        if rname not in data["resources"]:
            raise KeyMgrError(f"Unknown resource: {rname}")

        res = data["resources"].pop(rname)
        knames = list(res.get("key_names", []))

        unused_keys: List[str] = []
        shared_keys: List[Tuple[str, List[str]]] = []
        for kname in knames:
            if kname not in data["keys"]:
                continue
            still_used = self.resources_using_key(data, kname)
            if still_used:
                shared_keys.append((kname, still_used))
            else:
                unused_keys.append(kname)

        if args.archive_unused_keys or args.delete_unused_keys:
            for kname in unused_keys:
                kobj = data["keys"].pop(kname)
                self._dispose_key_files(kobj, delete_files=args.delete_unused_keys)

        self.save_inventory(data)
        self.write_ssh_config(data)

        print(f"Removed resource '{rname}' and updated {self.ssh_config_path}.")
        for kname, users in shared_keys:
            print(f"  Kept shared key '{kname}' (still used by: {', '.join(users)}).")
        if unused_keys:
            if args.delete_unused_keys:
                print(f"  Deleted unused key(s): {', '.join(unused_keys)}.")
            elif args.archive_unused_keys:
                print(f"  Archived unused key(s): {', '.join(unused_keys)}.")
            else:
                print(f"  Unused key(s) kept in inventory: {', '.join(unused_keys)} (remove with 'key-remove').")

    def cmd_attach(self, args: argparse.Namespace) -> None:
        """Attach one or more existing reusable keys to a resource."""
        data = self.load_inventory()
        rname = validate_resource_name(args.resource)
        if rname not in data["resources"]:
            raise KeyMgrError(f"Unknown resource: {rname}")
        res = data["resources"][rname]
        preset = resolve_preset(res.get("preset"), res.get("hostname"))

        attached: List[str] = list(res.get("key_names", []))
        newly_added: List[str] = []
        for raw_kname in args.keys:
            kname = validate_resource_name(raw_kname)
            if kname not in data["keys"]:
                raise KeyMgrError(f"Unknown key: {kname}. Create it first with 'key-add {kname}'.")
            kprof = data["keys"][kname].get("profile")
            if preset and kprof and kprof not in preset.supported_profiles:
                raise KeyMgrError(
                    f"Key '{kname}' (profile '{kprof}') is not supported by preset '{preset.name}' "
                    f"({', '.join(preset.supported_profiles)}). See {preset.docs_url}"
                )
            if kname not in attached:
                attached.append(kname)
                newly_added.append(kname)

        res["key_names"] = attached
        if res.get("updated_at") is None:
            res["updated_at"] = utc_now_iso()
        self.save_inventory(data)
        self.write_ssh_config(data)
        if newly_added:
            print(f"Attached key(s) {', '.join(newly_added)} to '{rname}'. Active keys: {', '.join(attached)}.")
        else:
            print(f"All specified keys were already attached to '{rname}' ({', '.join(attached)}).")

    def cmd_detach(self, args: argparse.Namespace) -> None:
        """Detach a reusable key from a resource without deleting the key itself."""
        data = self.load_inventory()
        rname = validate_resource_name(args.resource)
        kname = validate_resource_name(args.key)
        if rname not in data["resources"]:
            raise KeyMgrError(f"Unknown resource: {rname}")
        res = data["resources"][rname]
        attached: List[str] = list(res.get("key_names", []))
        if kname not in attached:
            raise KeyMgrError(f"Key '{kname}' is not attached to resource '{rname}'.")
        if len(attached) == 1 and not args.force:
            raise KeyMgrError(
                f"Key '{kname}' is the only key attached to '{rname}'. "
                "Attach another key first or pass --force."
            )

        attached.remove(kname)
        res["key_names"] = attached
        if res.get("updated_at") is None:
            res["updated_at"] = utc_now_iso()
        self.save_inventory(data)
        self.write_ssh_config(data)
        print(f"Detached key '{kname}' from '{rname}'. Remaining keys: {', '.join(attached) or '(none)'}.")

    def cmd_add(self, args: argparse.Namespace) -> None:
        data = self.load_inventory()
        name = validate_resource_name(args.name)
        if name in data["resources"]:
            raise KeyMgrError(f"Resource {name!r} already exists. Use 'rotate' or 'attach' to update its keys.")

        preset = resolve_preset(args.preset, args.hostname)
        raw_hostname = args.hostname or (preset.hostnames[0] if preset and preset.hostnames else None)
        if not raw_hostname:
            raise KeyMgrError("--hostname is required (or specify a --preset with a default hostname).")
        hostname = validate_config_value("hostname", raw_hostname)

        user_val = args.user if args.user is not None else (preset.default_user if preset else None)
        user = validate_config_value("user", user_val) if user_val else None
        port = args.port if args.port is not None else (preset.default_port if preset else 22)
        deploy_method = args.deploy_method or (preset.deploy_method if preset else "ssh")
        profile_name = args.profile or (preset.recommended_profile if preset else data["policy"]["default_profile"])

        if preset and profile_name not in preset.supported_profiles:
            raise KeyMgrError(
                f"Profile '{profile_name}' is not in preset '{preset.name}' supported profiles "
                f"({', '.join(preset.supported_profiles)}). See {preset.docs_url}"
            )

        proxy_jump = validate_config_value("proxy-jump", args.proxy_jump) if args.proxy_jump else None
        extra_cfg = [validate_config_value("extra-config", item) for item in (args.extra_config or [])]

        now = utc_now_iso()
        key_names: List[str] = []
        created_key_rec: Optional[Dict[str, Any]] = None

        if args.keys:
            for raw_kname in args.keys:
                kname = validate_resource_name(raw_kname)
                if kname not in data["keys"]:
                    raise KeyMgrError(f"Unknown key: {kname}. Create it first with 'key-add {kname}'.")
                kprof = data["keys"][kname].get("profile")
                if preset and kprof and kprof not in preset.supported_profiles:
                    raise KeyMgrError(
                        f"Key '{kname}' (profile '{kprof}') is not supported by preset '{preset.name}' "
                        f"({', '.join(preset.supported_profiles)}). See {preset.docs_url}"
                    )
                if kname not in key_names:
                    key_names.append(kname)
        else:
            if name in data["keys"]:
                raise KeyMgrError(
                    f"A reusable key named '{name}' already exists. Pass --key {name} to reuse it."
                )
            created_key_rec = self.generate_key(
                name,
                profile_name,
                version=1,
                kdf_rounds=int(data["policy"]["kdf_rounds"]),
                no_passphrase=args.no_passphrase,
            )
            data["keys"][name] = {
                "name": name,
                "profile": profile_name,
                "allow_no_passphrase": bool(args.no_passphrase),
                "active_key": created_key_rec,
                "pending_key": None,
                "retired_keys": [],
                "created_at": now,
                "updated_at": now,
            }
            key_names.append(name)

        key_restrictions: Dict[str, Any] = {}
        restriction = build_restriction_from_args(args)
        if restriction is not None:
            scope_key = getattr(args, "restrict_key", None)
            if scope_key and scope_key not in key_names:
                raise KeyMgrError(f"Key '{scope_key}' is not attached to resource '{name}'.")
            key_restrictions[scope_key or "*"] = restriction

        data["resources"][name] = {
            "name": name,
            "preset": preset.name if preset else None,
            "hostname": hostname,
            "user": user,
            "port": port,
            "proxy_jump": proxy_jump,
            "profile": profile_name,
            "deploy_method": deploy_method,
            "verify_cmd": args.verify_cmd,
            "extra_config": extra_cfg,
            "key_names": key_names,
            "key_restrictions": key_restrictions,
            "created_at": now,
            "updated_at": now,
        }
        self.save_inventory(data)
        self.write_ssh_config(data)

        if created_key_rec:
            pub = format_authorized_key_line(
                read_public_key(Path(created_key_rec["path"])),
                get_key_restriction(data["resources"][name], name),
            )
            print(f"\nAdded resource '{name}' (fingerprint: {created_key_rec['fingerprint']}).")
            print(f"Updated SSH config: {self.ssh_config_path}")
            if preset:
                print(f"Preset: {preset.display_name} — add key at {preset.keys_ui_url}")
            print("\nPublic key to install on the resource:")
            print(f"  {pub}")
        else:
            print(f"\nAdded resource '{name}' reusing key(s): {', '.join(key_names)}.")
            print(f"Updated SSH config: {self.ssh_config_path}")
            if preset:
                print(f"Preset: {preset.display_name} — ensure keys are added at {preset.keys_ui_url}")

    def cmd_import(self, args: argparse.Namespace) -> None:
        """Bring an existing resource & key under management without breaking it."""
        data = self.load_inventory()
        name = validate_resource_name(args.name)
        if name in data["resources"]:
            raise KeyMgrError(f"Resource {name!r} already exists.")

        src_key = Path(args.key_path).expanduser().resolve()
        if not src_key.exists():
            raise KeyMgrError(f"Key file does not exist: {src_key}")

        preset = resolve_preset(args.preset, args.hostname)
        raw_hostname = args.hostname or (preset.hostnames[0] if preset and preset.hostnames else None)
        if not raw_hostname:
            raise KeyMgrError("--hostname is required (or specify a --preset with a default hostname).")
        hostname = validate_config_value("hostname", raw_hostname)

        user_val = args.user if args.user is not None else (preset.default_user if preset else None)
        user = validate_config_value("user", user_val) if user_val else None
        port = args.port if args.port is not None else (preset.default_port if preset else 22)
        deploy_method = args.deploy_method or (preset.deploy_method if preset else "ssh")
        proxy_jump = validate_config_value("proxy-jump", args.proxy_jump) if args.proxy_jump else None
        extra_cfg = [validate_config_value("extra-config", item) for item in (args.extra_config or [])]

        kname = validate_resource_name(args.key_name or name)
        if kname in data["keys"]:
            raise KeyMgrError(f"Key {kname!r} already exists. Use 'add --key {kname}' or choose another --key-name.")

        # Copy or reference? Default: copy into managed keys/ so originals are untouched.
        if args.in_place:
            managed_key_path = src_key
        else:
            ensure_private_dir(self.keys_dir)
            managed_key_path = self.keys_dir / f"{kname}_imported_v1"
            shutil.copy2(src_key, managed_key_path)
            os.chmod(managed_key_path, 0o600)
            src_pub = Path(f"{src_key}.pub")
            if src_pub.exists():
                dst_pub = Path(f"{managed_key_path}.pub")
                shutil.copy2(src_pub, dst_pub)
                os.chmod(dst_pub, 0o644)

        info = inspect_key_file(managed_key_path)
        mtime = dt.datetime.fromtimestamp(src_key.stat().st_mtime, tz=dt.timezone.utc).replace(microsecond=0)
        target_profile = args.profile or (preset.recommended_profile if preset else data["policy"]["default_profile"])
        if target_profile not in PROFILES:
            raise KeyMgrError(f"Unknown target profile: {target_profile}")

        now = utc_now_iso()
        data["keys"][kname] = {
            "name": kname,
            "profile": target_profile,
            "allow_no_passphrase": False,
            "active_key": {
                "version": 1,
                "profile": "imported",
                "path": str(managed_key_path),
                "pub_path": str(Path(f"{managed_key_path}.pub")),
                "fingerprint": info.get("fingerprint", ""),
                "key_type": info.get("key_type", ""),
                "bits": info.get("bits"),
                "created_at": mtime.isoformat(),
            },
            "pending_key": None,
            "retired_keys": [],
            "created_at": now,
            "updated_at": now,
        }
        data["resources"][name] = {
            "name": name,
            "preset": preset.name if preset else None,
            "hostname": hostname,
            "user": user,
            "port": port,
            "proxy_jump": proxy_jump,
            "profile": target_profile,
            "deploy_method": deploy_method,
            "verify_cmd": args.verify_cmd,
            "extra_config": extra_cfg,
            "key_names": [kname],
            "created_at": now,
            "updated_at": now,
        }
        self.save_inventory(data)
        self.write_ssh_config(data)

        print(f"Imported resource '{name}' using key '{kname}' at {managed_key_path} ({info.get('key_type')}, {info.get('bits')} bits).")
        print(f"Target profile set to '{target_profile}'. Run 'audit' or 'rotate {name}' when ready to upgrade.")

    def cmd_list(self) -> None:
        data = self.load_inventory()
        resources = data["resources"]
        keys_map = data.get("keys", {})
        if not resources:
            print("No managed resources yet. Use 'add' or 'import' to register one.")
            return

        header = f"{'RESOURCE':<18} {'HOST':<24} {'KEYS':<22} {'STATE'}"
        print(header)
        print("-" * len(header))
        for name in sorted(resources):
            res = resources[name]
            knames = res.get("key_names", [])
            rotating = any(keys_map.get(k, {}).get("pending_key") for k in knames)
            state = "ROTATING (dual-key)" if rotating else "active"
            host_display = res.get("hostname", "")
            if res.get("user"):
                host_display = f"{res['user']}@{host_display}"
            keys_display = ", ".join(knames) or "(none)"
            print(f"{name:<18} {host_display:<24} {keys_display:<22} {state}")

    def audit_key(
        self,
        kobj: Dict[str, Any],
        policy: Dict[str, Any],
        *,
        desired_profile_name: Optional[str] = None,
        preset: Optional[ResourcePreset] = None,
    ) -> List[Tuple[str, str]]:
        """Return list of (severity, message) findings for a single managed key."""
        findings: List[Tuple[str, str]] = []
        active = kobj.get("active_key")
        if not active:
            findings.append(("ERROR", f"Key '{kobj['name']}' has no active key configured."))
            return findings

        key_path = Path(active["path"])
        is_pkcs11 = active.get("storage") == "pkcs11"
        if is_pkcs11:
            if not key_path.exists():
                findings.append(("ERROR", f"PKCS#11 public key file missing for '{kobj['name']}': {key_path}"))
                return findings
            prov = active.get("provider")
            if prov and not Path(prov).is_file():
                findings.append(("WARN", f"PKCS#11 provider library missing for '{kobj['name']}': {prov}"))
            info = inspect_key_file(key_path)
            info["unencrypted"] = False  # Private key is token/PIN-protected, not a local file
        else:
            info = inspect_key_file(key_path)
            if not info["exists"]:
                findings.append(("ERROR", f"Key '{kobj['name']}' file missing: {key_path}"))
                return findings
            if info["mode"] & 0o077:
                findings.append(("ERROR", f"Insecure permissions {oct(info['mode'])} on {key_path} (expected 0o600)."))

        key_type = info["key_type"]
        bits = info["bits"] or 0
        min_rsa = int(policy.get("min_rsa_bits", 3072))
        if key_type in {"DSA", "DSS"}:
            findings.append(("ERROR", f"Key '{kobj['name']}' is deprecated DSA — must rotate immediately."))
        elif key_type == "RSA" and bits < min_rsa:
            findings.append(("ERROR", f"Weak RSA key '{kobj['name']}' ({bits} bits < {min_rsa} bits minimum) — rotate."))
        elif key_type == "ECDSA" and bits < 384:
            findings.append(("WARN", f"ECDSA-{bits} key '{kobj['name']}'; prefer Ed25519 or PQ-hybrid."))

        target_prof_name = desired_profile_name or kobj.get("profile") or policy["default_profile"]
        target_prof = PROFILES.get(target_prof_name)
        if preset and target_prof_name not in preset.supported_profiles:
            findings.append((
                "ERROR",
                f"Key '{kobj['name']}' profile '{target_prof_name}' is not supported by preset '{preset.name}'.",
            ))
        if target_prof and active.get("profile") != target_prof.name:
            findings.append((
                "WARN",
                f"Key '{kobj['name']}' active profile is '{active.get('profile')}' ({key_type}), "
                f"target profile is '{target_prof.name}' ({target_prof.ssh_type}) — upgrade recommended.",
            ))
        elif target_prof and not target_prof.recommended:
            findings.append(("WARN", f"Key '{kobj['name']}' uses legacy profile '{target_prof.name}'."))

        max_age = int(policy.get("max_age_days", 365))
        created_at = active.get("created_at")
        if created_at:
            age_days = (dt.datetime.now(dt.timezone.utc) - parse_iso_dt(created_at)).days
            if age_days > max_age:
                findings.append(("WARN", f"Key '{kobj['name']}' age is {age_days} days (policy max: {max_age} days) — rotate."))

        if info["unencrypted"] and not kobj.get("allow_no_passphrase"):
            findings.append(("WARN", f"Private key '{kobj['name']}' has no passphrase."))

        if kobj.get("pending_key"):
            findings.append((
                "INFO",
                f"Key '{kobj['name']}' rotation in progress (pending v{kobj['pending_key']['version']}). "
                f"Run 'verify' then 'finalize {kobj['name']}'.",
            ))

        # SSH CA Certificate checks (if a certificate is attached to active_key)
        cert_meta = active.get("cert")
        if cert_meta:
            cert_path = Path(cert_meta["cert_path"])
            cinfo = inspect_cert_file(cert_path)
            if not cinfo.get("exists"):
                findings.append(("ERROR", f"Certificate file missing for key '{kobj['name']}': {cert_path}"))
            elif not cinfo.get("valid_format"):
                findings.append(("ERROR", f"Certificate file invalid for key '{kobj['name']}': {cert_path}"))
            elif cinfo.get("valid_to") and cinfo["valid_to"] != "forever":
                try:
                    # ssh-keygen -L prints local naive ISO timestamps (YYYY-MM-DDTHH:MM:SS)
                    valid_to = parse_iso_dt(cinfo["valid_to"])
                    now_local = dt.datetime.now()
                    remaining = valid_to - now_local
                    if remaining.total_seconds() <= 0:
                        findings.append((
                            "ERROR",
                            f"SSH certificate for key '{kobj['name']}' EXPIRED at {cinfo['valid_to']} — re-sign with 'cert-sign'.",
                        ))
                    elif remaining.total_seconds() < 86400:
                        hours = int(remaining.total_seconds() // 3600)
                        findings.append((
                            "WARN",
                            f"SSH certificate for key '{kobj['name']}' expires in {hours}h ({cinfo['valid_to']}) — re-sign soon.",
                        ))
                except ValueError:
                    pass

        return findings

    def audit_resource(self, res: Dict[str, Any], data: Dict[str, Any]) -> List[Tuple[str, str]]:
        """Return list of (severity, message) findings for a resource and all its attached keys."""
        policy = data["policy"]
        keys_map = data.get("keys", {})
        knames = res.get("key_names", [])
        if not knames:
            return [("ERROR", "No keys attached to resource.")]

        preset = resolve_preset(res.get("preset"), res.get("hostname"))
        findings: List[Tuple[str, str]] = []
        for kname in knames:
            kobj = keys_map.get(kname)
            if not kobj:
                findings.append(("ERROR", f"Attached key '{kname}' is missing from inventory."))
                continue
            findings.extend(
                self.audit_key(
                    kobj,
                    policy,
                    desired_profile_name=kobj.get("profile") or res.get("profile"),
                    preset=preset,
                )
            )
            restr = get_key_restriction(res, kname)
            if restr and restr.get("command") and not restr.get("restrict"):
                opts_lower = {o.lower() for o in restr.get("options", [])}
                if "no-port-forwarding" not in opts_lower:
                    findings.append((
                        "WARN",
                        f"Key '{kname}' has forced command without 'restrict' or 'no-port-forwarding'.",
                    ))
        return findings

    def cmd_audit(self, args: argparse.Namespace) -> int:
        data = self.load_inventory()
        resources = data["resources"]
        if not resources:
            print("No managed resources to audit.")
            return 0

        targets = [args.name] if args.name else sorted(resources)
        exit_code = 0
        for name in targets:
            if name not in resources:
                raise KeyMgrError(f"Unknown resource: {name}")
            findings = self.audit_resource(resources[name], data)
            if not findings:
                print(f"[OK]    {name}")
                continue
            for sev, msg in findings:
                print(f"[{sev:<5}] {name}: {msg}")
                if sev in {"ERROR", "WARN"}:
                    exit_code = 1
        return exit_code

    def cmd_policy(self, args: argparse.Namespace) -> None:
        data = self.load_inventory()
        policy = data["policy"]
        changed = False

        if args.default_profile is not None:
            if args.default_profile not in PROFILES:
                raise KeyMgrError(f"Unknown profile: {args.default_profile}")
            policy["default_profile"] = args.default_profile
            changed = True
        if args.max_age_days is not None:
            if args.max_age_days < 1:
                raise KeyMgrError("--max-age-days must be >= 1")
            policy["max_age_days"] = args.max_age_days
            changed = True
        if args.kdf_rounds is not None:
            if args.kdf_rounds < 16:
                raise KeyMgrError("--kdf-rounds must be >= 16")
            policy["kdf_rounds"] = args.kdf_rounds
            changed = True

        if changed:
            self.save_inventory(data)
            print("Updated policy.")
        print(json.dumps(policy, indent=2))

    def _save_pkcs11_key_record(
        self,
        kname: str,
        selected: Dict[str, Any],
        version: int,
        profile_name: str,
    ) -> Dict[str, Any]:
        """Persist the exported PKCS#11 public key into keys/ and build a key record."""
        ensure_private_dir(self.keys_dir)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
        pub_path = self.keys_dir / f"{kname}_pkcs11_{stamp}_v{version}.pub"
        atomic_write(pub_path, selected["pubkey"] + "\n", mode=0o644)
        return {
            "version": version,
            "storage": "pkcs11",
            "profile": profile_name,
            "provider": selected["provider"],
            "pkcs11_uri": selected.get("uri", ""),
            "pkcs11_label": selected.get("label", ""),
            "path": str(pub_path),
            "pub_path": str(pub_path),
            "fingerprint": selected.get("fingerprint", ""),
            "key_type": selected.get("key_type", ""),
            "bits": selected.get("bits"),
            "created_at": utc_now_iso(),
        }

    def cmd_pkcs11_list(self, args: argparse.Namespace) -> None:
        """Enumerate SSH-compatible public keys available on a PKCS#11 token."""
        provider = resolve_pkcs11_provider(args.provider)
        keys = enumerate_pkcs11_keys(provider)
        if not keys:
            print(f"No SSH-compatible keys found on PKCS#11 provider: {provider}")
            return
        print(f"PKCS#11 provider: {provider}\n")
        header = f"{'#':<4} {'TYPE':<14} {'BITS':<6} {'FINGERPRINT':<52} {'LABEL / URI'}"
        print(header)
        print("-" * len(header))
        for k in keys:
            desc = k["label"] or k["uri"] or k["comment"]
            bits_s = str(k["bits"]) if k["bits"] is not None else "-"
            print(f"{k['index']:<4} {k['key_type']:<14} {bits_s:<6} {k['fingerprint']:<52} {desc}")

    def cmd_pkcs11_import(self, args: argparse.Namespace) -> None:
        """Import a public key from a PKCS#11 smartcard/token as a reusable named key."""
        data = self.load_inventory()
        kname = validate_resource_name(args.name)
        if kname in data["keys"]:
            raise KeyMgrError(f"Key {kname!r} already exists. Use 'rotate {kname} --pkcs11-provider ...' to upgrade it.")

        provider = resolve_pkcs11_provider(args.provider)
        token_keys = enumerate_pkcs11_keys(provider)
        selected = select_pkcs11_key(token_keys, index=args.index, match=args.match)

        profile_name = args.profile or infer_profile_from_algo(selected["algo"])
        if profile_name not in PROFILES:
            raise KeyMgrError(f"Unknown profile: {profile_name}")

        key_rec = self._save_pkcs11_key_record(kname, selected, version=1, profile_name=profile_name)
        now = utc_now_iso()
        data["keys"][kname] = {
            "name": kname,
            "profile": profile_name,
            "allow_no_passphrase": False,
            "active_key": key_rec,
            "pending_key": None,
            "retired_keys": [],
            "created_at": now,
            "updated_at": now,
        }
        self.save_inventory(data)

        print(f"Imported PKCS#11 key '{kname}' ({key_rec['key_type']}, {key_rec['fingerprint']}).")
        print(f"  Provider: {provider}")
        print(f"  Pubkey:   {key_rec['pub_path']}")
        print(f"Attach to resources with: ssh-keymgr attach <resource> {kname}")

    def cmd_pkcs11_keygen(self, args: argparse.Namespace) -> None:
        """Generate a new keypair on a PKCS#11 token via pkcs11-tool and import it into ssh-keymgr."""
        data = self.load_inventory()
        kname = validate_resource_name(args.name)
        if kname in data["keys"]:
            raise KeyMgrError(f"Key {kname!r} already exists.")

        provider = resolve_pkcs11_provider(args.provider)
        p11_key_type, inferred_profile = PKCS11_KEYGEN_TYPE_MAP[args.key_type]
        label = validate_config_value("label", args.label or kname)

        cmd = [
            "pkcs11-tool",
            "--module", str(provider),
            "--login",
            "--keypairgen",
            "--key-type", p11_key_type,
            "--label", label,
        ]
        if args.slot is not None:
            cmd.extend(["--slot", str(args.slot)])
        if args.key_id:
            cmd.extend(["--id", args.key_id])
        if args.pin is not None:
            cmd.extend(["--pin", args.pin])

        print(f"Generating {args.key_type} keypair '{label}' on PKCS#11 token ({provider})...")
        run_cmd(cmd, capture=args.pin is not None, check=True)

        token_keys = enumerate_pkcs11_keys(provider)
        selected = select_pkcs11_key(token_keys, match=label)
        profile_name = args.profile or inferred_profile

        key_rec = self._save_pkcs11_key_record(kname, selected, version=1, profile_name=profile_name)
        now = utc_now_iso()
        data["keys"][kname] = {
            "name": kname,
            "profile": profile_name,
            "allow_no_passphrase": False,
            "active_key": key_rec,
            "pending_key": None,
            "retired_keys": [],
            "created_at": now,
            "updated_at": now,
        }
        self.save_inventory(data)

        print(f"Generated and registered PKCS#11 key '{kname}' ({key_rec['key_type']}, {key_rec['fingerprint']}).")
        print(f"  Provider: {provider}")
        print(f"  Pubkey:   {key_rec['pub_path']}")
        print(f"Attach to resources with: ssh-keymgr attach <resource> {kname}")

    def cmd_rotate(self, args: argparse.Namespace) -> None:
        """Phase 1: Generate a new key version (or select a PKCS#11 token key) and enable dual-key mode."""
        data = self.load_inventory()
        kname, affected_resources = self.resolve_key_target(data, args.name, args.key)
        kobj = data["keys"][kname]

        if kobj.get("pending_key"):
            raise KeyMgrError(
                f"Key '{kname}' already has a pending rotation (v{kobj['pending_key']['version']}). "
                f"Run 'verify' + 'finalize {kname}', or 'rollback {kname}' first."
            )

        next_ver = self.next_version(kobj)
        if args.pkcs11_provider:
            provider = resolve_pkcs11_provider(args.pkcs11_provider)
            token_keys = enumerate_pkcs11_keys(provider)
            selected = select_pkcs11_key(token_keys, index=args.pkcs11_index, match=args.pkcs11_match)
            target_profile = args.profile or infer_profile_from_algo(selected["algo"])
            for rname in affected_resources:
                res = data["resources"][rname]
                preset = resolve_preset(res.get("preset"), res.get("hostname"))
                if preset and target_profile not in preset.supported_profiles:
                    raise KeyMgrError(
                        f"Cannot rotate key '{kname}' to '{target_profile}': resource '{rname}' "
                        f"(preset '{preset.name}') only supports {', '.join(preset.supported_profiles)}."
                    )
            new_key = self._save_pkcs11_key_record(kname, selected, version=next_ver, profile_name=target_profile)
        else:
            target_profile = args.profile or kobj.get("profile") or data["policy"]["default_profile"]
            for rname in affected_resources:
                res = data["resources"][rname]
                preset = resolve_preset(res.get("preset"), res.get("hostname"))
                if preset and target_profile not in preset.supported_profiles:
                    raise KeyMgrError(
                        f"Cannot rotate key '{kname}' to '{target_profile}': resource '{rname}' "
                        f"(preset '{preset.name}') only supports {', '.join(preset.supported_profiles)}."
                    )
            new_key = self.generate_key(
                kname,
                target_profile,
                version=next_ver,
                kdf_rounds=int(data["policy"]["kdf_rounds"]),
                no_passphrase=args.no_passphrase,
            )

        now = utc_now_iso()
        kobj["profile"] = target_profile
        kobj["pending_key"] = new_key
        kobj["updated_at"] = now
        for rname in affected_resources:
            data["resources"][rname]["updated_at"] = now
        self.save_inventory(data)
        self.write_ssh_config(data)

        pub = read_public_key(Path(new_key["path"]))
        print(f"\nRotation started for key '{kname}' (dual-key mode active — existing access preserved).")
        print(f"  New (pending) key:  {new_key['path']} ({new_key['fingerprint']})")
        print(f"  Old (fallback) key: {kobj['active_key']['path']} ({kobj['active_key']['fingerprint']})")
        if affected_resources:
            print(f"  Affected resources: {', '.join(affected_resources)}")
        print("\nNext steps:")
        for rname in affected_resources:
            res = data["resources"][rname]
            if res.get("deploy_method") == "ssh":
                print(f"  - Deploy to '{rname}': ssh-keymgr deploy {rname} --key {kname}")
            else:
                preset = resolve_preset(res.get("preset"), res.get("hostname"))
                ui_hint = f" at {preset.keys_ui_url}" if preset else ""
                print(f"  - Add public key to '{rname}'{ui_hint} (keep old key until verified):")
                print(f"      {pub}")
            print(f"  - Verify '{rname}':    ssh-keymgr verify {rname} --key {kname}")
        print(f"  - Finalize rotation:  ssh-keymgr finalize {kname}")

    def _ssh_base_args(
        self,
        res: Dict[str, Any],
        identity_file: Optional[str] = None,
        *,
        profile: Optional[str] = None,
        batch_mode: bool = True,
        pkcs11_provider: Optional[str] = None,
        ignore_user_config: bool = False,
    ) -> List[str]:
        cmd = ["ssh"]
        if ignore_user_config:
            # Otherwise IdentityFile lines from ~/.ssh/config are tried too, and a
            # rejected -i key could silently fall back to an old key. The resource's own
            # extra_config (ProxyCommand etc.) is replayed as -o; Host aliases and settings
            # that live only in the user's ~/.ssh/config are not applied.
            cmd.extend(["-F", "/dev/null"])
            for extra in res.get("extra_config", []):
                cmd.extend(["-o", extra])
        if pkcs11_provider:
            cmd.extend(["-I", pkcs11_provider])
        if identity_file:
            cmd.extend(["-i", identity_file, "-o", "IdentitiesOnly=yes"])
        else:
            # Override any managed Host block's IdentitiesOnly=yes so existing
            # ssh-agent / default ~/.ssh/id_* / GSSAPI auth works during bootstrap.
            cmd.extend(["-o", "IdentitiesOnly=no"])
        if batch_mode:
            cmd.extend(["-o", "BatchMode=yes"])
        cmd.extend(["-o", "ConnectTimeout=10"])
        if profile == "pq-hybrid":
            cmd.extend(["-o", "PubkeyAcceptedAlgorithms=+ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert"])
        if res.get("port") and int(res["port"]) != 22:
            cmd.extend(["-p", str(res["port"])])
        if res.get("proxy_jump"):
            cmd.extend(["-J", res["proxy_jump"]])
        target = f"{res['user']}@{res['hostname']}" if res.get("user") else res["hostname"]
        cmd.append(target)
        return cmd

    def cmd_deploy(self, args: argparse.Namespace) -> None:
        """Install active (bootstrap) or pending (rotation) public key(s) to remote ~/.ssh/authorized_keys."""
        data = self.load_inventory()
        rname = validate_resource_name(args.name)
        if rname not in data["resources"]:
            raise KeyMgrError(f"Unknown resource: {rname}")
        res = data["resources"][rname]

        if res.get("deploy_method") != "ssh" and not args.force:
            raise KeyMgrError(
                f"Resource '{rname}' has deploy_method={res.get('deploy_method')!r}. "
                "Add the public key manually, or pass --force if it supports SSH authorized_keys."
            )

        auth_key_path: Optional[str] = None
        if args.auth_key:
            resolved_auth = Path(args.auth_key).expanduser().resolve()
            if not resolved_auth.exists():
                raise KeyMgrError(f"Authentication key file not found: {resolved_auth}")
            auth_key_path = str(resolved_auth)

        # Determine which attached key(s) to deploy
        if args.key:
            kname, _ = self.resolve_key_target(data, rname, args.key)
            target_keys = [kname]
        else:
            knames = list(res.get("key_names", []))
            if not knames:
                raise KeyMgrError(f"Resource '{rname}' has no attached keys.")
            rotating = [k for k in knames if data["keys"].get(k, {}).get("pending_key")]
            target_keys = rotating if rotating else knames

        remote_script = (
            "umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            "touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && "
            "KEY=$(cat) && "
            "grep -qxF \"$KEY\" ~/.ssh/authorized_keys || printf '%s\\n' \"$KEY\" >> ~/.ssh/authorized_keys"
        )

        for kname in target_keys:
            kobj = data["keys"][kname]
            pending = kobj.get("pending_key")
            active = kobj.get("active_key")
            deploy_rec = pending or active
            if not deploy_rec:
                raise KeyMgrError(f"Key '{kname}' has no public key to deploy.")
            slot_label = "pending" if pending else "active"

            if auth_key_path is not None:
                conn_identity: Optional[str] = auth_key_path
                auth_desc = f"specified auth key {auth_key_path}"
            elif args.default_auth:
                conn_identity = None
                auth_desc = "default SSH authentication (agent/default keys)"
            elif pending and active:
                conn_identity = active["path"]
                auth_desc = f"existing active key '{kname}'"
            else:
                conn_identity = None
                auth_desc = "default SSH authentication (agent/default keys)"

            raw_pub = read_public_key(Path(deploy_rec["path"]))
            auth_line = format_authorized_key_line(raw_pub, get_key_restriction(res, kname))
            conn_provider = (
                active.get("provider")
                if (conn_identity and active and conn_identity == active["path"] and active.get("storage") == "pkcs11")
                else None
            )
            cmd = self._ssh_base_args(
                res,
                conn_identity,
                batch_mode=not args.interactive,
                pkcs11_provider=conn_provider,
            ) + [remote_script]
            print(f"Deploying {slot_label} public key '{kname}' to '{rname}' using {auth_desc}...")
            run_cmd(cmd, capture=not args.interactive, check=True, input_text=auth_line + "\n")
            print(f"Deployed {slot_label} public key '{kname}' to '{rname}'. Existing authorized_keys remain untouched.")

            if args.verify:
                self.cmd_verify(argparse.Namespace(name=rname, key=kname, verify_cmd=None))
            else:
                print(f"Next: run 'ssh-keymgr verify {rname} --key {kname}' to confirm the key works.")

    def cmd_verify(self, args: argparse.Namespace) -> None:
        """Phase 2: Verify authentication strictly using the pending (or active) key."""
        data = self.load_inventory()
        rname = validate_resource_name(args.name)
        if rname not in data["resources"]:
            raise KeyMgrError(f"Unknown resource: {rname}")
        res = data["resources"][rname]
        kname, _ = self.resolve_key_target(data, rname, getattr(args, "key", None))
        kobj = data["keys"][kname]

        key_rec = kobj.get("pending_key") or kobj.get("active_key")
        label = "pending" if kobj.get("pending_key") else "active"
        if not key_rec:
            raise KeyMgrError(f"Key '{kname}' has no key file to verify.")

        verify_cmd = getattr(args, "verify_cmd", None) or res.get("verify_cmd")
        cmd = self._ssh_base_args(
            res,
            key_rec["path"],
            profile=key_rec.get("profile"),
            pkcs11_provider=key_rec.get("provider") if key_rec.get("storage") == "pkcs11" else None,
            ignore_user_config=True,
        )
        if verify_cmd:
            cmd.extend(shlex.split(verify_cmd))
        else:
            cmd.extend(["-T", "true"])

        print(f"Testing {label} key '{kname}' ({key_rec['fingerprint']}) against '{rname}'...")
        proc = run_cmd(cmd, capture=True, check=False)
        combined = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)

        if proc.returncode == 0:
            print(f"SUCCESS: {label} key '{kname}' authenticated cleanly to '{rname}'.")
            return

        if "successfully authenticated" in combined.lower() or "welcome to gitlab" in combined.lower():
            print(f"SUCCESS: {label} key '{kname}' authenticated to '{rname}'.")
            if combined:
                print(f"  Remote response: {combined}")
            return

        raise KeyMgrError(
            f"Verification FAILED for {label} key '{kname}' on '{rname}' (exit {proc.returncode}).\n"
            f"Output: {combined or '(no output)'}\n"
            "Your existing active key is still intact."
        )

    def _remove_remote_pubkey(
        self,
        res: Dict[str, Any],
        key_rec: Dict[str, Any],
        auth_rec: Dict[str, Any],
    ) -> None:
        """Remove every authorized_keys line of `key_rec`'s public key, authenticating with `auth_rec`."""
        line = read_public_key(Path(key_rec["path"]))
        cmd = self._ssh_base_args(
            res,
            auth_rec["path"],
            profile=auth_rec.get("profile"),
            pkcs11_provider=auth_rec.get("provider") if auth_rec.get("storage") == "pkcs11" else None,
        ) + [REMOTE_REMOVE_KEY_SCRIPT]
        run_cmd(cmd, capture=True, check=True, input_text=line + "\n")

    def cmd_finalize(self, args: argparse.Namespace) -> None:
        """Phase 3: Promote pending key to active and archive the old key."""
        data = self.load_inventory()
        kname, affected_resources = self.resolve_key_target(data, args.name, args.key)
        kobj = data["keys"][kname]

        pending = kobj.get("pending_key")
        old_active = kobj.get("active_key")
        if not pending:
            raise KeyMgrError(f"Key '{kname}' has no pending rotation to finalize.")

        if args.verify:
            for rname in affected_resources:
                self.cmd_verify(argparse.Namespace(name=rname, key=kname, verify_cmd=None))

        if args.remove_remote_old and old_active:
            for rname in affected_resources:
                res = data["resources"][rname]
                if res.get("deploy_method") != "ssh":
                    print(f"Skipping --remove-remote-old on manual resource '{rname}'.")
                    continue
                print(f"Removing old public key from '{rname}' using the new key...")
                self._remove_remote_pubkey(res, old_active, pending)

        if old_active:
            old_path = Path(old_active["path"])
            old_pub_path = Path(f"{old_path}.pub")
            archived_path = old_path
            if old_path.exists() and old_path.parent == self.keys_dir:
                ensure_private_dir(self.archive_dir)
                archived_path = self.archive_dir / old_path.name
                shutil.move(str(old_path), str(archived_path))
                os.chmod(archived_path, 0o400)
                if old_pub_path.exists():
                    archived_pub = self.archive_dir / old_pub_path.name
                    shutil.move(str(old_pub_path), str(archived_pub))
                    os.chmod(archived_pub, 0o444)

            retired_entry = dict(old_active)
            retired_entry["path"] = str(archived_path)
            retired_entry["retired_at"] = utc_now_iso()
            kobj.setdefault("retired_keys", []).append(retired_entry)

        now = utc_now_iso()
        kobj["active_key"] = pending
        kobj["pending_key"] = None
        kobj["updated_at"] = now
        for rname in affected_resources:
            data["resources"][rname]["updated_at"] = now
        self.save_inventory(data)
        self.write_ssh_config(data)

        print(f"Finalized rotation for key '{kname}'.")
        print(f"  Active key is now: {pending['path']} ({pending['fingerprint']})")
        if affected_resources:
            print(f"  Updated resources: {', '.join(affected_resources)}")
        if old_active and not args.remove_remote_old:
            print(f"  Reminder: remove the old key ({old_active['fingerprint']}) from affected resources once satisfied.")

    def cmd_rollback(self, args: argparse.Namespace) -> None:
        """Cancel a pending rotation without touching the existing active key."""
        data = self.load_inventory()
        kname, affected_resources = self.resolve_key_target(data, args.name, args.key)
        kobj = data["keys"][kname]

        pending = kobj.get("pending_key")
        if not pending:
            raise KeyMgrError(f"Key '{kname}' has no pending rotation to roll back.")

        ssh_resources = [r for r in affected_resources if data["resources"][r].get("deploy_method") == "ssh"]
        if args.remove_remote:
            if pending["fingerprint"] == kobj["active_key"]["fingerprint"]:
                print("Pending key is identical to the active key; leaving remote authorized_keys untouched.")
            else:
                auth_rec = kobj["active_key"]
                if args.auth_key:
                    auth_path = Path(args.auth_key).expanduser().resolve()
                    if not auth_path.exists():
                        raise KeyMgrError(f"Authentication key file not found: {auth_path}")
                    auth_rec = {"path": str(auth_path)}
                for rname in ssh_resources:
                    print(f"Removing pending public key from '{rname}'...")
                    self._remove_remote_pubkey(data["resources"][rname], pending, auth_rec)

        pending_path = Path(pending["path"])
        pending_pub = Path(f"{pending_path}.pub")
        if args.delete_pending:
            for p in (pending_path, pending_pub):
                if p.exists():
                    p.unlink()
        else:
            ensure_private_dir(self.archive_dir)
            if pending_path.exists():
                shutil.move(str(pending_path), str(self.archive_dir / f"aborted_{pending_path.name}"))
            if pending_pub.exists():
                shutil.move(str(pending_pub), str(self.archive_dir / f"aborted_{pending_pub.name}"))

        now = utc_now_iso()
        kobj["pending_key"] = None
        kobj["updated_at"] = now
        for rname in affected_resources:
            data["resources"][rname]["updated_at"] = now
        self.save_inventory(data)
        self.write_ssh_config(data)
        print(f"Rolled back pending rotation for key '{kname}'. Active key remains {kobj['active_key']['path']}.")
        if ssh_resources and not args.remove_remote:
            print(
                f"  Note: if you already ran 'deploy', the pending public key ({pending['fingerprint']}) is still in "
                f"authorized_keys on: {', '.join(ssh_resources)}. Re-run with 'rollback --remove-remote' before this "
                "step next time, or remove it manually."
            )

    def cmd_pubkey(self, args: argparse.Namespace) -> None:
        data = self.load_inventory()
        kname, _ = self.resolve_key_target(data, args.name, args.key)
        kobj = data["keys"][kname]
        slot = "pending_key" if (args.pending or (kobj.get("pending_key") and not args.active)) else "active_key"
        key_rec = kobj.get(slot)
        if not key_rec:
            raise KeyMgrError(f"Key '{kname}' has no {slot}.")
        raw_pub = read_public_key(Path(key_rec["path"]))
        if not args.raw and args.name in data["resources"]:
            restr = get_key_restriction(data["resources"][args.name], kname)
            print(format_authorized_key_line(raw_pub, restr))
        else:
            print(raw_pub)

    def run_ssh_probe(
        self,
        *,
        hostname: str,
        user: Optional[str] = None,
        port: int = 22,
        proxy_jump: Optional[str] = None,
        accept_new: bool = False,
        timeout: int = 10,
    ) -> ProbeResult:
        """Connect with ssh -vv and PreferredAuthentications=none to inspect server capabilities."""
        target = f"{user}@{hostname}" if user else hostname
        cmd = [
            "ssh",
            "-vv",
            "-o", "BatchMode=yes",
            "-o", "PreferredAuthentications=none",
            "-o", "PubkeyAuthentication=no",
            "-o", "PasswordAuthentication=no",
            "-o", "KbdInteractiveAuthentication=no",
            "-o", "GSSAPIAuthentication=no",
            "-o", f"ConnectTimeout={timeout}",
        ]
        if accept_new:
            cmd.extend(["-o", "StrictHostKeyChecking=accept-new"])
        if port != 22:
            cmd.extend(["-p", str(port)])
        if proxy_jump:
            cmd.extend(["-J", proxy_jump])
        cmd.append(target)

        proc = run_cmd(cmd, capture=True, check=False)
        return parse_ssh_probe_output(target, proc.stderr or "")

    def cmd_probe(self, args: argparse.Namespace) -> int:
        """Detect what a remote SSH resource supports and compare against policy."""
        data = self.load_inventory()
        policy = data["policy"]
        local_supported = supported_key_types()

        targets: Optional[List[Tuple[str], Optional[Dict[str, Any]], Optional[str, str], Optional[int, str], Optional[ResourcePreset]]] = []
        if args.all:
            if not data["resources"]:
                print("No managed resources to probe.")
                return 0
            for name in sorted(data["resources"]):
                res = data["resources"][name]
                preset = resolve_preset(res.get("preset"), res["hostname"])
                targets.append((
                    name,
                    res,
                    res["hostname"],
                    res.get("user"),
                    int(res.get("port") or 22),
                    res.get("proxy_jump"),
                    preset,
                ))
        elif args.hostname or args.preset:
            preset = resolve_preset(args.preset, args.hostname)
            raw_host = args.hostname or (preset.hostnames[0] if preset and preset.hostnames else None)
            if not raw_host:
                raise KeyMgrError("--hostname is required for presets without a default hostname.")
            targets.append((
                None,
                None,
                validate_config_value("hostname", raw_host),
                validate_config_value("user", args.user) if args.user else (preset.default_user if preset else None),
                args.port if args.port is not None else (preset.default_port if preset else 22),
                validate_config_value("proxy-jump", args.proxy_jump) if args.proxy_jump else None,
                preset,
            ))
        elif args.name:
            name = validate_resource_name(args.name)
            if name not in data["resources"]:
                raise KeyMgrError(f"Unknown resource: {name}")
            res = data["resources"][name]
            preset = resolve_preset(args.preset or res.get("preset"), res["hostname"])
            targets.append((
                name,
                res,
                res["hostname"],
                res.get("user"),
                int(res.get("port") or 22),
                res.get("proxy_jump"),
                preset,
            ))
        else:
            raise KeyMgrError("Specify a managed resource name, --all, --preset <name>, or --hostname <host>.")

        reports: List[Dict[str, Any]] = []
        exit_code = 0

        for name, res, hostname, user, port, proxy_jump, preset in targets:
            probe = self.run_ssh_probe(
                hostname=hostname,
                user=user,
                port=port,
                proxy_jump=proxy_jump,
                accept_new=args.accept_new,
                timeout=args.timeout,
            )
            report = evaluate_probe(
                probe,
                policy,
                local_supported,
                resource=res,
                preset=preset,
                keys_map=data.get("keys"),
            )
            if name:
                report["resource"] = name
            reports.append(report)
            if not report["policy_compatible"]:
                exit_code = 1

        if args.json:
            print(json.dumps(reports if len(reports) > 1 else reports[0], indent=2))
            return exit_code

        for idx, rep in enumerate(reports):
            if idx > 0:
                print()
            label = f"{rep['resource']} ({rep['target']})" if rep.get("resource") else rep["target"]
            print(f"=== Probe: {label} ===")
            if rep["error"] and not rep["used_preset_fallback"]:
                print(f"  Status:           FAILED ({rep['error']})")
                continue

            if rep["preset"]:
                print(f"  Matched preset:   {rep['preset']} ({rep['preset_docs_url']})")
            print(f"  Remote software:  {rep['remote_software'] or 'unknown'}")
            kex_note = " (post-quantum hybrid)" if rep["pq_kex"] else ""
            print(f"  Negotiated KEX:   {(rep['negotiated_kex'] or 'unknown')}{kex_note}")
            print(f"  Target profile:   {rep['target_profile']} -> {rep['target_verdict']}")
            print(f"  Best software:    {rep['best_software_profile'] or 'unknown'}")
            print(f"  FIDO2 (sk):       {'supported' if rep['fido2_supported'] else 'not advertised'}")
            print("  Profile compatibility:")
            for pname, pinfo in rep["profiles"].items():
                if pinfo["matched_sig_algs"]:
                    detail = f" ({', '.join(pinfo['matched_sig_algs'])})"
                elif pinfo["source"].startswith("preset:"):
                    detail = f" ({pinfo['source']}, documented)"
                else:
                    detail = ""
                print(f"    - {pname:<12} {pinfo['verdict']}{detail}")
            if not rep["server_sig_algs"] and rep["server_host_key_algs"]:
                print(f"  Host key algs (hint only): {', '.join(rep['server_host_key_algs'])}")
            for warn in rep["warnings"]:
                print(f"  [WARN] {warn}")
            for rec in rep["recommendations"]:
                print(f"  [TIP]  {rec}")

        return exit_code

    # ------------------------------------------------------------------
    # SSH CA & Certificate Management
    # ------------------------------------------------------------------

    def cmd_ca_init(self, args: argparse.Namespace) -> None:
        """Create a managed SSH Certificate Authority (user or host CA)."""
        data = self.load_inventory()
        ca_name = validate_resource_name(args.name)
        if ca_name in data["cas"]:
            raise KeyMgrError(f"SSH CA {ca_name!r} already exists. Use 'ca-rotate {ca_name}' to rotate it.")

        profile_name = args.profile or data["policy"]["default_profile"]
        ca_key = self.generate_key(
            ca_name,
            profile_name,
            version=1,
            kdf_rounds=int(data["policy"]["kdf_rounds"]),
            no_passphrase=args.no_passphrase,
            target_dir=self.cas_dir,
        )
        now = utc_now_iso()
        data["cas"][ca_name] = {
            "name": ca_name,
            "ca_type": args.ca_type,
            "profile": profile_name,
            "next_serial": 1,
            "active_key": ca_key,
            "pending_key": None,
            "retired_keys": [],
            "created_at": now,
            "updated_at": now,
        }
        self.save_inventory(data)

        pub = read_public_key(Path(ca_key["path"]))
        print(f"\nInitialized SSH {args.ca_type} CA '{ca_name}' (profile: {profile_name}, fp: {ca_key['fingerprint']}).")
        if args.ca_type == "user":
            print("Add this CA public key to /etc/ssh/trusted-user-ca-keys.pem (TrustedUserCAKeys):")
            print(f"  {pub}")
        else:
            print("Add this line to ~/.ssh/known_hosts (adjust pattern as needed):")
            print(f"  @cert-authority *.example.com {pub}")

    def cmd_ca_list(self) -> None:
        data = self.load_inventory()
        cas = data.get("cas", {})
        if not cas:
            print("No managed SSH CAs yet. Use 'ca-init <name>' to create one.")
            return
        header = f"{'CA':<18} {'TYPE':<6} {'PROFILE':<12} {'SERIAL':<8} {'STATE':<20} {'FINGERPRINT'}"
        print(header)
        print("-" * len(header))
        for ca_name in sorted(cas):
            ca = cas[ca_name]
            active = ca.get("active_key") or {}
            state = "ROTATING (dual-CA)" if ca.get("pending_key") else "active"
            print(
                f"{ca_name:<18} {ca.get('ca_type', ''):<6} {ca.get('profile', ''):<12} "
                f"{ca.get('next_serial', 1):<8} {state:<20} {active.get('fingerprint', '')}"
            )

    def cmd_ca_pubkey(self, args: argparse.Namespace) -> None:
        data = self.load_inventory()
        ca_name = validate_resource_name(args.name)
        if ca_name not in data["cas"]:
            raise KeyMgrError(f"Unknown SSH CA: {ca_name}")
        ca = data["cas"][ca_name]
        pubs: List[str] = []
        if ca.get("pending_key"):
            pubs.append(read_public_key(Path(ca["pending_key"]["path"])))
        if ca.get("active_key") and (args.all_active or not ca.get("pending_key") or not args.pending_only):
            pubs.append(read_public_key(Path(ca["active_key"]["path"])))
        for pub in pubs:
            if args.known_hosts_pattern:
                print(f"@cert-authority {args.known_hosts_pattern} {pub}")
            else:
                print(pub)

    def cmd_ca_rotate(self, args: argparse.Namespace) -> None:
        """Phase 1: Generate a new CA key while keeping the old CA active for zero-downtime rollover."""
        data = self.load_inventory()
        ca_name = validate_resource_name(args.name)
        if ca_name not in data["cas"]:
            raise KeyMgrError(f"Unknown SSH CA: {ca_name}")
        ca = data["cas"][ca_name]
        if ca.get("pending_key"):
            raise KeyMgrError(
                f"SSH CA '{ca_name}' already has a pending rotation. Run 'ca-finalize {ca_name}' or 'ca-rollback {ca_name}'."
            )

        target_profile = args.profile or ca.get("profile") or data["policy"]["default_profile"]
        next_ver = self.next_version(ca)
        new_ca_key = self.generate_key(
            ca_name,
            target_profile,
            version=next_ver,
            kdf_rounds=int(data["policy"]["kdf_rounds"]),
            no_passphrase=args.no_passphrase,
            target_dir=self.cas_dir,
        )
        ca["profile"] = target_profile
        ca["pending_key"] = new_ca_key
        ca["updated_at"] = utc_now_iso()
        self.save_inventory(data)

        print(f"\nStarted dual-CA rotation for '{ca_name}'.")
        print(f"  New (pending) CA key:  {new_ca_key['path']} ({new_ca_key['fingerprint']})")
        print(f"  Old (active) CA key:   {ca['active_key']['path']} ({ca['active_key']['fingerprint']})")
        print(f"\nNext steps:")
        print(f"  1. Distribute BOTH CA public keys to servers: ssh-keymgr ca-pubkey {ca_name} --all-active")
        print(f"  2. Once servers trust the new CA, finalize:   ssh-keymgr ca-finalize {ca_name}")

    def cmd_ca_finalize(self, args: argparse.Namespace) -> None:
        data = self.load_inventory()
        ca_name = validate_resource_name(args.name)
        if ca_name not in data["cas"]:
            raise KeyMgrError(f"Unknown SSH CA: {ca_name}")
        ca = data["cas"][ca_name]
        pending = ca.get("pending_key")
        old_active = ca.get("active_key")
        if not pending:
            raise KeyMgrError(f"SSH CA '{ca_name}' has no pending rotation to finalize.")

        if old_active:
            old_path = Path(old_active["path"])
            old_pub = Path(f"{old_path}.pub")
            archived_path = old_path
            if old_path.exists() and old_path.parent == self.cas_dir:
                ensure_private_dir(self.archive_dir)
                archived_path = self.archive_dir / old_path.name
                shutil.move(str(old_path), str(archived_path))
                os.chmod(archived_path, 0o400)
                if old_pub.exists():
                    archived_pub = self.archive_dir / old_pub.name
                    shutil.move(str(old_pub), str(archived_pub))
                    os.chmod(archived_pub, 0o444)
            retired = dict(old_active)
            retired["path"] = str(archived_path)
            retired["retired_at"] = utc_now_iso()
            ca.setdefault("retired_keys", []).append(retired)

        ca["active_key"] = pending
        ca["pending_key"] = None
        ca["updated_at"] = utc_now_iso()
        self.save_inventory(data)
        print(f"Finalized CA rotation for '{ca_name}'. Active CA key is now {pending['fingerprint']}.")

    def cmd_ca_rollback(self, args: argparse.Namespace) -> None:
        data = self.load_inventory()
        ca_name = validate_resource_name(args.name)
        if ca_name not in data["cas"]:
            raise KeyMgrError(f"Unknown SSH CA: {ca_name}")
        ca = data["cas"][ca_name]
        pending = ca.get("pending_key")
        if not pending:
            raise KeyMgrError(f"SSH CA '{ca_name}' has no pending rotation to roll back.")

        pending_path = Path(pending["path"])
        pending_pub = Path(f"{pending_path}.pub")
        ensure_private_dir(self.archive_dir)
        if pending_path.exists():
            shutil.move(str(pending_path), str(self.archive_dir / f"aborted_{pending_path.name}"))
        if pending_pub.exists():
            shutil.move(str(pending_pub), str(self.archive_dir / f"aborted_{pending_pub.name}"))
        ca["pending_key"] = None
        ca["updated_at"] = utc_now_iso()
        self.save_inventory(data)
        print(f"Rolled back pending CA rotation for '{ca_name}'.")

    def cmd_cert_sign(self, args: argparse.Namespace) -> None:
        """Sign a managed key (or external .pub file) with a managed SSH CA."""
        data = self.load_inventory()
        ca_name = validate_resource_name(args.ca)
        if ca_name not in data["cas"]:
            raise KeyMgrError(f"Unknown SSH CA: {ca_name}. Create it with 'ca-init {ca_name}'.")
        ca = data["cas"][ca_name]
        ca_key_rec = ca.get("pending_key") if (args.use_pending_ca and ca.get("pending_key")) else ca.get("active_key")
        if not ca_key_rec:
            raise KeyMgrError(f"SSH CA '{ca_name}' has no signing key.")

        serial = int(ca.get("next_serial", 1))
        principals = validate_config_value("principals", args.principals)
        validity = validate_config_value("validity", args.validity)

        kobj: Optional[Dict[str, Any]] = None
        slot = "pending_key" if args.pending else "active_key"
        if args.pub_file:
            pub_path = Path(args.pub_file).expanduser().resolve()
            if not pub_path.exists():
                raise KeyMgrError(f"Public key file not found: {pub_path}")
            key_id = args.key_id or f"{pub_path.stem}@{ca_name}-{serial}"
        else:
            if not args.target:
                raise KeyMgrError("Specify a managed key/resource target or --pub-file <path>.")
            kname, _ = self.resolve_key_target(data, args.target, args.key)
            kobj = data["keys"][kname]
            key_rec = kobj.get(slot)
            if not key_rec:
                raise KeyMgrError(f"Key '{kname}' has no {slot} to sign.")
            pub_path = Path(key_rec.get("pub_path") or f"{key_rec['path']}.pub")
            if not pub_path.exists():
                raise KeyMgrError(f"Public key file not found: {pub_path}")
            key_id = args.key_id or f"{kname}@{ca_name}-s{serial}"

        cmd = [
            "ssh-keygen",
            "-s", ca_key_rec["path"],
            "-I", key_id,
            "-n", principals,
            "-V", validity,
            "-z", str(serial),
        ]
        if ca.get("ca_type") == "host":
            cmd.append("-h")
        cert_opts = list(args.option or [])
        # Auto-propagate forced command / source-address restrictions when signing for a resource
        if not args.pub_file and args.target and args.target in data["resources"] and kobj is not None:
            restr = get_key_restriction(data["resources"][args.target], kobj["name"])
            if restr:
                if restr.get("command") and not any(o.startswith("force-command=") for o in cert_opts):
                    cert_opts.append(f"force-command={restr['command']}")
                if restr.get("from") and not any(o.startswith("source-address=") for o in cert_opts):
                    cert_opts.append(f"source-address={restr['from']}")
                if restr.get("restrict") and "clear" not in cert_opts:
                    cert_opts.append("clear")
        for opt in cert_opts:
            cmd.extend(["-O", validate_config_value("cert-option", opt)])
        cmd.append(str(pub_path))

        print(f"Signing {pub_path} with {ca['ca_type']} CA '{ca_name}' (serial={serial}, validity={validity})...")
        # Interactive if CA key is passphrase-protected
        ca_info = inspect_key_file(Path(ca_key_rec["path"]))
        run_cmd(cmd, capture=ca_info.get("unencrypted", False), check=True)

        # OpenSSH writes <stem>-cert.pub next to <stem>.pub
        cert_path = Path(str(pub_path)[:-4] + "-cert.pub") if str(pub_path).endswith(".pub") else Path(f"{pub_path}-cert.pub")
        if cert_path.exists():
            os.chmod(cert_path, 0o644)
        cinfo = inspect_cert_file(cert_path)

        ca["next_serial"] = serial + 1
        ca["updated_at"] = utc_now_iso()
        if kobj is not None:
            kobj[slot]["cert"] = {
                "cert_path": str(cert_path),
                "ca_name": ca_name,
                "serial": serial,
                "key_id": key_id,
                "principals": [p.strip() for p in principals.split(",") if p.strip()],
                "valid_from": cinfo.get("valid_from"),
                "valid_to": cinfo.get("valid_to"),
                "signed_at": utc_now_iso(),
            }
            kobj["updated_at"] = utc_now_iso()

        self.save_inventory(data)
        self.write_ssh_config(data)
        print(f"Signed certificate written to: {cert_path}")
        print(f"  Valid: from {cinfo.get('valid_from')} to {cinfo.get('valid_to')}")
        print(f"  Principals: {', '.join(cinfo.get('principals', []))}")

    def cmd_cert_show(self, args: argparse.Namespace) -> None:
        data = self.load_inventory()
        if args.cert_file:
            cert_path = Path(args.cert_file).expanduser().resolve()
        else:
            if not args.target:
                raise KeyMgrError("Specify a managed key/resource target or --cert-file <path>.")
            kname, _ = self.resolve_key_target(data, args.target, args.key)
            kobj = data["keys"][kname]
            slot = "pending_key" if (args.pending or (kobj.get("pending_key") and not args.active)) else "active_key"
            cert_meta = (kobj.get(slot) or {}).get("cert")
            if not cert_meta:
                raise KeyMgrError(f"Key '{kname}' ({slot}) has no signed certificate.")
            cert_path = Path(cert_meta["cert_path"])

        cinfo = inspect_cert_file(cert_path)
        if not cinfo.get("exists"):
            raise KeyMgrError(f"Certificate file not found: {cert_path}")
        print(cinfo["raw"].rstrip())

    def cmd_cert_revoke(self, args: argparse.Namespace) -> None:
        """Create or update a Key Revocation List (KRL) for a managed SSH CA."""
        data = self.load_inventory()
        ca_name = validate_resource_name(args.ca)
        if ca_name not in data["cas"]:
            raise KeyMgrError(f"Unknown SSH CA: {ca_name}")
        ca = data["cas"][ca_name]
        ca_pub = Path(f"{ca['active_key']['path']}.pub")
        krl_path = Path(args.krl).expanduser().resolve() if args.krl else (self.cas_dir / f"{ca_name}.krl")

        cmd = ["ssh-keygen", "-k", "-f", str(krl_path)]
        if krl_path.exists():
            cmd.append("-u")
        cmd.extend(["-s", str(ca_pub)])

        tmp_spec: Optional[Path] = None
        try:
            if args.serial is not None:
                fd, tmp_name = tempfile.mkstemp(prefix=".krl-spec-", dir=str(self.cas_dir))
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(f"serial: {args.serial}\n")
                tmp_spec = Path(tmp_name)
                cmd.append(str(tmp_spec))
            elif args.pub_file:
                cmd.append(str(Path(args.pub_file).expanduser().resolve()))
            elif args.key:
                kname = validate_resource_name(args.key)
                if kname not in data["keys"]:
                    raise KeyMgrError(f"Unknown key: {kname}")
                kobj = data["keys"][kname]
                cert_meta = (kobj.get("active_key") or {}).get("cert")
                if cert_meta and cert_meta.get("serial") is not None:
                    fd, tmp_name = tempfile.mkstemp(prefix=".krl-spec-", dir=str(self.cas_dir))
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(f"serial: {cert_meta['serial']}\n")
                    tmp_spec = Path(tmp_name)
                    cmd.append(str(tmp_spec))
                else:
                    cmd.append(f"{kobj['active_key']['path']}.pub")
            else:
                raise KeyMgrError("Specify --serial <N>, --key <name>, or --pub-file <path> to revoke.")

            run_cmd(cmd, capture=True, check=True)
            os.chmod(krl_path, 0o644)
        finally:
            if tmp_spec and tmp_spec.exists():
                tmp_spec.unlink()

        print(f"Updated Key Revocation List: {krl_path}")
        print(f"Configure on SSH servers with: RevokedKeys /etc/ssh/{krl_path.name}")

    def cmd_install_config(self, args: argparse.Namespace) -> None:
        """Idempotently add `Include <ssh_config_path>` at the top of ~/.ssh/config."""
        self.load_inventory()  # Ensure ssh_config exists
        ssh_dir = Path(args.ssh_config).expanduser().parent
        user_cfg = Path(args.ssh_config).expanduser()
        include_line = f"Include {ssh_config_quote(str(self.ssh_config_path))}"

        ensure_private_dir(ssh_dir)
        existing = user_cfg.read_text(encoding="utf-8") if user_cfg.exists() else ""
        if include_line in existing.splitlines():
            print(f"Already installed in {user_cfg}: {include_line}")
            return

        if user_cfg.exists():
            backup = user_cfg.with_suffix(".bak")
            shutil.copy2(user_cfg, backup)
            os.chmod(backup, 0o600)
            print(f"Backed up existing config to {backup}")

        new_content = f"{include_line}\n\n{existing}" if existing else f"{include_line}\n"
        atomic_write(user_cfg, new_content, mode=0o600)
        print(f"Added '{include_line}' to {user_cfg}.")


# ---------------------------------------------------------------------------
# Shell Completion (bash, zsh, fish)
# ---------------------------------------------------------------------------

FILE_VALUE_OPTIONS: FrozenSet[str] = frozenset({
    "--base-dir",
    "--key-path",
    "--auth-key",
    "--pub-file",
    "--cert-file",
    "--krl",
    "--ssh-config",
    "--provider",
    "--pkcs11-provider",
})

BASH_COMPLETION_SCRIPT = r"""# bash completion for ssh-keymgr
# Install: eval "$(ssh-keymgr completion bash)"
_ssh_keymgr_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local out
    out="$("${COMP_WORDS[0]}" _complete --cword "$COMP_CWORD" -- "${COMP_WORDS[@]}" 2>/dev/null)" || return 0
    if [[ "$out" == "__FILE__" ]]; then
        COMPREPLY=( $(compgen -f -- "$cur") )
        return 0
    fi
    COMPREPLY=( $(compgen -W "$out" -- "$cur") )
}
complete -F _ssh_keymgr_completions ssh-keymgr
"""

ZSH_COMPLETION_SCRIPT = r"""#compdef ssh-keymgr
# zsh completion for ssh-keymgr
# Install: eval "$(ssh-keymgr completion zsh)"
_ssh_keymgr() {
    local -a candidates
    local out
    local cword=$((CURRENT - 1))
    out="$("${words[1]}" _complete --cword "$cword" -- "${words[@]}" 2>/dev/null)" || return 0
    if [[ "$out" == "__FILE__" ]]; then
        _files
        return 0
    fi
    candidates=(${(f)out})
    compadd -a candidates
}
if (( $+functions[compdef] )); then
    compdef _ssh_keymgr ssh-keymgr
fi
"""

FISH_COMPLETION_SCRIPT = r"""# fish completion for ssh-keymgr
# Install: ssh-keymgr completion fish | source
function __ssh_keymgr_complete
    set -l tokens (commandline -opc)
    set -l current (commandline -ct)
    set -l words $tokens $current
    set -l cword (math (count $words) - 1)
    set -l out ($words[1] _complete --cword $cword -- $words 2>/dev/null)
    if test "$out" = "__FILE__"
        __fish_complete_path "$current"
        return
    end
    for item in $out
        echo $item
    end
end
complete -c ssh-keymgr -f -a '(__ssh_keymgr_complete)'
"""


def _load_inventory_readonly(base_dir: Path) -> Dict[str, Any]:
    inv_path = base_dir.expanduser().resolve() / "inventory.json"
    if not inv_path.is_file():
        return {"resources": {}, "keys": {}, "cas": {}}
    try:
        return json.loads(inv_path.read_text(encoding="utf-8"))
    except Exception:
        return {"resources": {}, "keys": {}, "cas": {}}


def compute_completions(words: List[str], cword: int, default_base_dir: str) -> List[str]:
    """Compute context-aware completion candidates for the word at index `cword`."""
    if cword < 0:
        return []
    cur = words[cword] if cword < len(words) else ""
    prev = words[cword - 1] if cword > 0 and cword - 1 < len(words) else ""

    # Respect --base-dir if provided on the command line
    base_dir_str = default_base_dir
    for i, w in enumerate(words):
        if w == "--base-dir" and i + 1 < len(words):
            base_dir_str = words[i + 1]
        elif w.startswith("--base-dir="):
            base_dir_str = w.split("=", 1)[1]

    parser = build_parser()
    subparsers_action = next(
        a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
    )
    primary_commands = [
        name for _title, names in COMMAND_GROUPS for name in names
        if name in subparsers_action.choices
    ]

    # Check if previous token expects a value
    if prev in FILE_VALUE_OPTIONS:
        return ["__FILE__"]

    # Locate the active subcommand (first non-option token after argv[0], skipping --base-dir value)
    cmd_name: Optional[str] = None
    cmd_idx: Optional[int] = None
    i = 1
    while i < min(cword, len(words)):
        tok = words[i]
        if tok == "--base-dir":
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        if tok in subparsers_action.choices:
            cmd_name = tok
            cmd_idx = i
            break
        i += 1

    # Completing top-level flags or subcommand name
    if cmd_name is None:
        if cur.startswith("-"):
            return [opt for opt in ("-h", "--help", "--base-dir") if opt.startswith(cur)]
        return [c for c in primary_commands if c.startswith(cur)]

    subparser = subparsers_action.choices[cmd_name]

    # Map option flags -> action for this subcommand
    opt_actions: Dict[str, argparse.Action] = {}
    for act in subparser._actions:
        for opt_str in act.option_strings:
            opt_actions[opt_str] = act

    inv = _load_inventory_readonly(Path(base_dir_str))
    res_names = sorted(inv.get("resources", {}).keys())
    key_names = sorted(inv.get("keys", {}).keys())
    ca_names = sorted(inv.get("cas", {}).keys())
    key_or_res = sorted(set(key_names) | set(res_names))

    # Completing an option value for `prev`
    if prev in opt_actions:
        act = opt_actions[prev]
        if act.nargs != 0:
            if prev == "--key":
                return [k for k in key_names if k.startswith(cur)]
            if act.choices:
                return [str(c) for c in act.choices if str(c).startswith(cur)]
            return []

    # Completing an option flag
    if cur.startswith("-"):
        return sorted(opt for opt in opt_actions if opt.startswith(cur))

    # Count positional arguments already provided after `cmd_idx`
    pos_args: List[str] = []
    j = (cmd_idx or 0) + 1
    while j < min(cword, len(words)):
        tok = words[j]
        if tok in opt_actions:
            act = opt_actions[tok]
            j += 1 if act.nargs == 0 else 2
            continue
        if tok.startswith("-"):
            j += 1
            continue
        pos_args.append(tok)
        j += 1

    pos_index = len(pos_args)
    canonical = {
        "rm": "remove",
        "delete": "remove",
        "edit": "update",
        "mod": "update",
        "key-rm": "key-remove",
    }.get(cmd_name, cmd_name)

    candidates: List[str] = []
    if canonical == "completion" and pos_index == 0:
        candidates = ["bash", "zsh", "fish"]
    elif canonical in {"update", "remove", "deploy", "verify", "audit", "probe"} and pos_index == 0:
        candidates = res_names
    elif canonical == "attach":
        candidates = res_names if pos_index == 0 else key_names
    elif canonical == "detach":
        if pos_index == 0:
            candidates = res_names
        elif pos_index == 1:
            attached = (inv.get("resources", {}).get(pos_args[0]) or {}).get("key_names", [])
            candidates = sorted(attached)
    elif canonical == "key-remove" and pos_index == 0:
        candidates = key_names
    elif canonical in {"rotate", "finalize", "rollback", "pubkey", "cert-show"} and pos_index == 0:
        candidates = key_or_res
    elif canonical in {"ca-pubkey", "ca-rotate", "ca-finalize", "ca-rollback", "cert-revoke"} and pos_index == 0:
        candidates = ca_names
    elif canonical == "cert-sign":
        if pos_index == 0:
            candidates = ca_names
        elif pos_index == 1:
            candidates = key_or_res

    return [c for c in candidates if c.startswith(cur)]


# ---------------------------------------------------------------------------
# CLI Definition
# ---------------------------------------------------------------------------

COMMAND_GROUPS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("Setup & Policy", ("install-config", "completion", "profiles", "presets", "policy")),
    ("Reusable Keys", ("key-add", "key-import", "key-list", "key-remove", "pubkey")),
    ("PKCS#11 Smartcards / Tokens", ("pkcs11-list", "pkcs11-import", "pkcs11-keygen")),
    ("Resources", ("add", "import", "list", "update", "remove", "attach", "detach")),
    ("Deployment, Verification & Rotation", ("deploy", "verify", "rotate", "finalize", "rollback")),
    ("Inspection & Auditing", ("probe", "audit")),
    (
        "SSH Certificate Authorities (CA) & Certificates",
        ("ca-init", "ca-list", "ca-pubkey", "ca-rotate", "ca-finalize", "ca-rollback",
         "cert-sign", "cert-show", "cert-revoke"),
    ),
)


class _GroupedSubcommandFormatter(argparse.HelpFormatter):
    """Render subcommands grouped into logical sections in top-level --help."""

    def _format_action(self, action: argparse.Action) -> str:
        if isinstance(action, argparse._SubParsersAction):
            help_map = {
                sub.dest: (sub.help or "")
                for sub in action._get_subactions()
                if sub.help != argparse.SUPPRESS
            }
            seen: Set[str] = set()
            lines: List[str] = []
            width = max((len(name) for name in help_map), default=12) + 2

            for title, names in COMMAND_GROUPS:
                present = [n for n in names if n in help_map]
                if not present:
                    continue
                lines.append(f"\n{title}:")
                for name in present:
                    seen.add(name)
                    lines.append(f"  {name:<{width}}{help_map[name]}")

            remaining = [n for n in help_map if n not in seen]
            if remaining:
                lines.append("\nOther:")
                for name in remaining:
                    lines.append(f"  {name:<{width}}{help_map[name]}")

            return "\n".join(lines).lstrip("\n") + "\n"
        return super()._format_action(action)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssh-keymgr",
        description="Produce, audit, probe, and zero-downtime upgrade safe SSH keys and CAs across resources.",
        epilog="Run 'ssh-keymgr <command> --help' for options of a specific command.",
        formatter_class=_GroupedSubcommandFormatter,
    )
    parser.add_argument(
        "--base-dir",
        default=os.environ.get("SSH_KEYMGR_DIR", "~/.ssh/keymgr"),
        help="Directory for managed keys, inventory, and generated SSH config (default: ~/.ssh/keymgr).",
    )

    sub = parser.add_subparsers(dest="command", title=argparse.SUPPRESS, metavar="<command>")

    # profiles
    sub.add_parser("profiles", help="Show supported cryptographic profiles and local OpenSSH capabilities.")

    # presets
    sub.add_parser("presets", help="Show predefined resource presets for Git forges (Codeberg, GitHub, GitLab, etc.).")

    # policy
    p_pol = sub.add_parser("policy", help="View or update global key strength and rotation policy.")
    p_pol.add_argument("--default-profile", choices=list(PROFILES), help="Default profile for new keys.")
    p_pol.add_argument("--max-age-days", type=int, help="Maximum key age before audit flags rotation.")
    p_pol.add_argument("--kdf-rounds", type=int, help="Minimum bcrypt KDF rounds for private keys.")

    # key-add / key-import / key-list / attach / detach
    p_ka = sub.add_parser("key-add", help="Generate a standalone reusable named SSH keypair.")
    p_ka.add_argument("name", help="Reusable key name (e.g. yubikey-main, work-ed25519).")
    p_ka.add_argument("--profile", choices=list(PROFILES), help="Key strength profile (default: policy default).")
    p_ka.add_argument("--no-passphrase", action="store_true", help="Generate without passphrase (not recommended).")

    p_ki = sub.add_parser("key-import", help="Import an existing key file as a reusable named key.")
    p_ki.add_argument("name", help="Reusable key name.")
    p_ki.add_argument("--key-path", required=True, help="Path to existing private key.")
    p_ki.add_argument("--profile", choices=list(PROFILES), help="Target profile to upgrade toward.")
    p_ki.add_argument("--in-place", action="store_true", help="Reference existing key in place instead of copying.")

    sub.add_parser("key-list", help="List all reusable keys and which resources use each key.")

    p_kr = sub.add_parser("key-remove", aliases=("key-rm",), help="Remove a reusable key (archives key files by default).")
    p_kr.add_argument("name", help="Reusable key name to remove.")
    p_kr.add_argument("--delete-files", action="store_true", help="Delete managed key files instead of archiving.")
    p_kr.add_argument("--force", action="store_true", help="Detach from resources and remove even if still in use.")

    p_att = sub.add_parser("attach", help="Attach one or more existing reusable keys to a resource.")
    p_att.add_argument("resource", help="Managed resource name.")
    p_att.add_argument("keys", nargs="+", help="One or more reusable key names to attach.")

    p_det = sub.add_parser("detach", help="Detach a reusable key from a resource.")
    p_det.add_argument("resource", help="Managed resource name.")
    p_det.add_argument("key", help="Reusable key name to detach.")
    p_det.add_argument("--force", action="store_true", help="Allow detaching the last remaining key.")

    # add
    p_add = sub.add_parser("add", help="Create a new resource (generates a fresh key or reuses --key).")
    p_add.add_argument("name", help="Short alias for the resource (used as SSH Host alias).")
    p_add.add_argument("--preset", choices=list(RESOURCE_PRESETS), help="Predefined resource preset (e.g. codeberg, github, gitlab).")
    p_add.add_argument("--hostname", help="Remote hostname or IP (optional when --preset has a default).")
    p_add.add_argument("--user", help="SSH username (optional when --preset sets a default).")
    p_add.add_argument("--port", type=int, help="SSH port (default: preset port or 22).")
    p_add.add_argument("--proxy-jump", help="Optional SSH ProxyJump bastion.")
    p_add.add_argument("--profile", choices=list(PROFILES), help="Key strength profile (default: preset or policy default).")
    p_add.add_argument(
        "--key",
        dest="keys",
        action="append",
        help="Attach an existing reusable key instead of generating a new one (repeatable).",
    )
    p_add.add_argument(
        "--deploy-method",
        choices=("ssh", "manual"),
        help="How public keys are deployed: 'ssh' (authorized_keys) or 'manual' (GitHub/GitLab/UI).",
    )
    p_add.add_argument("--verify-cmd", help="Optional custom remote command for 'verify'.")
    p_add.add_argument("--extra-config", action="append", help="Extra SSH config directive (repeatable).")
    p_add.add_argument("--forced-command", help="Restrict key(s) on this resource to a single forced command.")
    p_add.add_argument("--from-hosts", help="Restrict key(s) to source CIDR/hostname pattern (authorized_keys from=).")
    p_add.add_argument("--auth-option", dest="auth_options", action="append", help="Extra authorized_keys option (repeatable).")
    add_rgrp = p_add.add_mutually_exclusive_group()
    add_rgrp.add_argument("--restrict", dest="restrict", action="store_true", default=None, help="Add OpenSSH 'restrict' option (default when --forced-command is set).")
    add_rgrp.add_argument("--no-restrict", dest="restrict", action="store_false", help="Do not automatically add 'restrict' with --forced-command.")
    p_add.add_argument("--restrict-key", help="Scope command restriction to a specific attached key (default: all keys on resource).")
    p_add.add_argument("--no-passphrase", action="store_true", help="Generate without passphrase (not recommended).")

    # import
    p_imp = sub.add_parser("import", help="Adopt an existing SSH key for a resource so it can be audited and upgraded.")
    p_imp.add_argument("name", help="Short alias for the resource.")
    p_imp.add_argument("--preset", choices=list(RESOURCE_PRESETS), help="Predefined resource preset (e.g. codeberg, github, gitlab).")
    p_imp.add_argument("--hostname", help="Remote hostname or IP (optional when --preset has a default).")
    p_imp.add_argument("--key-path", required=True, help="Path to existing private key.")
    p_imp.add_argument("--key-name", help="Optional reusable key name (defaults to resource name).")
    p_imp.add_argument("--user", help="SSH username.")
    p_imp.add_argument("--port", type=int, help="SSH port (default: preset port or 22).")
    p_imp.add_argument("--proxy-jump", help="Optional SSH ProxyJump bastion.")
    p_imp.add_argument("--profile", choices=list(PROFILES), help="Target profile to upgrade toward.")
    p_imp.add_argument("--deploy-method", choices=("ssh", "manual"))
    p_imp.add_argument("--verify-cmd", help="Optional custom remote command for 'verify'.")
    p_imp.add_argument("--extra-config", action="append", help="Extra SSH config directive (repeatable).")
    p_imp.add_argument("--in-place", action="store_true", help="Reference existing key in place instead of copying.")

    # list
    sub.add_parser("list", help="List managed resources and their attached keys.")

    # update
    p_upd = sub.add_parser("update", aliases=("edit", "mod"), help="Update properties of an existing managed resource.")
    p_upd.add_argument("name", help="Managed resource name to update.")
    p_upd.add_argument("--hostname", help="New remote hostname or IP.")
    p_upd.add_argument("--user", help="New SSH username (pass '' to clear).")
    p_upd.add_argument("--port", type=int, help="New SSH port (1-65535).")
    p_upd.add_argument("--proxy-jump", help="New ProxyJump bastion (pass '' to clear).")
    preset_grp = p_upd.add_mutually_exclusive_group()
    preset_grp.add_argument("--preset", choices=list(RESOURCE_PRESETS), help="Set resource preset.")
    preset_grp.add_argument("--clear-preset", action="store_true", help="Clear resource preset.")
    p_upd.add_argument("--profile", choices=list(PROFILES), help="Target key strength profile.")
    p_upd.add_argument("--deploy-method", choices=("ssh", "manual"), help="Public key deployment method.")
    p_upd.add_argument("--verify-cmd", help="Custom remote command for 'verify' (pass '' to clear).")
    ec_grp = p_upd.add_mutually_exclusive_group()
    ec_grp.add_argument("--extra-config", action="append", help="Replace extra SSH config directives (repeatable).")
    ec_grp.add_argument("--clear-extra-config", action="store_true", help="Clear all extra SSH config directives.")
    p_upd.add_argument("--add-extra-config", action="append", help="Append extra SSH config directive (repeatable).")
    p_upd.add_argument("--forced-command", help="Restrict key(s) on this resource to a single forced command.")
    p_upd.add_argument("--from-hosts", help="Restrict key(s) to source CIDR/hostname pattern (authorized_keys from=).")
    p_upd.add_argument("--auth-option", dest="auth_options", action="append", help="Extra authorized_keys option (repeatable).")
    upd_rgrp = p_upd.add_mutually_exclusive_group()
    upd_rgrp.add_argument("--restrict", dest="restrict", action="store_true", default=None, help="Add OpenSSH 'restrict' option (default when --forced-command is set).")
    upd_rgrp.add_argument("--no-restrict", dest="restrict", action="store_false", help="Do not automatically add 'restrict' with --forced-command.")
    p_upd.add_argument("--restrict-key", help="Scope command restriction to a specific attached key (default: all keys on resource).")
    p_upd.add_argument("--clear-restrictions", action="store_true", help="Remove command/authorized_keys restrictions (for --restrict-key or all).")

    # remove
    p_rm = sub.add_parser("remove", aliases=("rm", "delete"), help="Delete a managed resource and remove its Host entry from SSH config.")
    p_rm.add_argument("name", help="Managed resource name to delete.")
    rm_grp = p_rm.add_mutually_exclusive_group()
    rm_grp.add_argument(
        "--archive-unused-keys",
        action="store_true",
        help="Archive any keys that are no longer used by any remaining resource.",
    )
    rm_grp.add_argument(
        "--delete-unused-keys",
        action="store_true",
        help="Delete managed files for keys no longer used by any remaining resource.",
    )

    # audit
    p_aud = sub.add_parser("audit", help="Audit keys against strength, permission, age, and policy rules.")
    p_aud.add_argument("name", nargs="?", help="Optional single resource to audit.")

    # rotate
    p_rot = sub.add_parser("rotate", help="Phase 1: Generate a new key version and enable dual-key fallback.")
    p_rot.add_argument("name", help="Key name or resource name to rotate.")
    p_rot.add_argument("--key", help="Specific key name when rotating a multi-key resource.")
    p_rot.add_argument("--profile", choices=list(PROFILES), help="Upgrade to a specific profile.")
    p_rot.add_argument("--no-passphrase", action="store_true", help="Generate without passphrase (not recommended).")
    p_rot.add_argument("--pkcs11-provider", help="Rotate to a key on a PKCS#11 token/smartcard (.so library).")
    p_rot.add_argument("--pkcs11-index", type=int, help="1-based key index from 'pkcs11-list'.")
    p_rot.add_argument("--pkcs11-match", help="Substring match on PKCS#11 key label, URI, or fingerprint.")

    # PKCS#11 smartcard/token commands
    p_p11l = sub.add_parser("pkcs11-list", help="List SSH-compatible public keys exposed by a PKCS#11 token.")
    p_p11l.add_argument("--provider", help="Path to PKCS#11 shared library (.so) (or SSH_KEYMGR_PKCS11_PROVIDER).")

    p_p11i = sub.add_parser("pkcs11-import", help="Import a public key from a PKCS#11 token as a reusable key.")
    p_p11i.add_argument("name", help="Reusable key name.")
    p_p11i.add_argument("--provider", help="Path to PKCS#11 shared library (.so).")
    p_p11i.add_argument("--index", type=int, help="1-based key index from 'pkcs11-list'.")
    p_p11i.add_argument("--match", help="Substring match on token key label, URI, or fingerprint.")
    p_p11i.add_argument("--profile", choices=list(PROFILES), help="Override inferred key profile.")

    p_p11g = sub.add_parser("pkcs11-keygen", help="Generate a new keypair on a PKCS#11 token and register it.")
    p_p11g.add_argument("name", help="Reusable key name.")
    p_p11g.add_argument("--provider", help="Path to PKCS#11 shared library (.so).")
    p_p11g.add_argument(
        "--key-type",
        choices=tuple(PKCS11_KEYGEN_TYPE_MAP.keys()),
        default="ed25519",
        help="Key algorithm to generate on the token (default: ed25519).",
    )
    p_p11g.add_argument("--slot", type=int, help="PKCS#11 slot number.")
    p_p11g.add_argument("--label", help="Token object label (defaults to key name).")
    p_p11g.add_argument("--id", dest="key_id", help="Optional hex object ID (e.g. 01).")
    p_p11g.add_argument("--pin", help="Token user PIN (omit to prompt interactively).")
    p_p11g.add_argument("--profile", choices=list(PROFILES), help="Override inferred key profile.")

    # deploy
    p_dep = sub.add_parser(
        "deploy",
        help="Install active (bootstrap) or pending (rotation) public key(s) on an SSH host.",
    )
    p_dep.add_argument("name", help="Resource name.")
    p_dep.add_argument("--key", help="Specific key name when resource has multiple keys.")
    auth_grp = p_dep.add_mutually_exclusive_group()
    auth_grp.add_argument(
        "--auth-key",
        help="Existing private key file to authenticate with (useful when migrating from unmanaged keys).",
    )
    auth_grp.add_argument(
        "--default-auth",
        action="store_true",
        help="Authenticate using default SSH agent/keys/GSSAPI instead of the resource's active key.",
    )
    p_dep.add_argument(
        "--interactive",
        action="store_true",
        help="Allow interactive SSH prompts (passphrase, password, or hardware touch) during deploy.",
    )
    p_dep.add_argument("--verify", action="store_true", help="Verify the deployed key immediately after installation.")
    p_dep.add_argument("--force", action="store_true", help="Attempt SSH deploy even if deploy_method is 'manual'.")

    # verify
    p_ver = sub.add_parser("verify", help="Phase 2: Verify authentication strictly with the pending (or active) key.")
    p_ver.add_argument("name", help="Resource name.")
    p_ver.add_argument("--key", help="Specific key name when resource has multiple keys.")
    p_ver.add_argument("--verify-cmd", help="Override remote command for verification.")

    # finalize
    p_fin = sub.add_parser("finalize", help="Phase 3: Promote pending key to active and archive old key.")
    p_fin.add_argument("name", help="Key name or resource name.")
    p_fin.add_argument("--key", help="Specific key name when resource has multiple keys.")
    p_fin.add_argument("--verify", action="store_true", help="Run 'verify' on affected resources first and abort if it fails.")
    p_fin.add_argument(
        "--remove-remote-old",
        action="store_true",
        help="Also remove the old public key from remote ~/.ssh/authorized_keys (SSH hosts only).",
    )

    # rollback
    p_rb = sub.add_parser("rollback", help="Abort a pending rotation and keep using the existing active key.")
    p_rb.add_argument("name", help="Key name or resource name.")
    p_rb.add_argument("--key", help="Specific key name when resource has multiple keys.")
    p_rb.add_argument("--delete-pending", action="store_true", help="Delete pending key files instead of archiving.")
    p_rb.add_argument("--auth-key", help="With --remove-remote: private key to authenticate with instead of the active key.")
    p_rb.add_argument(
        "--remove-remote",
        action="store_true",
        help="Also remove the pending public key from remote ~/.ssh/authorized_keys (SSH hosts only; use if you ran 'deploy').",
    )

    # pubkey
    p_pub = sub.add_parser("pubkey", help="Print the public key for a key or resource (pending if rotating, else active).")
    p_pub.add_argument("name", help="Key name or resource name.")
    p_pub.add_argument("--key", help="Specific key name when resource has multiple keys.")
    p_pub.add_argument("--raw", action="store_true", help="Print bare public key without authorized_keys restrictions.")
    group = p_pub.add_mutually_exclusive_group()
    group.add_argument("--active", action="store_true", help="Always print the active public key.")
    group.add_argument("--pending", action="store_true", help="Always print the pending public key.")

    # probe
    p_prb = sub.add_parser(
        "probe",
        help="Detect what a remote SSH resource supports and compare against your policies.",
    )
    p_prb.add_argument("name", nargs="?", help="Managed resource name to probe.")
    p_prb.add_argument("--all", action="store_true", help="Probe all managed resources.")
    p_prb.add_argument("--preset", choices=list(RESOURCE_PRESETS), help="Use a predefined resource preset (e.g. codeberg, github, forgejo).")
    p_prb.add_argument("--hostname", help="Ad-hoc hostname or IP to probe before adding.")
    p_prb.add_argument("--user", help="SSH username for ad-hoc --hostname probe.")
    p_prb.add_argument("--port", type=int, help="SSH port for ad-hoc probe (default: preset port or 22).")
    p_prb.add_argument("--proxy-jump", help="Optional SSH ProxyJump bastion for ad-hoc probe.")
    p_prb.add_argument(
        "--accept-new",
        action="store_true",
        help="Pass StrictHostKeyChecking=accept-new when probing a host for the first time.",
    )
    p_prb.add_argument("--timeout", type=int, default=10, help="Connection timeout in seconds (default: 10).")
    p_prb.add_argument("--json", action="store_true", help="Output machine-readable JSON.")

    # SSH CA & certificate commands
    p_cai = sub.add_parser("ca-init", help="Create a managed SSH Certificate Authority (user or host CA).")
    p_cai.add_argument("name", help="CA name (e.g. corp-user-ca, corp-host-ca).")
    p_cai.add_argument("--ca-type", choices=("user", "host"), default="user", help="CA type (default: user).")
    p_cai.add_argument("--profile", choices=list(PROFILES), help="CA key strength profile (default: policy default).")
    p_cai.add_argument("--no-passphrase", action="store_true", help="Generate CA key without passphrase (not recommended).")

    sub.add_parser("ca-list", help="List managed SSH Certificate Authorities.")

    p_cap = sub.add_parser("ca-pubkey", help="Print CA public key(s) for TrustedUserCAKeys or @cert-authority.")
    p_cap.add_argument("name", help="CA name.")
    p_cap.add_argument("--all-active", action="store_true", help="Print both pending and active CA keys during rotation.")
    p_cap.add_argument("--pending-only", action="store_true", help="Print only the pending CA key during rotation.")
    p_cap.add_argument("--known-hosts-pattern", help="Format output as '@cert-authority <pattern> <pubkey>'.")

    p_car = sub.add_parser("ca-rotate", help="Start zero-downtime dual-CA key rotation.")
    p_car.add_argument("name", help="CA name.")
    p_car.add_argument("--profile", choices=list(PROFILES), help="Upgrade CA to a specific profile.")
    p_car.add_argument("--no-passphrase", action="store_true", help="Generate CA key without passphrase (not recommended).")

    p_caf = sub.add_parser("ca-finalize", help="Finalize CA rotation and archive the old CA key.")
    p_caf.add_argument("name", help="CA name.")

    p_cab = sub.add_parser("ca-rollback", help="Roll back a pending CA rotation.")
    p_cab.add_argument("name", help="CA name.")

    p_cs = sub.add_parser("cert-sign", help="Sign a managed key (or .pub file) with a managed SSH CA.")
    p_cs.add_argument("ca", help="Managed SSH CA name.")
    p_cs.add_argument("target", nargs="?", help="Managed key or resource name to sign.")
    p_cs.add_argument("--key", help="Specific key name when signing a multi-key resource.")
    p_cs.add_argument("--pub-file", help="Sign an external .pub file instead of a managed key.")
    p_cs.add_argument("--principals", required=True, help="Comma-separated allowed principals (usernames or hostnames).")
    p_cs.add_argument("--validity", default="+8h", help="Certificate validity interval (default: +8h, e.g. +1d, +4w).")
    p_cs.add_argument("--key-id", help="Certificate key identity (-I).")
    p_cs.add_argument("--option", action="append", help="OpenSSH certificate option (-O, repeatable).")
    p_cs.add_argument("--pending", action="store_true", help="Sign the key's pending version during rotation.")
    p_cs.add_argument("--use-pending-ca", action="store_true", help="Sign with the CA's pending key during CA rotation.")

    p_csh = sub.add_parser("cert-show", help="Inspect a signed SSH certificate.")
    p_csh.add_argument("target", nargs="?", help="Managed key or resource name.")
    p_csh.add_argument("--key", help="Specific key name when resource has multiple keys.")
    p_csh.add_argument("--cert-file", help="Inspect an explicit -cert.pub file.")
    cgrp = p_csh.add_mutually_exclusive_group()
    cgrp.add_argument("--active", action="store_true", help="Show active key's certificate.")
    cgrp.add_argument("--pending", action="store_true", help="Show pending key's certificate.")

    p_cr = sub.add_parser("cert-revoke", help="Generate or update a Key Revocation List (KRL) for a CA.")
    p_cr.add_argument("ca", help="Managed SSH CA name.")
    p_cr.add_argument("--serial", type=int, help="Certificate serial number to revoke.")
    p_cr.add_argument("--key", help="Managed key whose active certificate/key should be revoked.")
    p_cr.add_argument("--pub-file", help="External public key or cert file to revoke.")
    p_cr.add_argument("--krl", help="Custom KRL output path (default: <base-dir>/cas/<ca>.krl).")

    # install-config & shell completion
    p_ic = sub.add_parser("install-config", help="Add an Include directive for managed hosts into ~/.ssh/config.")
    p_ic.add_argument("--ssh-config", default="~/.ssh/config", help="Path to user SSH config (default: ~/.ssh/config).")

    p_comp = sub.add_parser("completion", help="Print shell completion script for bash, zsh, or fish.")
    p_comp.add_argument("shell", choices=("bash", "zsh", "fish"), help="Target shell.")

    p_int_comp = sub.add_parser("_complete", help=argparse.SUPPRESS)
    p_int_comp.add_argument("--cword", type=int, required=True)
    p_int_comp.add_argument("words", nargs=argparse.REMAINDER)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    os.umask(0o077)
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    mgr = KeyManager(Path(args.base_dir))

    try:
        if args.command == "profiles":
            mgr.cmd_profiles()
        elif args.command == "presets":
            mgr.cmd_presets()
        elif args.command == "policy":
            mgr.cmd_policy(args)
        elif args.command == "key-add":
            mgr.cmd_key_add(args)
        elif args.command == "key-import":
            mgr.cmd_key_import(args)
        elif args.command == "key-list":
            mgr.cmd_key_list()
        elif args.command in {"key-remove", "key-rm"}:
            mgr.cmd_key_remove(args)
        elif args.command == "attach":
            mgr.cmd_attach(args)
        elif args.command == "detach":
            mgr.cmd_detach(args)
        elif args.command == "add":
            mgr.cmd_add(args)
        elif args.command == "import":
            mgr.cmd_import(args)
        elif args.command == "list":
            mgr.cmd_list()
        elif args.command in {"update", "edit", "mod"}:
            mgr.cmd_update(args)
        elif args.command in {"remove", "rm", "delete"}:
            mgr.cmd_remove(args)
        elif args.command == "audit":
            return mgr.cmd_audit(args)
        elif args.command == "rotate":
            mgr.cmd_rotate(args)
        elif args.command == "pkcs11-list":
            mgr.cmd_pkcs11_list(args)
        elif args.command == "pkcs11-import":
            mgr.cmd_pkcs11_import(args)
        elif args.command == "pkcs11-keygen":
            mgr.cmd_pkcs11_keygen(args)
        elif args.command == "deploy":
            mgr.cmd_deploy(args)
        elif args.command == "verify":
            mgr.cmd_verify(args)
        elif args.command == "finalize":
            mgr.cmd_finalize(args)
        elif args.command == "rollback":
            mgr.cmd_rollback(args)
        elif args.command == "pubkey":
            mgr.cmd_pubkey(args)
        elif args.command == "probe":
            return mgr.cmd_probe(args)
        elif args.command == "ca-init":
            mgr.cmd_ca_init(args)
        elif args.command == "ca-list":
            mgr.cmd_ca_list()
        elif args.command == "ca-pubkey":
            mgr.cmd_ca_pubkey(args)
        elif args.command == "ca-rotate":
            mgr.cmd_ca_rotate(args)
        elif args.command == "ca-finalize":
            mgr.cmd_ca_finalize(args)
        elif args.command == "ca-rollback":
            mgr.cmd_ca_rollback(args)
        elif args.command == "cert-sign":
            mgr.cmd_cert_sign(args)
        elif args.command == "cert-show":
            mgr.cmd_cert_show(args)
        elif args.command == "cert-revoke":
            mgr.cmd_cert_revoke(args)
        elif args.command == "install-config":
            mgr.cmd_install_config(args)
        elif args.command == "completion":
            scripts = {
                "bash": BASH_COMPLETION_SCRIPT,
                "zsh": ZSH_COMPLETION_SCRIPT,
                "fish": FISH_COMPLETION_SCRIPT,
            }
            print(scripts[args.shell], end="")
        elif args.command == "_complete":
            words = list(args.words)
            if words and words[0] == "--":
                words = words[1:]
            for item in compute_completions(words, args.cword, args.base_dir):
                print(item)
        else:
            parser.error(f"Unhandled command: {args.command}")
        return 0
    except KeyMgrError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
