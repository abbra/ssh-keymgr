#!/usr/bin/env python3
"""Unit tests for the FreeIPA usersshresource server & client plugins."""

import datetime as dt
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Dict, Optional, Tuple

PLUGIN_ROOT = Path(__file__).resolve().parent
SERVER_PLUGIN_PATH = PLUGIN_ROOT / "ipaserver" / "plugins" / "usersshresource.py"
CLIENT_PLUGIN_PATH = PLUGIN_ROOT / "ipaclient" / "plugins" / "usersshresource.py"
SCHEMA_PATH = PLUGIN_ROOT / "schema" / "90-ipa-sshresource.ldif"
UPDATE_PATH = PLUGIN_ROOT / "updates" / "90-ipa-sshresource.update"


def _install_baseldap_stubs() -> None:
    """Provide minimal ipaserver.plugins.baseldap stubs when ipaserver is not installed."""
    if "ipaserver.plugins.baseldap" in sys.modules:
        return
    try:
        import ipaserver.plugins.baseldap  # noqa: F401
        return
    except ModuleNotFoundError:
        pass

    ipaserver_mod = types.ModuleType("ipaserver")
    plugins_mod = types.ModuleType("ipaserver.plugins")
    baseldap_mod = types.ModuleType("ipaserver.plugins.baseldap")

    class _Base:
        pass

    for cls_name in (
        "LDAPObject",
        "LDAPCreate",
        "LDAPDelete",
        "LDAPUpdate",
        "LDAPRetrieve",
        "LDAPSearch",
        "LDAPQuery",
    ):
        setattr(baseldap_mod, cls_name, type(cls_name, (_Base,), {}))
    baseldap_mod.entry_to_dict = lambda entry, **options: dict(entry)

    sys.modules["ipaserver"] = ipaserver_mod
    sys.modules["ipaserver.plugins"] = plugins_mod
    sys.modules["ipaserver.plugins.baseldap"] = baseldap_mod


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_install_baseldap_stubs()
srv_plugin = _load_module("usersshresource_server_test", SERVER_PLUGIN_PATH)
cli_plugin = _load_module("usersshresource_client_test", CLIENT_PLUGIN_PATH)


def _gen_pubkey(tmpdir: Path, name: str, key_type: str, bits: Optional[int] = None) -> Tuple[str, str]:
    """Generate a real keypair via ssh-keygen and return (pubkey_text, expected_sha256_fp)."""
    key_file = tmpdir / name
    cmd = ["ssh-keygen", "-t", key_type, "-N", "", "-f", str(key_file)]
    if bits is not None:
        cmd.extend(["-b", str(bits)])
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    pub_text = Path(f"{key_file}.pub").read_text(encoding="utf-8").strip()
    fp_proc = subprocess.run(
        ["ssh-keygen", "-l", "-E", "sha256", "-f", f"{key_file}.pub"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
    )
    expected_fp = fp_proc.stdout.strip().split()[1]
    return pub_text, expected_fp


class _FakeLDAP:
    SCOPE_ONELEVEL = 1

    def __init__(self) -> None:
        self.entries: Dict[str, dict] = {}

    def get_entry(self, dn: str, attrs_list=None) -> dict:
        return self.entries[dn]

    def update_entry(self, entry: dict) -> None:
        self.entries[entry["dn"]] = entry

    def find_entries(self, filter=None, attrs_list=None, base_dn=None, scope=None):
        matched = []
        for dn, e in self.entries.items():
            if not dn.endswith(f",{base_dn}"):
                continue
            if filter and "ipaUserSshKey" in filter and "ipasshkeyowner" not in e:
                continue
            if filter and "ipaUserSshResource" in filter and "ipasshresourceowner" not in e:
                continue
            matched.append(e)
        return matched, False


class TestFreeIPAUserSSHResource(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmpdir.name)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_pubkey_inspection_matches_ssh_keygen_fingerprint(self) -> None:
        ed_pub, ed_fp = _gen_pubkey(self.tmp, "ed", "ed25519")
        info = srv_plugin.parse_and_inspect_pubkey(ed_pub)
        self.assertEqual(info["key_type"], "ssh-ed25519")
        self.assertEqual(info["bits"], 256)
        self.assertEqual(info["fingerprint"], ed_fp)

        rsa_pub, rsa_fp = _gen_pubkey(self.tmp, "rsa4096", "rsa", bits=4096)
        rsa_info = srv_plugin.parse_and_inspect_pubkey(rsa_pub)
        self.assertEqual(rsa_info["key_type"], "ssh-rsa")
        self.assertEqual(rsa_info["bits"], 4096)
        self.assertEqual(rsa_info["fingerprint"], rsa_fp)

    def test_validate_pubkey_strength_and_profiles(self) -> None:
        ed_pub, _ = _gen_pubkey(self.tmp, "ed", "ed25519")
        weak_rsa, _ = _gen_pubkey(self.tmp, "rsa2048", "rsa", bits=2048)

        # Valid ed25519 against ed25519 profile
        srv_plugin.validate_pubkey_strength(ed_pub, profile="ed25519")

        # Profile mismatch rejected
        with self.assertRaisesRegex(ValueError, "does not match profile"):
            srv_plugin.validate_pubkey_strength(ed_pub, profile="pq-hybrid")

        # Weak 2048-bit RSA rejected
        with self.assertRaisesRegex(ValueError, "Weak RSA key"):
            srv_plugin.validate_pubkey_strength(weak_rsa, profile="rsa-legacy")

    def test_rotation_finalize_rollback_and_audit_lifecycle(self) -> None:
        ed_pub1, ed_fp1 = _gen_pubkey(self.tmp, "ed1", "ed25519")
        ed_pub2, ed_fp2 = _gen_pubkey(self.tmp, "ed2", "ed25519")

        ldap = _FakeLDAP()
        user_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com"
        res_dn = f"cn=github-work,{user_dn}"

        fake_api = types.SimpleNamespace(
            Object=types.SimpleNamespace(
                user=types.SimpleNamespace(get_dn=lambda u: f"uid={u},cn=users,cn=accounts,dc=example,dc=com")
            )
        )
        fake_obj = types.SimpleNamespace(
            backend=ldap,
            default_attributes=srv_plugin.usersshresource.default_attributes,
            get_dn=lambda u, r: f"cn={r},uid={u},cn=users,cn=accounts,dc=example,dc=com",
        )

        # Simulate add pre_callback
        add_cmd = srv_plugin.usersshresource_add()
        add_cmd.api = fake_api
        entry_attrs = {
            "dn": res_dn,
            "cn": ["github-work"],
            "ipasshresourcehost": ["github.com"],
            "ipasshresourceuser": ["git"],
            "ipasshresourceprofile": ["ed25519"],
            "ipasshresourceactivepubkey": ed_pub1,
        }
        add_cmd.pre_callback(ldap, res_dn, entry_attrs, [], "alice", "github-work")
        self.assertEqual(entry_attrs["ipasshresourceowner"], user_dn)
        self.assertIn("ipasshresourceactivekeycreated", entry_attrs)
        # Normalize to LDAP multi-value list format
        ldap.entries[res_dn] = {
            k: v if isinstance(v, list) else [v] for k, v in entry_attrs.items()
        }
        ldap.entries[res_dn]["dn"] = res_dn

        # Phase 1: rotate
        rot_cmd = srv_plugin.usersshresource_rotate()
        rot_cmd.obj = fake_obj
        rot_res = rot_cmd.execute("alice", "github-work", pubkey=ed_pub2)
        self.assertEqual(rot_res["result"]["rotationstate"], ["rotating (dual-key)"])
        self.assertIn(ed_fp2, rot_res["result"]["pendingkeyfingerprint"][0])

        # Generated SSH config during rotation must list pending before active
        cfg = srv_plugin.render_user_ssh_config([ldap.entries[res_dn]])
        self.assertLess(cfg.index("github-work_ed25519_pending"), cfg.index("github-work_ed25519_active"))

        # Rollback works cleanly
        rb_cmd = srv_plugin.usersshresource_rollback()
        rb_cmd.obj = fake_obj
        rb_res = rb_cmd.execute("alice", "github-work")
        self.assertEqual(rb_res["result"]["rotationstate"], ["active"])
        self.assertEqual(ldap.entries[res_dn]["ipasshresourcependingpubkey"], [])

        # Rotate again and finalize
        rot_cmd.execute("alice", "github-work", pubkey=ed_pub2)
        fin_cmd = srv_plugin.usersshresource_finalize()
        fin_cmd.obj = fake_obj
        fin_res = fin_cmd.execute("alice", "github-work")
        self.assertEqual(fin_res["result"]["rotationstate"], ["active"])
        self.assertIn(ed_fp2, fin_res["result"]["activekeyfingerprint"][0])
        self.assertTrue(any(ed_fp1 in fp for fp in ldap.entries[res_dn]["ipasshresourceretiredkeyfp"]))

        # Audit should report OK now
        audit_cmd = srv_plugin.usersshresource_audit()
        audit_cmd.obj = fake_obj
        audit_cmd.api = fake_api
        audit_out = audit_cmd.execute("alice", max_age_days=365, min_rsa_bits=3072)
        self.assertEqual(audit_out["result"]["github-work"], ["OK"])

        # Simulate old key age -> audit flags expiration
        ldap.entries[res_dn]["ipasshresourceactivekeycreated"] = [
            srv_plugin.utc_now() - dt.timedelta(days=400)
        ]
        audit_old = audit_cmd.execute("alice", max_age_days=365, min_rsa_bits=3072)
        self.assertTrue(any("age is 400 days" in m for m in audit_old["result"]["github-work"]))

    def test_client_pubkey_file_reader(self) -> None:
        ed_pub, _ = _gen_pubkey(self.tmp, "cli_ed", "ed25519")
        pub_path = self.tmp / "cli_ed.pub"
        self.assertEqual(cli_plugin._maybe_read_pubkey_file(str(pub_path)), ed_pub)
        self.assertEqual(cli_plugin._maybe_read_pubkey_file(ed_pub), ed_pub)

    def test_schema_and_update_consistency(self) -> None:
        schema_txt = SCHEMA_PATH.read_text(encoding="utf-8")
        update_txt = UPDATE_PATH.read_text(encoding="utf-8")

        defined_attrs = set(re.findall(r"NAME '([^']+)'", schema_txt))
        self.assertIn("ipaUserSshResource", defined_attrs)
        self.assertIn("ipaUserSshKey", defined_attrs)
        self.assertIn("ipaSshCA", defined_attrs)
        self.assertIn("ipaSshResourcePreset", defined_attrs)
        self.assertIn("ipaSshResourceKeyRef", defined_attrs)
        self.assertIn("ipaSshKeyCert", defined_attrs)

        # Every custom ipaSshResource* / ipaSshKey* / ipaSshCA* attribute mentioned in the update file must be in schema
        aci_attrs = set(re.findall(r"\b(ipaSsh(?:Resource|Key|CA)[A-Za-z0-9]+)\b", update_txt))
        self.assertTrue(aci_attrs, "Expected ipaSshResource*/ipaSshKey* attributes in update file")
        missing = aci_attrs - defined_attrs
        self.assertEqual(missing, set(), f"Attributes in update file missing from schema: {missing}")

    def test_presets_command_and_codeberg_validation(self) -> None:
        from ipalib import errors

        # usersshresource-presets returns codeberg metadata
        presets_cmd = srv_plugin.usersshresource_presets(types.SimpleNamespace())
        out = presets_cmd.execute()
        self.assertIn("codeberg", out["result"])
        self.assertEqual(out["result"]["codeberg"]["docs_url"], "https://docs.codeberg.org/security/ssh-key/")

        ed_pub, _ = _gen_pubkey(self.tmp, "cb_ed", "ed25519")
        ldap = _FakeLDAP()
        user_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com"
        res_dn = f"cn=my-codeberg,{user_dn}"
        fake_api = types.SimpleNamespace(
            Object=types.SimpleNamespace(
                user=types.SimpleNamespace(get_dn=lambda u: f"uid={u},cn=users,cn=accounts,dc=example,dc=com")
            )
        )
        fake_obj = types.SimpleNamespace(
            backend=ldap,
            default_attributes=srv_plugin.usersshresource.default_attributes,
            get_dn=lambda u, r: f"cn={r},uid={u},cn=users,cn=accounts,dc=example,dc=com",
        )

        # Adding with --preset=codeberg auto-populates hostname, sshuser, deploymethod, profile
        add_cmd = srv_plugin.usersshresource_add()
        add_cmd.api = fake_api
        entry_attrs = {
            "dn": res_dn,
            "cn": ["my-codeberg"],
            "ipasshresourcepreset": "codeberg",
            "ipasshresourceactivepubkey": ed_pub,
        }
        add_cmd.pre_callback(ldap, res_dn, entry_attrs, [], "alice", "my-codeberg")
        self.assertEqual(entry_attrs["ipasshresourcehost"], "codeberg.org")
        self.assertEqual(entry_attrs["ipasshresourceuser"], "git")
        self.assertEqual(entry_attrs["ipasshresourcedeploymethod"], "manual")
        self.assertEqual(entry_attrs["ipasshresourceprofile"], "ed25519")

        # post_callback attaches keys UI URL & docs URL
        ldap_entry = {k: v if isinstance(v, list) else [v] for k, v in entry_attrs.items()}
        ldap_entry["dn"] = res_dn
        add_cmd.post_callback(ldap, res_dn, ldap_entry, "alice", "my-codeberg")
        self.assertEqual(ldap_entry["keysuiurl"], ["https://codeberg.org/user/settings/keys"])
        self.assertEqual(ldap_entry["presetdocsurl"], ["https://docs.codeberg.org/security/ssh-key/"])

        # Rejecting unsupported pq-hybrid profile on codeberg during add
        bad_attrs = {
            "dn": res_dn,
            "cn": ["cb-pq"],
            "ipasshresourcepreset": "codeberg",
            "ipasshresourceprofile": "pq-hybrid",
        }
        with self.assertRaises(errors.ValidationError):
            add_cmd.pre_callback(ldap, res_dn, bad_attrs, [], "alice", "cb-pq")

        # Rejecting unsupported pq-hybrid profile on codeberg during rotate
        ldap.entries[res_dn] = ldap_entry
        rot_cmd = srv_plugin.usersshresource_rotate()
        rot_cmd.obj = fake_obj
        with self.assertRaises(errors.ValidationError):
            rot_cmd.execute("alice", "my-codeberg", pubkey=ed_pub, profile="pq-hybrid")

    def test_reusable_keys_shared_across_multiple_resources(self) -> None:
        from ipalib import errors

        k1_pub, _ = _gen_pubkey(self.tmp, "rk1", "ed25519")
        k2_pub1, k2_fp1 = _gen_pubkey(self.tmp, "rk2_v1", "ed25519")
        k2_pub2, k2_fp2 = _gen_pubkey(self.tmp, "rk2_v2", "ed25519")

        ldap = _FakeLDAP()
        user_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com"
        fake_api = types.SimpleNamespace(
            Object=types.SimpleNamespace(
                user=types.SimpleNamespace(get_dn=lambda u: f"uid={u},cn=users,cn=accounts,dc=example,dc=com"),
                usersshkey=types.SimpleNamespace(
                    get_dn=lambda u, k: f"cn={k},uid={u},cn=users,cn=accounts,dc=example,dc=com"
                ),
            )
        )

        # Add two reusable keys under alice
        key_add = srv_plugin.usersshkey_add()
        key_add.api = fake_api
        for kname, pub in (("work-primary", k1_pub), ("work-backup", k2_pub1)):
            kdn = f"cn={kname},{user_dn}"
            kattrs = {
                "dn": kdn,
                "cn": [kname],
                "ipasshkeyprofile": "ed25519",
                "ipasshkeyactivepubkey": pub,
            }
            key_add.pre_callback(ldap, kdn, kattrs, [], "alice", kname)
            entry = {k: v if isinstance(v, list) else [v] for k, v in kattrs.items()}
            entry["dn"] = kdn
            ldap.entries[kdn] = entry

        # Add two resources (github-work + codeberg-work) both referencing BOTH reusable keys
        res_add = srv_plugin.usersshresource_add()
        res_add.api = fake_api
        for rname, preset_name in (("github-work", "github"), ("codeberg-work", "codeberg")):
            rdn = f"cn={rname},{user_dn}"
            rattrs = {
                "dn": rdn,
                "cn": [rname],
                "ipasshresourcepreset": preset_name,
                "ipasshresourcekeyref": ["work-primary", "work-backup"],
            }
            res_add.pre_callback(ldap, rdn, rattrs, [], "alice", rname)
            entry = {k: v if isinstance(v, list) else [v] for k, v in rattrs.items()}
            entry["dn"] = rdn
            ldap.entries[rdn] = entry

        fake_key_obj = types.SimpleNamespace(
            backend=ldap,
            default_attributes=srv_plugin.usersshkey.default_attributes,
            get_dn=lambda u, k: f"cn={k},uid={u},cn=users,cn=accounts,dc=example,dc=com",
        )
        fake_res_obj = types.SimpleNamespace(
            backend=ldap,
            default_attributes=srv_plugin.usersshresource.default_attributes,
            get_dn=lambda u, r: f"cn={r},uid={u},cn=users,cn=accounts,dc=example,dc=com",
        )

        # Rotating shared key to pq-hybrid must fail because codeberg-work uses it
        krot = srv_plugin.usersshkey_rotate()
        krot.obj = fake_key_obj
        krot.api = fake_api
        with self.assertRaises(errors.ValidationError):
            krot.execute("alice", "work-backup", pubkey=k2_pub2, profile="pq-hybrid")

        # Rotating shared key with ed25519 succeeds and updates sshconfig for BOTH resources
        krot_out = krot.execute("alice", "work-backup", pubkey=k2_pub2)
        self.assertEqual(krot_out["result"]["rotationstate"], ["rotating (dual-key)"])

        cfg_cmd = srv_plugin.usersshresource_sshconfig()
        cfg_cmd.obj = fake_res_obj
        cfg_cmd.api = fake_api
        cfg_txt = cfg_cmd.execute("alice", key_dir="~/.ssh/keymgr/keys")["result"]
        self.assertEqual(cfg_txt.count("work-primary_ed25519_active"), 2)
        self.assertEqual(cfg_txt.count("work-backup_ed25519_pending"), 2)
        self.assertEqual(cfg_txt.count("work-backup_ed25519_active"), 2)

        # Finalize shared key rotation
        kfin = srv_plugin.usersshkey_finalize()
        kfin.obj = fake_key_obj
        kfin_out = kfin.execute("alice", "work-backup")
        self.assertEqual(kfin_out["result"]["rotationstate"], ["active"])
        self.assertIn(k2_fp2, kfin_out["result"]["activekeyfingerprint"][0])
        self.assertTrue(
            any(k2_fp1 in fp for fp in ldap.entries[f"cn=work-backup,{user_dn}"]["ipasshkeyretiredkeyfp"])
        )

        # Audit passes cleanly for both resources
        aud_cmd = srv_plugin.usersshresource_audit()
        aud_cmd.obj = fake_res_obj
        aud_cmd.api = fake_api
        aud_out = aud_cmd.execute("alice", max_age_days=365, min_rsa_bits=3072)
        self.assertEqual(aud_out["result"]["github-work"], ["OK"])
        self.assertEqual(aud_out["result"]["codeberg-work"], ["OK"])

    def test_ssh_ca_and_user_certificate_lifecycle(self) -> None:
        # Generate real CA keys + user key + signed OpenSSH certificate
        ca1_pub, ca1_fp = _gen_pubkey(self.tmp, "ipa_ca1", "ed25519")
        ca2_pub, _ = _gen_pubkey(self.tmp, "ipa_ca2", "ed25519")
        ukey_pub, _ = _gen_pubkey(self.tmp, "ipa_user", "ed25519")

        subprocess.run(
            [
                "ssh-keygen", "-s", str(self.tmp / "ipa_ca1"),
                "-I", "alice@corp", "-n", "alice,deploy", "-V", "+48h", "-z", "77",
                str(self.tmp / "ipa_user.pub"),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        cert_txt = (self.tmp / "ipa_user-cert.pub").read_text(encoding="utf-8").strip()

        # Pure Python wire parser extracts exact metadata
        parsed = srv_plugin.parse_openssh_cert(cert_txt)
        self.assertEqual(parsed["cert_type"], "user")
        self.assertEqual(parsed["serial"], 77)
        self.assertEqual(parsed["key_id"], "alice@corp")
        self.assertEqual(parsed["principals"], ["alice", "deploy"])
        self.assertIsNotNone(parsed["valid_before"])

        # Register SSH CA, rotate -> trustedkeys outputs BOTH keys -> finalize
        ldap = _FakeLDAP()
        ca_dn = "cn=corp-user-ca,cn=sshcas,cn=etc,dc=example,dc=com"
        fake_ca_obj = types.SimpleNamespace(
            backend=ldap,
            default_attributes=srv_plugin.sshca.default_attributes,
            get_dn=lambda name: f"cn={name},cn=sshcas,cn=etc,dc=example,dc=com",
        )
        ca_add = srv_plugin.sshca_add()
        ca_attrs = {
            "dn": ca_dn,
            "cn": ["corp-user-ca"],
            "ipasshcatype": "user",
            "ipasshcaprofile": "ed25519",
            "ipasshcaactivepubkey": ca1_pub,
        }
        ca_add.pre_callback(ldap, ca_dn, ca_attrs, [], "corp-user-ca")
        ldap.entries[ca_dn] = {k: v if isinstance(v, list) else [v] for k, v in ca_attrs.items()}
        ldap.entries[ca_dn]["dn"] = ca_dn

        ca_rot = srv_plugin.sshca_rotate()
        ca_rot.obj = fake_ca_obj
        ca_rot.execute("corp-user-ca", pubkey=ca2_pub)

        tk_cmd = srv_plugin.sshca_trustedkeys()
        tk_cmd.obj = fake_ca_obj
        tk_both = tk_cmd.execute("corp-user-ca")["result"]
        self.assertEqual(len(tk_both.splitlines()), 2)

        tk_host = tk_cmd.execute("corp-user-ca", pattern="*.corp.example")["result"]
        self.assertTrue(tk_host.startswith("@cert-authority *.corp.example ssh-ed25519 "))

        ca_fin = srv_plugin.sshca_finalize()
        ca_fin.obj = fake_ca_obj
        ca_fin.execute("corp-user-ca")
        self.assertTrue(any(ca1_fp in fp for fp in ldap.entries[ca_dn]["ipasshcaretiredkeyfp"]))
        self.assertEqual(len(tk_cmd.execute("corp-user-ca")["result"].splitlines()), 1)

        # Attach certificate to reusable user key via usersshkey-setcert
        user_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com"
        kdn = f"cn=work-key,{user_dn}"
        ldap.entries[kdn] = {
            "dn": kdn,
            "cn": ["work-key"],
            "ipasshkeyowner": [user_dn],
            "ipasshkeyprofile": ["ed25519"],
            "ipasshkeyactivepubkey": [ukey_pub],
            "ipasshkeyactivekeycreated": [srv_plugin.utc_now()],
        }
        fake_key_obj = types.SimpleNamespace(
            backend=ldap,
            default_attributes=srv_plugin.usersshkey.default_attributes,
            get_dn=lambda u, k: f"cn={k},uid={u},cn=users,cn=accounts,dc=example,dc=com",
        )
        setcert = srv_plugin.usersshkey_setcert()
        setcert.obj = fake_key_obj
        sc_out = setcert.execute("alice", "work-key", cert=cert_txt, ca="corp-user-ca")
        self.assertEqual(sc_out["result"]["certserial"], ["77"])
        self.assertEqual(sc_out["result"]["certprincipals"], ["alice", "deploy"])

        # sshconfig includes CertificateFile when cert is present
        res_entry = {
            "cn": ["prod-bastion"],
            "ipasshresourcehost": ["bastion.corp.example"],
            "ipasshresourcekeyref": ["work-key"],
        }
        cfg = srv_plugin.render_user_ssh_config([res_entry], key_entries={"work-key": ldap.entries[kdn]})
        self.assertIn("CertificateFile ~/.ssh/keymgr/keys/work-key_ed25519_active-cert.pub", cfg)

        # Expired cert triggers audit ERROR
        ldap.entries[kdn]["ipasshkeycertvalidbefore"] = [srv_plugin.utc_now() - dt.timedelta(hours=1)]
        findings = srv_plugin.audit_resource_entry(res_entry, key_entries={"work-key": ldap.entries[kdn]})
        self.assertTrue(any("EXPIRED" in f for f in findings))

    def test_sssd_ipasshpubkey_sync_isolation_and_rotation(self) -> None:
        ext_pub, _ = _gen_pubkey(self.tmp, "ext_cb", "ed25519")
        ipa_pub1, _ = _gen_pubkey(self.tmp, "ipa_v1", "ed25519")
        ipa_pub2, _ = _gen_pubkey(self.tmp, "ipa_v2", "ed25519")
        preexisting_pub, _ = _gen_pubkey(self.tmp, "preexisting", "ed25519")

        ldap = _FakeLDAP()
        user_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com"
        # User entry starts with one unrelated key and no ipaSshUser objectClass yet
        ldap.entries[user_dn] = {
            "dn": user_dn,
            "uid": ["alice"],
            "objectclass": ["top", "person", "posixaccount"],
            "ipasshpubkey": [preexisting_pub],
        }
        fake_api = types.SimpleNamespace(
            Object=types.SimpleNamespace(
                user=types.SimpleNamespace(get_dn=lambda u: f"uid={u},cn=users,cn=accounts,dc=example,dc=com"),
                usersshkey=types.SimpleNamespace(
                    get_dn=lambda u, k: f"cn={k},uid={u},cn=users,cn=accounts,dc=example,dc=com"
                ),
            )
        )

        # 1. External forge resource (deploymethod=manual) must NOT pollute ipasshpubkey
        res_add = srv_plugin.usersshresource_add()
        res_add.api = fake_api
        cb_dn = f"cn=codeberg,{user_dn}"
        cb_attrs = {
            "dn": cb_dn,
            "cn": ["codeberg"],
            "ipasshresourcepreset": "codeberg",
            "ipasshresourceactivepubkey": ext_pub,
        }
        res_add.pre_callback(ldap, cb_dn, cb_attrs, [], "alice", "codeberg")
        cb_entry = {k: v if isinstance(v, list) else [v] for k, v in cb_attrs.items()}
        cb_entry["dn"] = cb_dn
        ldap.entries[cb_dn] = cb_entry
        res_add.post_callback(ldap, cb_dn, cb_entry, "alice", "codeberg")
        self.assertEqual(ldap.entries[user_dn]["ipasshpubkey"], [preexisting_pub])

        # 2. IPA-enrolled resource (deploymethod=ipa) syncs active key into user's ipasshpubkey
        ipa_dn = f"cn=corp-servers,{user_dn}"
        ipa_attrs = {
            "dn": ipa_dn,
            "cn": ["corp-servers"],
            "ipasshresourcehost": "*.corp.example",
            "ipasshresourcedeploymethod": "ipa",
            "ipasshresourceprofile": "ed25519",
            "ipasshresourceactivepubkey": ipa_pub1,
        }
        res_add.pre_callback(ldap, ipa_dn, ipa_attrs, [], "alice", "corp-servers")
        ipa_entry = {k: v if isinstance(v, list) else [v] for k, v in ipa_attrs.items()}
        ipa_entry["dn"] = ipa_dn
        ldap.entries[ipa_dn] = ipa_entry
        res_add.post_callback(ldap, ipa_dn, ipa_entry, "alice", "corp-servers")

        self.assertIn("ipaSshUser", ldap.entries[user_dn]["objectclass"])
        self.assertIn(ipa_pub1, ldap.entries[user_dn]["ipasshpubkey"])
        self.assertIn(preexisting_pub, ldap.entries[user_dn]["ipasshpubkey"])

        fake_res_obj = types.SimpleNamespace(
            backend=ldap,
            default_attributes=srv_plugin.usersshresource.default_attributes,
            get_dn=lambda u, r: f"cn={r},uid={u},cn=users,cn=accounts,dc=example,dc=com",
        )

        # 3. Rotate -> BOTH ipa_pub1 and ipa_pub2 are present in ipasshpubkey (SSSD dual-key!)
        rot = srv_plugin.usersshresource_rotate()
        rot.obj = fake_res_obj
        rot.api = fake_api
        rot.execute("alice", "corp-servers", pubkey=ipa_pub2)
        self.assertIn(ipa_pub1, ldap.entries[user_dn]["ipasshpubkey"])
        self.assertIn(ipa_pub2, ldap.entries[user_dn]["ipasshpubkey"])

        # 4. Rollback -> removes ipa_pub2, keeps ipa_pub1 & preexisting_pub
        rb = srv_plugin.usersshresource_rollback()
        rb.obj = fake_res_obj
        rb.api = fake_api
        rb.execute("alice", "corp-servers")
        self.assertIn(ipa_pub1, ldap.entries[user_dn]["ipasshpubkey"])
        self.assertNotIn(ipa_pub2, ldap.entries[user_dn]["ipasshpubkey"])
        self.assertIn(preexisting_pub, ldap.entries[user_dn]["ipasshpubkey"])

        # 5. Rotate + Finalize -> promotes ipa_pub2 and removes ipa_pub1 from ipasshpubkey
        rot.execute("alice", "corp-servers", pubkey=ipa_pub2)
        fin = srv_plugin.usersshresource_finalize()
        fin.obj = fake_res_obj
        fin.api = fake_api
        fin.execute("alice", "corp-servers")
        self.assertNotIn(ipa_pub1, ldap.entries[user_dn]["ipasshpubkey"])
        self.assertIn(ipa_pub2, ldap.entries[user_dn]["ipasshpubkey"])
        self.assertIn(preexisting_pub, ldap.entries[user_dn]["ipasshpubkey"])

        # 6. Delete -> removes ipa_pub2 while preserving preexisting_pub
        del_cmd = srv_plugin.usersshresource_del()
        del_cmd.api = fake_api
        del_cmd.pre_callback(ldap, ipa_dn, "alice", "corp-servers")
        self.assertEqual(ldap.entries[user_dn]["ipasshpubkey"], [preexisting_pub])

    def test_pkcs11_kryoptic_client_extraction_sshconfig_and_pq_hybrid(self) -> None:
        from ipalib import errors

        kryoptic_so = Path("/usr/lib64/pkcs11/libkryoptic_pkcs11.so")
        if not kryoptic_so.is_file():
            self.skipTest("Kryoptic PKCS#11 module not installed")

        # Initialize isolated Kryoptic SQLite token
        tok_dir = self.tmp / "kryoptic_ipa"
        tok_dir.mkdir(mode=0o700)
        conf_path = tok_dir / "kryoptic.conf"
        db_path = tok_dir / "token.sql"
        conf_path.write_text(
            f'[[slots]]\nslot = 1\ndbtype = "sqlite"\ndbargs = "{db_path}"\n',
            encoding="utf-8",
        )
        prev_conf = os.environ.get("KRYOPTIC_CONF")
        os.environ["KRYOPTIC_CONF"] = str(conf_path)
        try:
            subprocess.run(
                [
                    "pkcs11-tool", "--module", str(kryoptic_so),
                    "--slot", "1", "--init-token", "--label", "ipatok", "--so-pin", "12345678",
                ],
                check=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            subprocess.run(
                [
                    "pkcs11-tool", "--module", str(kryoptic_so),
                    "--slot", "1", "--login", "--so-pin", "12345678", "--init-pin", "--pin", "123456",
                ],
                check=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            subprocess.run(
                [
                    "pkcs11-tool", "--module", str(kryoptic_so),
                    "--slot", "1", "--login", "--pin", "123456",
                    "--keypairgen", "--key-type", "EC:edwards25519", "--label", "ipa-card", "--id", "01",
                ],
                check=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )

            # 1. Client plugin extracts pubkey + pkcs11 URI directly from Kryoptic token
            opts = {"ipasshkeypkcs11provider": str(kryoptic_so)}
            pub_text = cli_plugin._resolve_key_input("pkcs11:ipa-card", opts)
            self.assertIsNotNone(pub_text)
            self.assertTrue(pub_text.startswith("ssh-ed25519 "))
            self.assertEqual(opts["ipasshkeystorage"], "pkcs11")
            self.assertTrue(opts["ipasshkeypkcs11uri"].startswith("pkcs11:"))
        finally:
            if prev_conf is None:
                os.environ.pop("KRYOPTIC_CONF", None)
            else:
                os.environ["KRYOPTIC_CONF"] = prev_conf

        # 2. Server plugin registers PKCS#11 reusable key (and rejects storage=pkcs11 without provider)
        ldap = _FakeLDAP()
        user_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com"
        kdn = f"cn=card-main,{user_dn}"
        fake_api = types.SimpleNamespace(
            Object=types.SimpleNamespace(
                user=types.SimpleNamespace(get_dn=lambda u: f"uid={u},cn=users,cn=accounts,dc=example,dc=com"),
                usersshkey=types.SimpleNamespace(
                    get_dn=lambda u, k: f"cn={k},uid={u},cn=users,cn=accounts,dc=example,dc=com"
                ),
            )
        )
        key_add = srv_plugin.usersshkey_add()
        key_add.api = fake_api

        with self.assertRaises(errors.ValidationError):
            key_add.pre_callback(
                ldap, kdn,
                {"cn": ["card-main"], "ipasshkeystorage": "pkcs11", "ipasshkeyactivepubkey": pub_text},
                [], "alice", "card-main",
            )

        kattrs = {
            "dn": kdn,
            "cn": ["card-main"],
            "ipasshkeyprofile": "ed25519",
            "ipasshkeystorage": "pkcs11",
            "ipasshkeypkcs11provider": str(kryoptic_so),
            "ipasshkeypkcs11uri": opts["ipasshkeypkcs11uri"],
            "ipasshkeyactivepubkey": pub_text,
        }
        key_add.pre_callback(ldap, kdn, kattrs, [], "alice", "card-main")
        ldap.entries[kdn] = {k: v if isinstance(v, list) else [v] for k, v in kattrs.items()}
        ldap.entries[kdn]["dn"] = kdn

        # 3. Attach to resource -> sshconfig emits PKCS11Provider + .pub IdentityFile + pq-hybrid PubkeyAcceptedAlgorithms
        rdn = f"cn=sc-host,{user_dn}"
        ldap.entries[rdn] = {
            "dn": rdn,
            "cn": ["sc-host"],
            "ipasshresourceowner": [user_dn],
            "ipasshresourcehost": ["sc.example.com"],
            "ipasshresourceprofile": ["pq-hybrid"],
            "ipasshresourcekeyref": ["card-main"],
        }
        cfg = srv_plugin.render_user_ssh_config(
            [ldap.entries[rdn]],
            key_entries={"card-main": ldap.entries[kdn]},
        )
        self.assertIn(f"PKCS11Provider {kryoptic_so}", cfg)
        self.assertIn("IdentityFile ~/.ssh/keymgr/keys/card-main_pkcs11_active.pub", cfg)
        self.assertIn("PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert", cfg)

        # 4. usersshkey_del refuses to delete a key still referenced by a resource
        key_del = srv_plugin.usersshkey_del()
        key_del.api = fake_api
        with self.assertRaises(errors.ValidationError):
            key_del.pre_callback(ldap, kdn, "alice", "card-main")

    def test_forced_command_restrictions_and_sssd_sync(self) -> None:
        adm_pub, adm_fp = _gen_pubkey(self.tmp, "ipa_adm", "ed25519")
        bak_pub, _ = _gen_pubkey(self.tmp, "ipa_bak", "ed25519")

        # parse_and_inspect_pubkey handles option-prefixed keys cleanly
        prefixed = f'restrict,command="/usr/local/bin/backup" {adm_pub}'
        pinfo = srv_plugin.parse_and_inspect_pubkey(prefixed)
        self.assertEqual(pinfo["fingerprint"], adm_fp)
        self.assertEqual(pinfo["key_type"], "ssh-ed25519")

        ldap = _FakeLDAP()
        user_dn = "uid=alice,cn=users,cn=accounts,dc=example,dc=com"
        ldap.entries[user_dn] = {
            "dn": user_dn,
            "uid": ["alice"],
            "objectclass": ["top", "person", "posixaccount"],
            "ipasshpubkey": [],
        }
        fake_api = types.SimpleNamespace(
            Object=types.SimpleNamespace(
                user=types.SimpleNamespace(get_dn=lambda u: f"uid={u},cn=users,cn=accounts,dc=example,dc=com"),
                usersshkey=types.SimpleNamespace(
                    get_dn=lambda u, k: f"cn={k},uid={u},cn=users,cn=accounts,dc=example,dc=com"
                ),
            )
        )

        # Register two reusable keys under alice
        for kname, pub in (("admin-k", adm_pub), ("backup-k", bak_pub)):
            kdn = f"cn={kname},{user_dn}"
            ldap.entries[kdn] = {
                "dn": kdn,
                "cn": [kname],
                "ipasshkeyowner": [user_dn],
                "ipasshkeyprofile": ["ed25519"],
                "ipasshkeyactivepubkey": [pub],
                "ipasshkeyactivekeycreated": [srv_plugin.utc_now()],
            }

        # Add an IPA-enrolled resource with per-key restriction on backup-k
        res_add = srv_plugin.usersshresource_add()
        res_add.api = fake_api
        rdn = f"cn=backup-hosts,{user_dn}"
        rattrs = {
            "dn": rdn,
            "cn": ["backup-hosts"],
            "ipasshresourcehost": "*.backup.example",
            "ipasshresourcedeploymethod": "ipa",
            "ipasshresourcekeyref": ["admin-k", "backup-k"],
            "ipasshresourcekeyoptions": ['backup-k:restrict,command="/usr/local/bin/run-backup"'],
        }
        res_add.pre_callback(ldap, rdn, rattrs, [], "alice", "backup-hosts")
        rentry = {k: v if isinstance(v, list) else [v] for k, v in rattrs.items()}
        rentry["dn"] = rdn
        ldap.entries[rdn] = rentry
        res_add.post_callback(ldap, rdn, rentry, "alice", "backup-hosts")

        synced = ldap.entries[user_dn]["ipasshpubkey"]
        self.assertIn(adm_pub, synced)
        self.assertIn(f'restrict,command="/usr/local/bin/run-backup" {bak_pub}', synced)

    def test_sync_ignores_children_not_owned_by_parent(self) -> None:
        pub, _ = _gen_pubkey(self.tmp, "planted", "ed25519")
        alice = "uid=alice,cn=users,cn=accounts,dc=example,dc=com"
        bob = "uid=bob,cn=users,cn=accounts,dc=example,dc=com"
        ldap = _FakeLDAP()
        for owner, name in ((alice, "mine"), (bob, "planted")):
            dn = f"cn={name},{alice}"
            ldap.entries[dn] = {
                "dn": dn,
                "cn": [name],
                "ipasshresourceowner": [owner],
                "ipasshresourcedeploymethod": ["ipa"],
                "ipasshresourceactivepubkey": [pub],
            }
        # Only the entry owned by alice may count; the one planted by bob must be ignored.
        needed = srv_plugin._collect_user_ipa_managed_pubkeys(
            ldap, alice, exclude_dn=f"cn=mine,{alice}"
        )
        self.assertEqual(needed, set())
        self.assertTrue(srv_plugin._collect_user_ipa_managed_pubkeys(ldap, alice))

    def test_show_is_read_only_and_does_not_sync(self) -> None:
        pub, _ = _gen_pubkey(self.tmp, "foreign", "ed25519")
        alice = "uid=alice,cn=users,cn=accounts,dc=example,dc=com"
        bob = "uid=bob,cn=users,cn=accounts,dc=example,dc=com"
        ldap = _FakeLDAP()
        ldap.entries[alice] = {
            "dn": alice, "uid": ["alice"],
            "objectclass": ["top", "person", "posixaccount"], "ipasshpubkey": [],
        }
        fake_api = types.SimpleNamespace(
            Object=types.SimpleNamespace(
                user=types.SimpleNamespace(get_dn=lambda u: f"uid={u},cn=users,cn=accounts,dc=example,dc=com"),
            )
        )
        show = srv_plugin.usersshkey_show()
        show.api = fake_api
        for owner in (bob, alice):
            entry = {
                "cn": ["k"], "ipasshkeyowner": [owner],
                "ipasshkeysyncipa": ["TRUE"], "ipasshkeyactivepubkey": [pub],
            }
            show.post_callback(ldap, f"cn=k,{alice}", entry, "alice", "k")
            self.assertNotIn(pub, ldap.entries[alice]["ipasshpubkey"], owner)

    def test_idoverrideuser_sshkey_cert_and_resource_sync(self) -> None:
        pub1, _ = _gen_pubkey(self.tmp, "ov_k1", "ed25519")
        pub2, _ = _gen_pubkey(self.tmp, "ov_k2", "ed25519")
        ca_pub, _ = _gen_pubkey(self.tmp, "ov_ca", "ed25519")
        subprocess.run(
            [
                "ssh-keygen", "-s", str(self.tmp / "ov_ca"),
                "-I", "buser_ov@b.test", "-n", "buser_ov", "-V", "+48h",
                str(self.tmp / "ov_k2.pub"),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        cert_txt = (self.tmp / "ov_k2-cert.pub").read_text(encoding="utf-8").strip()

        view_dn = "cn=Default Trust View,cn=views,cn=accounts,dc=example,dc=com"
        ov_dn = f"ipaanchoruuid=:SID:S-1-5-21-1-2-3-1004,{view_dn}"
        key_dn = f"cn=ov-key1,{ov_dn}"
        res_dn = f"cn=ov-hosts,{ov_dn}"
        ca_dn = "cn=corp-ca,cn=sshcas,cn=etc,dc=example,dc=com"

        ldap = _FakeLDAP()
        ldap.entries[ov_dn] = {
            "dn": ov_dn,
            "ipaanchoruuid": [":SID:S-1-5-21-1-2-3-1004"],
            "objectclass": ["top", "ipaOverrideAnchor", "ipaUserOverride"],
            "ipasshpubkey": [],
        }
        ldap.entries[ca_dn] = {
            "dn": ca_dn,
            "cn": ["corp-ca"],
            "ipasshcatype": ["user"],
            "ipasshcaactivepubkey": [ca_pub],
        }

        fake_api = types.SimpleNamespace(
            Object=types.SimpleNamespace(
                idoverrideuser=types.SimpleNamespace(get_dn=lambda view, anchor: ov_dn),
                idoverrideusersshkey=types.SimpleNamespace(get_dn=lambda view, anchor, name: f"cn={name},{ov_dn}"),
                sshca=types.SimpleNamespace(get_dn=lambda name: f"cn={name},cn=sshcas,cn=etc,dc=example,dc=com"),
            )
        )
        key_obj = types.SimpleNamespace(
            backend=ldap,
            parent_object="idoverrideuser",
            default_attributes=srv_plugin.idoverrideusersshkey.default_attributes,
            get_dn=lambda view, anchor, name: f"cn={name},{ov_dn}",
        )
        res_obj = types.SimpleNamespace(
            backend=ldap,
            parent_object="idoverrideuser",
            _key_object_name="idoverrideusersshkey",
            default_attributes=srv_plugin.idoverrideusersshresource.default_attributes,
            get_dn=lambda view, anchor, name: f"cn={name},{ov_dn}",
        )

        # Add reusable key with --syncipa=True
        k_entry = {
            "dn": key_dn,
            "cn": ["ov-key1"],
            "ipasshkeyprofile": ["ed25519"],
            "ipasshkeysyncipa": [True],
            "ipasshkeystorage": ["file"],
            "ipasshkeyactivepubkey": [pub1],
        }
        kadd = srv_plugin.idoverrideusersshkey_add()
        kadd.obj = key_obj
        kadd.api = fake_api
        kadd.pre_callback(ldap, key_dn, k_entry, [], "Default Trust View", "buser@b.test", "ov-key1")
        ldap.entries[key_dn] = k_entry
        kadd.post_callback(ldap, key_dn, k_entry, "Default Trust View", "buser@b.test", "ov-key1")
        self.assertEqual(ldap.entries[ov_dn]["ipasshpubkey"], [pub1])

        # Rotate & finalize -> only pub2 in ipasshpubkey
        krot = srv_plugin.idoverrideusersshkey_rotate()
        krot.obj = key_obj
        krot.api = fake_api
        krot.execute("Default Trust View", "buser@b.test", "ov-key1", pubkey=pub2)
        self.assertEqual(set(ldap.entries[ov_dn]["ipasshpubkey"]), {pub1, pub2})

        kfin = srv_plugin.idoverrideusersshkey_finalize()
        kfin.obj = key_obj
        kfin.api = fake_api
        kfin.execute("Default Trust View", "buser@b.test", "ov-key1")
        self.assertEqual(ldap.entries[ov_dn]["ipasshpubkey"], [pub2])

        # Attach user certificate
        kcert = srv_plugin.idoverrideusersshkey_setcert()
        kcert.obj = key_obj
        kcert.api = fake_api
        cert_out = kcert.execute("Default Trust View", "buser@b.test", "ov-key1", ca="corp-ca", cert=cert_txt)
        self.assertEqual(cert_out["result"]["certprincipals"], ["buser_ov"])

        # Add resource referencing ov-key1 and audit
        r_entry = {
            "dn": res_dn,
            "cn": ["ov-hosts"],
            "ipasshresourcehost": ["*.ipa.test"],
            "ipasshresourcedeploymethod": ["ipa"],
            "ipasshresourcekeyref": ["ov-key1"],
        }
        radd = srv_plugin.idoverrideusersshresource_add()
        radd.obj = res_obj
        radd.api = fake_api
        radd.pre_callback(ldap, res_dn, r_entry, [], "Default Trust View", "buser@b.test", "ov-hosts")
        ldap.entries[res_dn] = r_entry
        radd.post_callback(ldap, res_dn, r_entry, "Default Trust View", "buser@b.test", "ov-hosts")

        aud = srv_plugin.idoverrideusersshresource_audit()
        aud.obj = res_obj
        aud.api = fake_api
        aud_out = aud.execute("Default Trust View", "buser@b.test", max_age_days=365, min_rsa_bits=3072)
        self.assertEqual(aud_out["result"]["ov-hosts"], ["OK"])


if __name__ == "__main__":
    unittest.main()
