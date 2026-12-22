#!/usr/bin/env python3
"""Automated test suite for ssh-keymgr (isolated in temporary directories)."""

import contextlib
import io
import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from unittest import mock

from ssh_keymgr import cli as ssh_keymgr

SCRIPT_PATH = Path(__file__).resolve().parent / "ssh-keymgr"


class TestSSHKeyMgr(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.tmpdir.name).resolve() / "keymgr"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def run_cli(self, *args: str, env: Optional[Dict[str, str]] = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(SCRIPT_PATH), "--base-dir", str(self.base_dir), *args],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            env=env,
        )

    def test_add_list_audit_ed25519(self) -> None:
        res = self.run_cli(
            "add", "github-work",
            "--hostname", "github.com",
            "--user", "git",
            "--deploy-method", "manual",
            "--no-passphrase",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Added resource 'github-work'", res.stdout)
        self.assertIn("ssh-ed25519", res.stdout)

        # Permissions check
        inv = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        key_path = Path(inv["keys"]["github-work"]["active_key"]["path"])
        self.assertEqual(inv["resources"]["github-work"]["key_names"], ["github-work"])
        self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.base_dir.stat().st_mode), 0o700)

        # SSH config check
        ssh_cfg = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertIn("Host github-work", ssh_cfg)
        self.assertIn("HostName github.com", ssh_cfg)
        self.assertIn("User git", ssh_cfg)
        self.assertIn("IdentitiesOnly yes", ssh_cfg)
        self.assertIn(f"IdentityFile {key_path}", ssh_cfg)

        # List & audit
        lst = self.run_cli("list")
        self.assertEqual(lst.returncode, 0, lst.stderr)
        self.assertIn("github-work", lst.stdout)

        aud = self.run_cli("audit")
        self.assertEqual(aud.returncode, 0, aud.stdout + aud.stderr)
        self.assertIn("[OK]    github-work", aud.stdout)

    def test_pq_hybrid_profile(self) -> None:
        supported = ssh_keymgr.supported_key_types()
        if "ssh-mldsa44-ed25519" not in supported:
            self.skipTest("OpenSSH does not support ssh-mldsa44-ed25519")

        res = self.run_cli(
            "add", "pq-server",
            "--hostname", "pq.example.com",
            "--user", "admin",
            "--profile", "pq-hybrid",
            "--no-passphrase",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("ssh-mldsa44-ed25519", res.stdout)

        aud = self.run_cli("audit", "pq-server")
        self.assertEqual(aud.returncode, 0, aud.stdout + aud.stderr)

        ssh_cfg = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertIn("PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert", ssh_cfg)

    def test_import_weak_rsa_rotate_rollback_finalize(self) -> None:
        # Generate a weak 2048-bit RSA key to simulate an old existing key
        legacy_key = Path(self.tmpdir.name) / "legacy_id_rsa"
        subprocess.run(
            ["ssh-keygen", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(legacy_key)],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # Import it under management targeting ed25519
        imp = self.run_cli(
            "import", "prod-db",
            "--hostname", "db.internal",
            "--user", "ops",
            "--port", "2222",
            "--key-path", str(legacy_key),
            "--profile", "ed25519",
        )
        self.assertEqual(imp.returncode, 0, imp.stderr)

        # Audit should flag weak RSA (< 3072), profile mismatch, and missing passphrase
        aud = self.run_cli("audit", "prod-db")
        self.assertEqual(aud.returncode, 1)
        self.assertIn("Weak RSA key", aud.stdout)
        self.assertIn("upgrade recommended", aud.stdout)

        # Phase 1: rotate -> dual-key mode
        rot = self.run_cli("rotate", "prod-db", "--no-passphrase")
        self.assertEqual(rot.returncode, 0, rot.stderr)

        inv = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        key_data = inv["keys"]["prod-db"]
        old_path = key_data["active_key"]["path"]
        new_path = key_data["pending_key"]["path"]
        self.assertNotEqual(old_path, new_path)

        # Verify SSH config lists BOTH keys with pending (new) BEFORE active (old)
        ssh_cfg = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        idx_new = ssh_cfg.index(f"IdentityFile {new_path}")
        idx_old = ssh_cfg.index(f"IdentityFile {old_path}")
        self.assertLess(idx_new, idx_old, "Pending key must appear before old key in ssh_config")

        # Test rollback cleanly restores single-key active state
        rb = self.run_cli("rollback", "prod-db")
        self.assertEqual(rb.returncode, 0, rb.stderr)
        ssh_cfg_after_rb = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertNotIn(new_path, ssh_cfg_after_rb)
        self.assertIn(old_path, ssh_cfg_after_rb)

        # Rotate again and finalize
        rot2 = self.run_cli("rotate", "prod-db", "--no-passphrase")
        self.assertEqual(rot2.returncode, 0, rot2.stderr)
        inv2 = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        new_path2 = inv2["keys"]["prod-db"]["pending_key"]["path"]

        # pubkey defaults to pending during rotation
        pk = self.run_cli("pubkey", "prod-db")
        self.assertEqual(pk.returncode, 0, pk.stderr)
        self.assertIn("ssh-ed25519", pk.stdout)

        fin = self.run_cli("finalize", "prod-db")
        self.assertEqual(fin.returncode, 0, fin.stderr)

        inv3 = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        prod_key = inv3["keys"]["prod-db"]
        self.assertIsNone(prod_key["pending_key"])
        self.assertEqual(prod_key["active_key"]["path"], new_path2)
        self.assertEqual(len(prod_key["retired_keys"]), 1)

        # Old key moved to archive with 0400 permissions
        archived_old = Path(prod_key["retired_keys"][0]["path"])
        self.assertTrue(archived_old.exists())
        self.assertEqual(archived_old.parent, self.base_dir / "archive")
        self.assertEqual(stat.S_IMODE(archived_old.stat().st_mode), 0o400)

        # SSH config now only has the new key
        ssh_cfg_final = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertIn(new_path2, ssh_cfg_final)
        self.assertNotIn(old_path, ssh_cfg_final)

    def test_install_config_idempotent(self) -> None:
        fake_ssh_cfg = Path(self.tmpdir.name) / ".ssh" / "config"
        fake_ssh_cfg.parent.mkdir(parents=True, mode=0o700)
        fake_ssh_cfg.write_text("Host existing\n    HostName example.org\n", encoding="utf-8")

        r1 = self.run_cli("install-config", "--ssh-config", str(fake_ssh_cfg))
        self.assertEqual(r1.returncode, 0, r1.stderr)
        content1 = fake_ssh_cfg.read_text(encoding="utf-8")
        self.assertTrue(content1.startswith(f"Include {self.base_dir / 'ssh_config'}\n"))
        self.assertTrue(fake_ssh_cfg.with_suffix(".bak").exists())

        # Second run should not duplicate Include line
        r2 = self.run_cli("install-config", "--ssh-config", str(fake_ssh_cfg))
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(fake_ssh_cfg.read_text(encoding="utf-8"), content1)

    def test_validation_rejects_bad_names(self) -> None:
        res = self.run_cli(
            "add", "../escape",
            "--hostname", "example.com",
            "--no-passphrase",
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("Invalid resource name", res.stderr)

    def test_probe_parse_and_evaluate_pq_hybrid(self) -> None:
        sample_stderr = "\n".join([
            "debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6",
            "debug2: peer server KEXINIT proposal",
            "debug2: KEX algorithms: mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
            "debug2: host key algorithms: ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512",
            "debug1: kex: algorithm: mlkem768x25519-sha256",
            "debug1: SSH2_MSG_EXT_INFO received",
            "debug1: kex_input_ext_info: server-sig-algs=<ssh-mldsa44-ed25519,ssh-ed25519,sk-ssh-ed25519@openssh.com,rsa-sha2-512,rsa-sha2-256>",
            "Permission denied (publickey).",
        ])
        probe = ssh_keymgr.parse_ssh_probe_output("admin@pq.example.com", sample_stderr)
        self.assertIsNone(probe.error)
        self.assertEqual(probe.remote_software, "OpenSSH_10.6")
        self.assertEqual(probe.negotiated_kex, "mlkem768x25519-sha256")
        self.assertIn("ssh-mldsa44-ed25519", probe.server_sig_algs)

        local_supported = {"ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ssh-mldsa44-ed25519", "ssh-rsa"}
        rep = ssh_keymgr.evaluate_probe(probe, dict(ssh_keymgr.DEFAULT_POLICY), local_supported)
        self.assertTrue(rep["policy_compatible"])
        self.assertTrue(rep["pq_kex"])
        self.assertTrue(rep["fido2_supported"])
        self.assertEqual(rep["best_software_profile"], "pq-hybrid")
        self.assertEqual(rep["profiles"]["pq-hybrid"]["verdict"], "COMPATIBLE")
        self.assertEqual(rep["profiles"]["ed25519"]["verdict"], "COMPATIBLE")

    def test_probe_openssh_10_6_with_crypto_policies_disabling_pq_hybrid(self) -> None:
        sample_stderr = "\n".join([
            "debug1: Remote protocol version 2.0, remote software version OpenSSH_10.6",
            "debug1: kex: algorithm: mlkem768x25519-sha256",
            "debug1: SSH2_MSG_EXT_INFO received",
            "debug1: kex_input_ext_info: server-sig-algs=<ssh-ed25519,sk-ssh-ed25519@openssh.com,rsa-sha2-512,rsa-sha2-256>",
        ])
        probe = ssh_keymgr.parse_ssh_probe_output("ab@akamu.dev", sample_stderr)
        local_supported = {"ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ssh-mldsa44-ed25519", "ssh-rsa"}
        rep = ssh_keymgr.evaluate_probe(probe, dict(ssh_keymgr.DEFAULT_POLICY), local_supported)

        self.assertEqual(rep["profiles"]["pq-hybrid"]["verdict"], "SERVER_UNSUPPORTED")
        self.assertTrue(
            any("PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519" in r for r in rep["recommendations"]),
            rep["recommendations"],
        )

    def test_probe_evaluate_legacy_rsa_only_fails_ed25519_policy(self) -> None:
        sample_stderr = "\n".join([
            "debug1: Remote protocol version 2.0, remote software version LegacySSH_1.0",
            "debug2: peer server KEXINIT proposal",
            "debug2: KEX algorithms: diffie-hellman-group14-sha256",
            "debug2: host key algorithms: ssh-rsa",
            "debug1: kex: algorithm: diffie-hellman-group14-sha256",
            "debug1: SSH2_MSG_EXT_INFO received",
            "debug1: kex_input_ext_info: server-sig-algs=<ssh-rsa>",
        ])
        probe = ssh_keymgr.parse_ssh_probe_output("ops@old-switch.lan", sample_stderr)
        local_supported = {"ssh-ed25519", "ssh-rsa"}
        rep = ssh_keymgr.evaluate_probe(probe, dict(ssh_keymgr.DEFAULT_POLICY), local_supported)

        self.assertFalse(rep["policy_compatible"])
        self.assertEqual(rep["target_verdict"], "SERVER_UNSUPPORTED")
        self.assertEqual(rep["best_software_profile"], "rsa-legacy")
        self.assertTrue(any("NOT supported" in w for w in rep["warnings"]))
        self.assertTrue(any("SHA-1 ssh-rsa" in w for w in rep["warnings"]))

    def test_probe_evaluate_no_ext_info(self) -> None:
        sample_stderr = "\n".join([
            "debug1: Remote protocol version 2.0, remote software version dropbear_2015",
            "debug2: peer server KEXINIT proposal",
            "debug2: host key algorithms: ssh-rsa,ssh-dss",
            "debug1: kex: algorithm: diffie-hellman-group14-sha1",
        ])
        probe = ssh_keymgr.parse_ssh_probe_output("root@router.lan", sample_stderr)
        self.assertFalse(probe.ext_info_received)
        self.assertEqual(probe.server_sig_algs, [])
        self.assertEqual(probe.server_host_key_algs, ["ssh-rsa", "ssh-dss"])

        rep = ssh_keymgr.evaluate_probe(probe, dict(ssh_keymgr.DEFAULT_POLICY), {"ssh-ed25519", "ssh-rsa"})
        self.assertFalse(rep["policy_compatible"])
        self.assertEqual(rep["target_verdict"], "UNKNOWN")
        self.assertTrue(any("RFC 8308" in w for w in rep["warnings"]))

    def test_cmd_probe_json_for_managed_resource(self) -> None:
        add_res = self.run_cli(
            "add", "app-srv",
            "--hostname", "app.example.com",
            "--user", "deploy",
            "--no-passphrase",
        )
        self.assertEqual(add_res.returncode, 0, add_res.stderr)

        fake_probe = ssh_keymgr.ProbeResult(
            target="deploy@app.example.com",
            remote_software="OpenSSH_9.9",
            negotiated_kex="mlkem768x25519-sha256",
            server_sig_algs=["ssh-ed25519", "sk-ssh-ed25519@openssh.com", "rsa-sha2-512"],
            ext_info_received=True,
        )
        buf = io.StringIO()
        supported_types = {profile.query_name for profile in ssh_keymgr.PROFILES.values()}
        with mock.patch.object(ssh_keymgr, "supported_key_types", return_value=supported_types), \
                mock.patch.object(ssh_keymgr.KeyManager, "run_ssh_probe", return_value=fake_probe), \
                contextlib.redirect_stdout(buf):
            rc = ssh_keymgr.main(["--base-dir", str(self.base_dir), "probe", "app-srv", "--json"])

        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["resource"], "app-srv")
        self.assertTrue(payload["policy_compatible"])
        self.assertEqual(payload["best_software_profile"], "ed25519")
        self.assertTrue(payload["fido2_supported"])

    def test_presets_add_and_codeberg_probe_fallback(self) -> None:
        # presets command lists codeberg and docs URL
        pr = self.run_cli("presets")
        self.assertEqual(pr.returncode, 0, pr.stderr)
        self.assertIn("codeberg", pr.stdout)
        self.assertIn("https://docs.codeberg.org/security/ssh-key/", pr.stdout)

        # Adding with --preset codeberg fills hostname, user, deploy_method, profile automatically
        add_cb = self.run_cli("add", "my-codeberg", "--preset", "codeberg", "--no-passphrase")
        self.assertEqual(add_cb.returncode, 0, add_cb.stderr)
        self.assertIn("https://codeberg.org/user/settings/keys", add_cb.stdout)

        inv = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        cb = inv["resources"]["my-codeberg"]
        self.assertEqual(cb["hostname"], "codeberg.org")
        self.assertEqual(cb["user"], "git")
        self.assertEqual(cb["deploy_method"], "manual")
        self.assertEqual(cb["preset"], "codeberg")

        # Reject unsupported profile for codeberg preset (e.g. pq-hybrid)
        bad_cb = self.run_cli("add", "cb-pq", "--preset", "codeberg", "--profile", "pq-hybrid", "--no-passphrase")
        self.assertEqual(bad_cb.returncode, 2)
        self.assertIn("not in preset 'codeberg' supported profiles", bad_cb.stderr)

        # Simulate Codeberg SSH server omitting RFC 8308 server-sig-algs
        codeberg_probe = ssh_keymgr.ProbeResult(
            target="git@codeberg.org",
            remote_software="Go",
            negotiated_kex="curve25519-sha256",
            server_host_key_algs=["ssh-ed25519", "rsa-sha2-512"],
            server_sig_algs=[],
            ext_info_received=False,
        )
        buf = io.StringIO()
        supported_types = {profile.query_name for profile in ssh_keymgr.PROFILES.values()}
        with mock.patch.object(ssh_keymgr, "supported_key_types", return_value=supported_types), \
                mock.patch.object(ssh_keymgr.KeyManager, "run_ssh_probe", return_value=codeberg_probe), \
                contextlib.redirect_stdout(buf):
            rc = ssh_keymgr.main(["--base-dir", str(self.base_dir), "probe", "my-codeberg", "--json"])

        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["preset"], "codeberg")
        self.assertTrue(payload["used_preset_fallback"])
        self.assertTrue(payload["policy_compatible"])
        self.assertEqual(payload["best_software_profile"], "ed25519")
        self.assertTrue(payload["fido2_supported"])
        self.assertEqual(payload["profiles"]["pq-hybrid"]["verdict"], "SERVER_UNSUPPORTED")
        self.assertEqual(payload["profiles"]["ed25519"]["source"], "preset:codeberg")

    def test_reusable_multiple_keys_across_multiple_resources(self) -> None:
        # Create two reusable keys (primary + backup)
        r_k1 = self.run_cli("key-add", "work-primary", "--no-passphrase")
        self.assertEqual(r_k1.returncode, 0, r_k1.stderr)
        r_k2 = self.run_cli("key-add", "work-backup", "--no-passphrase")
        self.assertEqual(r_k2.returncode, 0, r_k2.stderr)

        # Reuse BOTH keys on github-work, and attach them to codeberg-work
        r_gh = self.run_cli(
            "add", "github-work",
            "--preset", "github",
            "--key", "work-primary",
            "--key", "work-backup",
        )
        self.assertEqual(r_gh.returncode, 0, r_gh.stderr)
        r_cb = self.run_cli(
            "add", "codeberg-work",
            "--preset", "codeberg",
            "--key", "work-primary",
        )
        self.assertEqual(r_cb.returncode, 0, r_cb.stderr)
        r_att = self.run_cli("attach", "codeberg-work", "work-backup")
        self.assertEqual(r_att.returncode, 0, r_att.stderr)

        # key-list shows both resources using each key
        kl = self.run_cli("key-list")
        self.assertEqual(kl.returncode, 0, kl.stderr)
        self.assertIn("codeberg-work, github-work", kl.stdout)

        inv = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        p_path = inv["keys"]["work-primary"]["active_key"]["path"]
        b_old_path = inv["keys"]["work-backup"]["active_key"]["path"]

        # Both resources list both keys in ssh_config
        cfg = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertEqual(cfg.count(f"IdentityFile {p_path}"), 2)
        self.assertEqual(cfg.count(f"IdentityFile {b_old_path}"), 2)

        # Rotating shared key 'work-backup' enables dual-key fallback on BOTH resources!
        rot = self.run_cli("rotate", "work-backup", "--no-passphrase")
        self.assertEqual(rot.returncode, 0, rot.stderr)
        self.assertIn("codeberg-work, github-work", rot.stdout)

        inv2 = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        b_new_path = inv2["keys"]["work-backup"]["pending_key"]["path"]
        cfg2 = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertEqual(cfg2.count(f"IdentityFile {b_new_path}"), 2)
        self.assertEqual(cfg2.count(f"IdentityFile {b_old_path}"), 2)

        # Finalize updates BOTH resources cleanly
        fin = self.run_cli("finalize", "work-backup")
        self.assertEqual(fin.returncode, 0, fin.stderr)
        cfg3 = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertEqual(cfg3.count(f"IdentityFile {b_new_path}"), 2)
        self.assertNotIn(b_old_path, cfg3)

        # Detach backup key from codeberg-work; still attached to github-work
        det = self.run_cli("detach", "codeberg-work", "work-backup")
        self.assertEqual(det.returncode, 0, det.stderr)
        cfg4 = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertEqual(cfg4.count(f"IdentityFile {b_new_path}"), 1)

        # Detaching the last remaining key without --force is rejected
        det_last = self.run_cli("detach", "codeberg-work", "work-primary")
        self.assertEqual(det_last.returncode, 2)
        self.assertIn("only key attached", det_last.stderr)

    def test_ssh_ca_sign_rotate_audit_and_krl_revoke(self) -> None:
        # 1. Initialize user CA and host CA
        r_uca = self.run_cli("ca-init", "corp-user-ca", "--ca-type", "user", "--no-passphrase")
        self.assertEqual(r_uca.returncode, 0, r_uca.stderr)
        r_hca = self.run_cli("ca-init", "corp-host-ca", "--ca-type", "host", "--no-passphrase")
        self.assertEqual(r_hca.returncode, 0, r_hca.stderr)

        # Host CA pubkey formatted for known_hosts
        kh = self.run_cli("ca-pubkey", "corp-host-ca", "--known-hosts-pattern", "*.corp.internal")
        self.assertEqual(kh.returncode, 0, kh.stderr)
        self.assertTrue(kh.stdout.startswith("@cert-authority *.corp.internal ssh-ed25519 "))

        # 2. Add a resource and sign its key with corp-user-ca
        r_add = self.run_cli(
            "add", "prod-bastion",
            "--hostname", "bastion.corp.internal",
            "--user", "alice",
            "--no-passphrase",
        )
        self.assertEqual(r_add.returncode, 0, r_add.stderr)

        r_sign = self.run_cli(
            "cert-sign", "corp-user-ca", "prod-bastion",
            "--principals", "alice,ops",
            "--validity", "+48h",
        )
        self.assertEqual(r_sign.returncode, 0, r_sign.stderr)

        inv = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        cert_meta = inv["keys"]["prod-bastion"]["active_key"]["cert"]
        cert_path = Path(cert_meta["cert_path"])
        self.assertTrue(cert_path.exists())
        self.assertEqual(cert_meta["serial"], 1)
        self.assertEqual(cert_meta["principals"], ["alice", "ops"])

        # ssh_config includes CertificateFile
        ssh_cfg = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertIn(f"CertificateFile {cert_path}", ssh_cfg)

        # cert-show displays principals & serial
        r_show = self.run_cli("cert-show", "prod-bastion")
        self.assertEqual(r_show.returncode, 0, r_show.stderr)
        self.assertIn("Serial: 1", r_show.stdout)
        self.assertIn("alice", r_show.stdout)

        # Audit passes for valid 48h cert
        aud_ok = self.run_cli("audit", "prod-bastion")
        self.assertEqual(aud_ok.returncode, 0, aud_ok.stdout + aud_ok.stderr)

        # 3. Revoke serial 1 into KRL and verify with `ssh-keygen -Q`
        r_rev = self.run_cli("cert-revoke", "corp-user-ca", "--key", "prod-bastion")
        self.assertEqual(r_rev.returncode, 0, r_rev.stderr)
        krl_path = self.base_dir / "cas" / "corp-user-ca.krl"
        self.assertTrue(krl_path.exists())
        q_proc = subprocess.run(
            ["ssh-keygen", "-Q", "-f", str(krl_path), str(cert_path)],
            universal_newlines=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertNotEqual(q_proc.returncode, 0)
        self.assertIn("REVOKED", q_proc.stdout)

        # 4. Expired cert triggers audit ERROR
        r_exp = self.run_cli(
            "cert-sign", "corp-user-ca", "prod-bastion",
            "--principals", "alice",
            "--validity=-2h:-1h",
        )
        self.assertEqual(r_exp.returncode, 0, r_exp.stderr)
        aud_exp = self.run_cli("audit", "prod-bastion")
        self.assertEqual(aud_exp.returncode, 1)
        self.assertIn("EXPIRED", aud_exp.stdout)

        # 5. Zero-downtime dual-CA rotation
        r_car = self.run_cli("ca-rotate", "corp-user-ca", "--no-passphrase")
        self.assertEqual(r_car.returncode, 0, r_car.stderr)
        ca_both = self.run_cli("ca-pubkey", "corp-user-ca", "--all-active")
        self.assertEqual(ca_both.returncode, 0, ca_both.stderr)
        self.assertEqual(len([ln for ln in ca_both.stdout.splitlines() if ln.strip()]), 2)

        r_caf = self.run_cli("ca-finalize", "corp-user-ca")
        self.assertEqual(r_caf.returncode, 0, r_caf.stderr)
        ca_one = self.run_cli("ca-pubkey", "corp-user-ca", "--all-active")
        self.assertEqual(len([ln for ln in ca_one.stdout.splitlines() if ln.strip()]), 1)

    def test_bootstrap_deploy_without_rotation(self) -> None:
        # Create two reusable keys and attach both to a new SSH host (no rotation!)
        self.assertEqual(self.run_cli("key-add", "k-main", "--no-passphrase").returncode, 0)
        self.assertEqual(self.run_cli("key-add", "k-bak", "--no-passphrase").returncode, 0)
        r_add = self.run_cli(
            "add", "new-srv",
            "--hostname", "srv.example.com",
            "--user", "ops",
            "--key", "k-main",
            "--key", "k-bak",
        )
        self.assertEqual(r_add.returncode, 0, r_add.stderr)

        # Create an unmanaged legacy key outside ssh-keymgr
        old_key = Path(self.tmpdir.name) / "old_unmanaged_id"
        old_key.write_text("dummy", encoding="utf-8")

        recorded: List[Tuple[List[str], Optional[str]]] = []

        def fake_run_cmd(cmd, *, capture=True, check=True, input_text=None):
            recorded.append((list(cmd), input_text))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        # 1. Default auth bootstrap (multi-key deploys BOTH active keys with IdentitiesOnly=no)
        with mock.patch.object(ssh_keymgr, "run_cmd", side_effect=fake_run_cmd):
            rc = ssh_keymgr.main(["--base-dir", str(self.base_dir), "deploy", "new-srv"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(recorded), 2)
        for cmd, inp in recorded:
            self.assertIn("IdentitiesOnly=no", cmd)
            self.assertNotIn("-i", cmd)
            self.assertIn("BatchMode=yes", cmd)
            self.assertIsNotNone(inp)
            self.assertTrue(inp.startswith("ssh-ed25519 "))

        # 2. Explicit --auth-key + --interactive on a single key
        recorded.clear()
        with mock.patch.object(ssh_keymgr, "run_cmd", side_effect=fake_run_cmd):
            rc2 = ssh_keymgr.main([
                "--base-dir", str(self.base_dir),
                "deploy", "new-srv",
                "--key", "k-main",
                "--auth-key", str(old_key),
                "--interactive",
            ])
        self.assertEqual(rc2, 0)
        self.assertEqual(len(recorded), 1)
        cmd2, _ = recorded[0]
        self.assertIn("-i", cmd2)
        self.assertIn(str(old_key.resolve()), cmd2)
        self.assertIn("IdentitiesOnly=yes", cmd2)
        self.assertNotIn("BatchMode=yes", cmd2)

    def test_remove_resource_and_key_remove(self) -> None:
        # Shared key used by two resources + dedicated key on one resource
        self.assertEqual(self.run_cli("key-add", "shared-k", "--no-passphrase").returncode, 0)
        self.assertEqual(
            self.run_cli("add", "srv-a", "--hostname", "a.example", "--key", "shared-k").returncode,
            0,
        )
        self.assertEqual(
            self.run_cli("add", "srv-b", "--hostname", "b.example", "--key", "shared-k").returncode,
            0,
        )
        self.assertEqual(
            self.run_cli("add", "srv-c", "--hostname", "c.example", "--no-passphrase").returncode,
            0,
        )

        # Removing srv-a keeps shared-k intact because srv-b still uses it
        r_rma = self.run_cli("remove", "srv-a", "--archive-unused-keys")
        self.assertEqual(r_rma.returncode, 0, r_rma.stderr)
        self.assertIn("Kept shared key 'shared-k'", r_rma.stdout)
        cfg = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertNotIn("Host srv-a", cfg)
        self.assertIn("Host srv-b", cfg)

        # key-remove refuses while srv-b still uses shared-k
        r_kr_fail = self.run_cli("key-remove", "shared-k")
        self.assertEqual(r_kr_fail.returncode, 2)
        self.assertIn("still attached", r_kr_fail.stderr)

        # Removing srv-c with --archive-unused-keys archives its dedicated key
        inv_before = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        c_key_name = Path(inv_before["keys"]["srv-c"]["active_key"]["path"]).name
        r_rmc = self.run_cli("delete", "srv-c", "--archive-unused-keys")
        self.assertEqual(r_rmc.returncode, 0, r_rmc.stderr)
        self.assertTrue((self.base_dir / "archive" / f"removed_{c_key_name}").exists())

        # Remove srv-b (default keeps unused key), then key-remove --delete-files deletes it
        self.assertEqual(self.run_cli("rm", "srv-b").returncode, 0)
        inv_mid = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        shared_path = Path(inv_mid["keys"]["shared-k"]["active_key"]["path"])
        self.assertTrue(shared_path.exists())

        r_kr_ok = self.run_cli("key-remove", "shared-k", "--delete-files")
        self.assertEqual(r_kr_ok.returncode, 0, r_kr_ok.stderr)
        self.assertFalse(shared_path.exists())

    def test_update_resource_properties(self) -> None:
        self.assertEqual(
            self.run_cli("add", "app-srv", "--hostname", "old.example", "--user", "alice", "--no-passphrase").returncode,
            0,
        )

        # Update hostname, user, port, proxy-jump, deploy-method, and extra-config
        r_upd = self.run_cli(
            "update", "app-srv",
            "--hostname", "new.example",
            "--user", "deploy",
            "--port", "2222",
            "--proxy-jump", "bastion.example",
            "--deploy-method", "manual",
            "--add-extra-config", "ForwardAgent no",
        )
        self.assertEqual(r_upd.returncode, 0, r_upd.stderr)

        cfg = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertIn("HostName new.example", cfg)
        self.assertIn("User deploy", cfg)
        self.assertIn("Port 2222", cfg)
        self.assertIn("ProxyJump bastion.example", cfg)
        self.assertIn("ForwardAgent no", cfg)

        # Clear proxy-jump and extra-config via alias 'edit'
        r_clr = self.run_cli("edit", "app-srv", "--proxy-jump", "", "--clear-extra-config")
        self.assertEqual(r_clr.returncode, 0, r_clr.stderr)
        cfg2 = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertNotIn("ProxyJump", cfg2)
        self.assertNotIn("ForwardAgent", cfg2)

        # Reject incompatible preset/profile combination
        r_bad = self.run_cli("update", "app-srv", "--preset", "codeberg", "--profile", "pq-hybrid")
        self.assertEqual(r_bad.returncode, 2)
        self.assertIn("not supported by preset 'codeberg'", r_bad.stderr)

    def test_shell_completion_scripts_and_dynamic_candidates(self) -> None:
        # 1. Verify bash, zsh, and fish completion script generation + bash syntax check
        for shell, marker in (
            ("bash", "complete -F _ssh_keymgr_completions ssh-keymgr"),
            ("zsh", "#compdef ssh-keymgr"),
            ("fish", "complete -c ssh-keymgr"),
        ):
            r = self.run_cli("completion", shell)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(marker, r.stdout)
            if shell == "bash":
                chk = subprocess.run(
                    ["bash", "-n"],
                    input=r.stdout,
                    universal_newlines=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                self.assertEqual(chk.returncode, 0, chk.stderr)

        # 2. Populate inventory with a CA, two reusable keys, and a resource
        self.assertEqual(self.run_cli("ca-init", "corp-ca", "--no-passphrase").returncode, 0)
        self.assertEqual(self.run_cli("key-add", "k-one", "--no-passphrase").returncode, 0)
        self.assertEqual(self.run_cli("key-add", "k-two", "--no-passphrase").returncode, 0)
        self.assertEqual(
            self.run_cli("add", "srv-alpha", "--hostname", "alpha.example", "--key", "k-one").returncode,
            0,
        )

        # Subcommand completion
        c_sub = self.run_cli("_complete", "--cword", "1", "--", "ssh-keymgr", "ca-")
        self.assertEqual(c_sub.returncode, 0, c_sub.stderr)
        self.assertIn("ca-init", c_sub.stdout.splitlines())
        self.assertNotIn("_complete", c_sub.stdout.splitlines())

        # Option value choices (--preset)
        c_pre = self.run_cli("_complete", "--cword", "3", "--", "ssh-keymgr", "add", "--preset", "co")
        self.assertEqual(c_pre.stdout.splitlines(), ["codeberg"])

        # File path sentinel (--auth-key)
        c_file = self.run_cli("_complete", "--cword", "3", "--", "ssh-keymgr", "deploy", "--auth-key", "")
        self.assertEqual(c_file.stdout.splitlines(), ["__FILE__"])

        # Dynamic resource completion for deploy
        c_res = self.run_cli("_complete", "--cword", "2", "--", "ssh-keymgr", "deploy", "srv")
        self.assertEqual(c_res.stdout.splitlines(), ["srv-alpha"])

        # Dynamic attached-only key completion for detach
        c_det = self.run_cli("_complete", "--cword", "3", "--", "ssh-keymgr", "detach", "srv-alpha", "")
        self.assertEqual(c_det.stdout.splitlines(), ["k-one"])

        # Dynamic CA + key/resource completion for cert-sign
        c_ca = self.run_cli("_complete", "--cword", "2", "--", "ssh-keymgr", "cert-sign", "")
        self.assertEqual(c_ca.stdout.splitlines(), ["corp-ca"])
        c_tgt = self.run_cli("_complete", "--cword", "3", "--", "ssh-keymgr", "cert-sign", "corp-ca", "k-")
        self.assertEqual(c_tgt.stdout.splitlines(), ["k-one", "k-two"])

    def test_pkcs11_kryoptic_softtoken_end_to_end(self) -> None:
        kryoptic_so = Path("/usr/lib64/pkcs11/libkryoptic_pkcs11.so")
        if not kryoptic_so.is_file():
            self.skipTest("Kryoptic PKCS#11 module not installed")

        # Initialize an isolated Kryoptic SQLite softtoken in self.tmpdir
        tok_dir = Path(self.tmpdir.name) / "kryoptic"
        tok_dir.mkdir(mode=0o700)
        conf_path = tok_dir / "kryoptic.conf"
        db_path = tok_dir / "token.sql"
        conf_path.write_text(
            f'[[slots]]\nslot = 1\ndbtype = "sqlite"\ndbargs = "{db_path}"\n',
            encoding="utf-8",
        )
        p11_env = dict(os.environ, KRYOPTIC_CONF=str(conf_path))

        subprocess.run(
            [
                "pkcs11-tool", "--module", str(kryoptic_so),
                "--slot", "1", "--init-token", "--label", "testtok", "--so-pin", "12345678",
            ],
            env=p11_env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                "pkcs11-tool", "--module", str(kryoptic_so),
                "--slot", "1", "--login", "--so-pin", "12345678", "--init-pin", "--pin", "123456",
            ],
            env=p11_env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # 1. Generate an Ed25519 keypair on Kryoptic via ssh-keymgr pkcs11-keygen
        r_kg = self.run_cli(
            "pkcs11-keygen", "card-ed",
            "--provider", str(kryoptic_so),
            "--slot", "1",
            "--key-type", "ed25519",
            "--label", "card-ed",
            "--id", "01",
            "--pin", "123456",
            env=p11_env,
        )
        self.assertEqual(r_kg.returncode, 0, r_kg.stderr)
        self.assertIn("Generated and registered PKCS#11 key 'card-ed'", r_kg.stdout)

        # Generate a second key on Kryoptic directly and test pkcs11-list + pkcs11-import
        subprocess.run(
            [
                "pkcs11-tool", "--module", str(kryoptic_so),
                "--slot", "1", "--login", "--pin", "123456",
                "--keypairgen", "--key-type", "EC:edwards25519", "--label", "card-backup", "--id", "02",
            ],
            env=p11_env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        r_list = self.run_cli("pkcs11-list", "--provider", str(kryoptic_so), env=p11_env)
        self.assertEqual(r_list.returncode, 0, r_list.stderr)
        self.assertIn("card-ed", r_list.stdout)
        self.assertIn("card-backup", r_list.stdout)

        r_imp = self.run_cli(
            "pkcs11-import", "card-bak",
            "--provider", str(kryoptic_so),
            "--match", "card-backup",
            env=p11_env,
        )
        self.assertEqual(r_imp.returncode, 0, r_imp.stderr)

        # 2. Attach PKCS#11 key to a resource and check ssh_config & audit
        r_add = self.run_cli(
            "add", "smartcard-srv",
            "--hostname", "sc.example.com",
            "--user", "ops",
            "--key", "card-ed",
            env=p11_env,
        )
        self.assertEqual(r_add.returncode, 0, r_add.stderr)

        inv = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        card_pub_path = inv["keys"]["card-ed"]["active_key"]["pub_path"]
        self.assertEqual(inv["keys"]["card-ed"]["active_key"]["storage"], "pkcs11")

        cfg = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertIn(f"PKCS11Provider {kryoptic_so.resolve()}", cfg)
        self.assertIn(f"IdentityFile {card_pub_path}", cfg)

        # Audit passes cleanly (no false passphrase/0600 warnings for hardware token key)
        r_aud = self.run_cli("audit", "smartcard-srv", env=p11_env)
        self.assertEqual(r_aud.returncode, 0, r_aud.stdout + r_aud.stderr)
        self.assertIn("[OK]    smartcard-srv", r_aud.stdout)

        # 3. Sign the PKCS#11 key with a managed SSH CA
        self.assertEqual(self.run_cli("ca-init", "sc-ca", "--no-passphrase", env=p11_env).returncode, 0)
        r_sign = self.run_cli(
            "cert-sign", "sc-ca", "smartcard-srv",
            "--principals", "ops",
            "--validity", "+48h",
            env=p11_env,
        )
        self.assertEqual(r_sign.returncode, 0, r_sign.stderr)
        cfg_cert = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertIn("CertificateFile ", cfg_cert)

        # 4. Zero-downtime rotation from a software key to a PKCS#11 key
        self.assertEqual(
            self.run_cli("add", "sw-srv", "--hostname", "sw.example.com", "--no-passphrase", env=p11_env).returncode,
            0,
        )
        r_rot = self.run_cli(
            "rotate", "sw-srv",
            "--pkcs11-provider", str(kryoptic_so),
            "--pkcs11-match", "card-backup",
            env=p11_env,
        )
        self.assertEqual(r_rot.returncode, 0, r_rot.stderr)
        cfg_rot = (self.base_dir / "ssh_config").read_text(encoding="utf-8")
        self.assertEqual(cfg_rot.count(f"PKCS11Provider {kryoptic_so.resolve()}"), 2)

        r_fin = self.run_cli("finalize", "sw-srv", env=p11_env)
        self.assertEqual(r_fin.returncode, 0, r_fin.stderr)
        inv_after = json.loads((self.base_dir / "inventory.json").read_text(encoding="utf-8"))
        self.assertEqual(inv_after["keys"]["sw-srv"]["active_key"]["storage"], "pkcs11")

    def test_per_key_forced_command_restrictions(self) -> None:
        self.assertEqual(self.run_cli("key-add", "admin-k", "--no-passphrase").returncode, 0)
        self.assertEqual(self.run_cli("key-add", "backup-k", "--no-passphrase").returncode, 0)
        self.assertEqual(
            self.run_cli(
                "add", "bak-srv",
                "--hostname", "bak.example.com",
                "--user", "ops",
                "--key", "admin-k",
                "--key", "backup-k",
                "--restrict-key", "backup-k",
                "--forced-command", "/usr/local/bin/run-backup --mode \"inc\"",
                "--from-hosts", "10.0.0.0/8",
            ).returncode,
            0,
        )

        # pubkey shows restricted line for backup-k, bare key with --raw, and bare key for admin-k
        pk_bak = self.run_cli("pubkey", "bak-srv", "--key", "backup-k")
        self.assertEqual(pk_bak.returncode, 0, pk_bak.stderr)
        self.assertTrue(
            pk_bak.stdout.startswith(
                'restrict,from="10.0.0.0/8",command="/usr/local/bin/run-backup --mode \\"inc\\"" ssh-ed25519 '
            ),
            pk_bak.stdout,
        )

        pk_raw = self.run_cli("pubkey", "bak-srv", "--key", "backup-k", "--raw")
        self.assertTrue(pk_raw.stdout.startswith("ssh-ed25519 "))

        pk_adm = self.run_cli("pubkey", "bak-srv", "--key", "admin-k")
        self.assertTrue(pk_adm.stdout.startswith("ssh-ed25519 "))

        # deploy sends restricted line for backup-k and unrestricted for admin-k
        sent: List[str] = []

        def fake_run_cmd(cmd, *, capture=True, check=True, input_text=None):
            if input_text:
                sent.append(input_text.strip())
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(ssh_keymgr, "run_cmd", side_effect=fake_run_cmd):
            rc = ssh_keymgr.main(["--base-dir", str(self.base_dir), "deploy", "bak-srv"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(sent), 2)
        self.assertTrue(sent[0].startswith("ssh-ed25519 "))
        self.assertTrue(sent[1].startswith('restrict,from="10.0.0.0/8",command='))

        # cert-sign automatically embeds force-command and source-address into OpenSSH certificate
        self.assertEqual(self.run_cli("ca-init", "bak-ca", "--no-passphrase").returncode, 0)
        r_sign = self.run_cli(
            "cert-sign", "bak-ca", "bak-srv",
            "--key", "backup-k",
            "--principals", "ops",
            "--validity", "+48h",
        )
        self.assertEqual(r_sign.returncode, 0, r_sign.stderr)
        r_show = self.run_cli("cert-show", "bak-srv", "--key", "backup-k")
        self.assertIn("force-command /usr/local/bin/run-backup", r_show.stdout)
        self.assertIn("source-address 10.0.0.0/8", r_show.stdout)

        # Updating with --no-restrict triggers audit warning
        self.assertEqual(
            self.run_cli(
                "update", "bak-srv",
                "--restrict-key", "backup-k",
                "--forced-command", "/usr/local/bin/run-backup",
                "--no-restrict",
            ).returncode,
            0,
        )
        aud = self.run_cli("audit", "bak-srv")
        self.assertEqual(aud.returncode, 1)
        self.assertIn("without 'restrict' or 'no-port-forwarding'", aud.stdout)

    def test_remote_remove_script(self) -> None:
        home = Path(self.tmpdir.name) / "home"
        (home / ".ssh").mkdir(parents=True)
        auth = home / ".ssh" / "authorized_keys"
        keep = ["ssh-ed25519 AAAAkeep1 a", "restrict ssh-ed25519 AAAAkeep2 b"]
        old = [
            "ssh-ed25519 AAAAold c",
            'restrict,from="10.0.0.0/8",command="x y" ssh-ed25519 AAAAold d',
        ]
        auth.write_text("\n".join([keep[0], *old, keep[1]]) + "\n", encoding="utf-8")
        env = dict(os.environ, HOME=str(home))

        def run(line: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                ["sh", "-c", ssh_keymgr.REMOTE_REMOVE_KEY_SCRIPT],
                input=line + "\n", universal_newlines=True, env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )

        # Removes the key whatever options it was deployed with, keeps the others.
        self.assertEqual(run("ssh-ed25519 AAAAold").returncode, 0)
        self.assertEqual(auth.read_text(encoding="utf-8"), "\n".join(keep) + "\n")
        self.assertEqual(stat.S_IMODE(auth.stat().st_mode), 0o600)

        if os.geteuid() != 0:  # root ignores file modes, so awk would not fail
            auth.chmod(0)
            self.assertNotEqual(run("ssh-ed25519 AAAAkeep1").returncode, 0)
            auth.chmod(0o600)
            self.assertEqual(auth.read_text(encoding="utf-8"), "\n".join(keep) + "\n")
            self.assertEqual(sorted(p.name for p in (home / ".ssh").iterdir()), ["authorized_keys"])

        auth.unlink()  # host never received the key: nothing to remove
        self.assertEqual(run("ssh-ed25519 AAAAold").returncode, 0)

    def test_verify_ignores_user_ssh_config(self) -> None:
        self.assertEqual(self.run_cli("add", "vsrv", "--hostname", "v.example", "--no-passphrase",
                                      "--extra-config", "ProxyCommand nc -X 5 p 1080 %h %p").returncode, 0)
        self.assertEqual(self.run_cli("rotate", "vsrv", "--no-passphrase").returncode, 0)
        seen: List[List[str]] = []

        def fake_run_cmd(cmd, *, capture=True, check=True, input_text=None):
            seen.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(ssh_keymgr, "run_cmd", side_effect=fake_run_cmd):
            rc = ssh_keymgr.main(["--base-dir", str(self.base_dir), "verify", "vsrv"])
        self.assertEqual(rc, 0)
        self.assertEqual(seen[0][:3], ["ssh", "-F", "/dev/null"])
        self.assertIn("ProxyCommand nc -X 5 p 1080 %h %p", seen[0])

    def test_rollback_remove_remote_skips_identical_pending_key(self) -> None:
        self.assertEqual(self.run_cli("add", "rsrv", "--hostname", "r.example", "--no-passphrase").returncode, 0)
        inv_path = self.base_dir / "inventory.json"
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
        kobj = inv["keys"]["rsrv"]
        kobj["pending_key"] = dict(kobj["active_key"])
        inv_path.write_text(json.dumps(inv), encoding="utf-8")
        with mock.patch.object(ssh_keymgr, "run_cmd") as run_cmd:
            rc = ssh_keymgr.main(["--base-dir", str(self.base_dir), "rollback", "rsrv", "--remove-remote"])
        self.assertEqual(rc, 0)
        run_cmd.assert_not_called()

    def test_paths_with_spaces_are_quoted_in_ssh_config(self) -> None:
        base = Path(self.tmpdir.name).resolve() / "key mgr"  # macOS tmp is a symlink; the CLI resolves it
        res = subprocess.run(
            [str(SCRIPT_PATH), "--base-dir", str(base), "add", "sp", "--hostname", "h.example", "--no-passphrase"],
            universal_newlines=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        cfg = (base / "ssh_config").read_text(encoding="utf-8")
        self.assertRegex(cfg, r'(?m)^    IdentityFile "' + re.escape(str(base)) + r'/keys/sp_[^"\n]*"$')
        self.assertIn(f'#   Include "{base}/ssh_config"', cfg)


if __name__ == "__main__":
    unittest.main()
