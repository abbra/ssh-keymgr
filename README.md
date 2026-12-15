# `ssh-keymgr` & FreeIPA SSH Resource Plugin

A zero-dependency Python 3 toolkit for generating, auditing, probing, and **upgrading SSH keys without breaking access** across servers, bastions, and Git forges:

- **`ssh-keymgr`** — Local CLI managing private/public keys, PKCS#11 smartcards, local SSH CAs, remote capability probing, and generated OpenSSH `Host` configs.
- **`freeipa-plugin/`** — FreeIPA server + client plugin (`usersshresource`, `usersshkey`, `sshca`) letting each IPA user manage their own collection of SSH resources, reusable public keys, SSSD-synced `ipaSshPubKey` entries, and trusted SSH CAs. See [freeipa-plugin/README.md](freeipa-plugin/README.md).

---

## Why `ssh-keymgr`? (High-Level Advantages)

| Capability | What It Solves for Administrators |
| --- | --- |
| **Zero-downtime dual-key rotation** | Generates a new versioned key and lists `[new, old]` in SSH config (and SSSD `ipaSshPubKey`) until `verify` passes — never locks you out. |
| **Current crypto & post-quantum ready** | Enforces strong profiles (`ed25519`, FIDO2 `ed25519-sk`, OpenSSH 10.6+ `pq-hybrid`, 4096-bit `rsa-legacy`), 100+ bcrypt KDF rounds, `0600` perms, and `IdentitiesOnly yes`. |
| **Pre-flight capability probing** | `probe` inspects remote RFC 8308 `server-sig-algs` and KEX (without authenticating) to prevent rotating to an unsupported algorithm, with built-in forge presets when servers omit `server-sig-algs`. |
| **Dedicated or shared multi-key fleets** | Use one key per host or share primary + backup keys across resources; rotating a shared key updates every referencing resource together. |
| **Smartcards, SSH CAs & forced commands** | Native PKCS#11 (`PKCS11Provider`), short-lived SSH CA certificates + KRL revocation, and per-key `restrict,from="...",command="..."` limits. |
| **FreeIPA & SSSD self-service** | Users manage their own resources and public keys in FreeIPA; `--deploymethod=ipa` auto-syncs to `ipaSshPubKey` for SSSD while keeping external forge keys isolated. |

---

## Quick Navigation ("I want to...")

| Goal | Section |
| --- | --- |
| Install with `pip`, wire `~/.ssh/config`, enable tab completion | [Installation & Quick Start](#installation--quick-start) |
| Choose a cryptographic profile (`ed25519`, `pq-hybrid`, `ed25519-sk`) | [Cryptographic Profiles & Policy](#cryptographic-profiles--policy) |
| Migrate from assorted old keys without importing them | [Bootstrap New Keys onto Existing Hosts](#bootstrap-new-keys-onto-existing-hosts) |
| Adopt an existing weak key and upgrade it with zero downtime | [Zero-Downtime Key Upgrades](#zero-downtime-key-upgrades) |
| Reuse primary/backup keys across GitHub, Codeberg, GitLab, Forgejo | [Reusable Keys & Git Forge Presets](#reusable-keys--git-forge-presets) |
| Check what a remote server supports before adding/rotating | [Probing Remote Servers Against Policy](#probing-remote-servers-against-policy) |
| Restrict a key to a single command and/or source CIDR | [Limiting Commands per Key](#limiting-commands-per-key) |
| Use a PKCS#11 smartcard, YubiKey PIV, or Kryoptic token | [PKCS#11 Smartcards & Hardware Tokens](#pkcs11-smartcards--hardware-tokens) |
| Operate a user/host SSH CA, short-lived certs, and KRLs | [SSH Certificate Authorities (CA) & Revocation](#ssh-certificate-authorities-ca--revocation) |
| Deploy per-user self-service SSH resource management in FreeIPA | [FreeIPA Integration](#freeipa-integration) |
| Look up a subcommand, storage path, or test command | [Command Reference](#command-reference) · [Storage Layout](#storage-layout) · [Running Tests](#running-tests) |

---

## Installation & Quick Start

No third-party Python runtime dependencies are required (Python 3.6+ / RHEL 8+ stdlib + OpenSSH).

```bash
# Install with pip from a local checkout or GitHub
pip install .
# or:
pip install git+https://github.com/abbra/ssh-keymgr.git

# Or run directly from a source checkout without installing:
./ssh-keymgr --help
```

### 1. Wire managed hosts into `~/.ssh/config`

Idempotently prepends `Include ~/.ssh/keymgr/ssh_config` (backing up `~/.ssh/config` to `~/.ssh/config.bak` first):

```bash
ssh-keymgr install-config
```

### 2. Enable dynamic shell completion (optional)

Completes subcommands, flags, presets, profiles, file paths, and your live resources/keys/CAs:

```bash
# Bash (add to ~/.bashrc or ~/.local/share/bash-completion/completions/ssh-keymgr)
eval "$(ssh-keymgr completion bash)"

# Zsh (add to ~/.zshrc)
eval "$(ssh-keymgr completion zsh)"

# Fish (save to ~/.config/fish/completions/ssh-keymgr.fish)
ssh-keymgr completion fish | source
```

---

## Cryptographic Profiles & Policy

Inspect profiles supported by your local OpenSSH binary:

```bash
ssh-keymgr profiles
```

| Profile | OpenSSH Type | When to Use | Notes |
| --- | --- | --- | --- |
| `ed25519` *(default)* | `ed25519` | Universal default for modern hosts & forges | 100 bcrypt KDF rounds, passphrase-prompted, `0600` perms |
| `ed25519-sk` | `ed25519-sk` | Hardware FIDO2/U2F security keys | Uses `-O verify-required` |
| `pq-hybrid` | `mldsa44-ed25519` | Post-quantum hybrid (OpenSSH 10.6+ client & server) | Auto-emits `PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519,ssh-mldsa44-ed25519-cert` |
| `rsa-legacy` | `rsa` (4096-bit) | Legacy hosts lacking Ed25519 | Flagged by `audit` as legacy-only |

Update global recommendations at any time and audit compliance across your fleet:

```bash
ssh-keymgr policy --default-profile pq-hybrid --max-age-days 180 --kdf-rounds 128
ssh-keymgr audit
```

---

## Bootstrap New Keys onto Existing Hosts

*Use this when migrating away from an assorted collection of unmanaged keys without importing the old keys.*

```bash
# 1. Create a resource with a fresh strong key
ssh-keymgr add prod-app --hostname app.example.com --user deploy

# 2a. Push the new key using your existing ssh-agent / default keys / GSSAPI and verify:
ssh-keymgr deploy prod-app --verify

# 2b. Or push using a specific unmanaged legacy key (add --interactive if passphrase-protected):
ssh-keymgr deploy prod-app --auth-key ~/.ssh/id_rsa_old --interactive --verify
```

`deploy` appends the new key idempotently to `~/.ssh/authorized_keys` without touching existing keys. Once verified, you can remove the old unmanaged key from the server on your own schedule.

---

## Zero-Downtime Key Upgrades

*Use this to adopt an existing key or rotate any managed key without breaking active access.*

```bash
# Optional: adopt an existing weak key into management
ssh-keymgr import legacy-db --hostname db.internal --user ops --key-path ~/.ssh/id_rsa --profile ed25519
ssh-keymgr audit

# Phase 1: generate new key & enable dual-key fallback ([new, old] in ssh_config)
ssh-keymgr rotate legacy-db

# Phase 1b: install new public key via old key (for manual web UIs, paste `ssh-keymgr pubkey legacy-db`)
ssh-keymgr deploy legacy-db

# Phase 2: prove the new key authenticates on its own
ssh-keymgr verify legacy-db

# Phase 3: cut over to new key, remove old key remotely, archive old key locally (0400)
ssh-keymgr finalize legacy-db --verify --remove-remote-old
```

Abort safely at any time before `finalize`:

```bash
ssh-keymgr rollback legacy-db
```

---

## Reusable Keys & Git Forge Presets

*Use this to share primary + backup keys across multiple resources and apply built-in defaults for Git forges.*

Built-in presets (`ssh-keymgr presets`): `codeberg`, `github`, `gitlab`, `bitbucket`, `sourcehut`, and self-hosted `forgejo`. Each preset supplies default `hostname`, `user=git`, `deploy-method=manual`, documented supported profiles, and the direct web UI URL for managing SSH keys.

```bash
# Create reusable primary + backup keys
ssh-keymgr key-add work-primary --profile ed25519-sk
ssh-keymgr key-add work-backup --profile ed25519

# Reuse both keys across multiple forges/servers
ssh-keymgr add github-work --preset github --key work-primary --key work-backup
ssh-keymgr add codeberg-personal --preset codeberg --key work-primary
ssh-keymgr attach codeberg-personal work-backup
ssh-keymgr add git-internal --preset forgejo --hostname git.internal.example --key work-primary

# See which resources use each key
ssh-keymgr key-list

# Rotate a shared key once -> dual-key fallback updates ALL resources referencing it
ssh-keymgr rotate work-backup
ssh-keymgr verify github-work --key work-backup
ssh-keymgr verify codeberg-personal --key work-backup
ssh-keymgr finalize work-backup

# Modify properties, detach a key, or remove a resource safely
ssh-keymgr update git-internal --port 2222 --add-extra-config "ForwardAgent no"
ssh-keymgr detach codeberg-personal work-backup
ssh-keymgr remove git-internal --archive-unused-keys
```

---

## Probing Remote Servers Against Policy

*Use this before adding a host or upgrading to `pq-hybrid`/`ed25519` to verify what the remote server actually accepts — without authenticating or triggering failed logins.*

```bash
ssh-keymgr probe prod-app
ssh-keymgr probe --all
ssh-keymgr probe --hostname akamu.dev --user ab --accept-new
ssh-keymgr probe --preset codeberg --accept-new
ssh-keymgr probe prod-app --json
```

- Parses RFC 8308 `server-sig-algs`, remote software banner, and negotiated KEX (flagging post-quantum KEX like `mlkem768x25519-sha256`).
- When an OpenSSH 10.6+ server omits `ssh-mldsa44-ed25519` (e.g. Fedora/RHEL `crypto-policies`), prints the exact first-match-wins drop-in fix (`/etc/ssh/sshd_config.d/00-pq-hybrid.conf`).
- When a Git forge omits `server-sig-algs` (e.g. Codeberg/Forgejo's Go SSH server), falls back to the matching preset's documented capabilities and cites its docs URL.
- Exits `0` if compatible with your policy, `1` if incompatible or unknown.

---

## Limiting Commands per Key

*Use this for least-privilege automation, backup, or CI keys that should only execute a single command or connect from specific CIDRs.*

```bash
# Restrict a specific key on a multi-key resource (adds OpenSSH `restrict` by default)
ssh-keymgr update prod-app \
  --restrict-key work-backup \
  --forced-command '/usr/local/bin/run-backup' \
  --from-hosts '10.0.0.0/8'

# View the ready-to-paste authorized_keys line (or --raw for bare key)
ssh-keymgr pubkey prod-app --key work-backup

# Deploy writes `restrict,from="10.0.0.0/8",command="/usr/local/bin/run-backup" ssh-ed25519 ...`
ssh-keymgr deploy prod-app --key work-backup --verify
```

- Automatically propagates `force-command`, `source-address`, and `clear` when signing the key with `cert-sign`.
- `audit` warns if `--forced-command` is used with `--no-restrict` and without `no-port-forwarding`.

---

## PKCS#11 Smartcards & Hardware Tokens

*Use this for OpenSC, YubiKey PIV, Nitrokey, HSMs, or Kryoptic softtokens where private keys never leave the token.*

```bash
# Enumerate SSH-compatible keys on a PKCS#11 module
ssh-keymgr pkcs11-list --provider /usr/lib64/pkcs11/opensc-pkcs11.so

# Generate a new Ed25519 keypair directly on the token and register it
ssh-keymgr pkcs11-keygen card-main \
  --provider /usr/lib64/pkcs11/opensc-pkcs11.so \
  --key-type ed25519

# Or import an existing token key by 1-based index or label/fingerprint match
ssh-keymgr pkcs11-import card-backup \
  --provider /usr/lib64/pkcs11/opensc-pkcs11.so \
  --match "PIV AUTH"

# Attach to a resource (emits PKCS11Provider + IdentityFile <exported.pub>)
ssh-keymgr add prod-bastion --hostname bastion.example.com --user ops --key card-main

# Or zero-downtime upgrade a software key to a PKCS#11 token key
ssh-keymgr rotate prod-app \
  --pkcs11-provider /usr/lib64/pkcs11/opensc-pkcs11.so \
  --pkcs11-index 1
```

---

## SSH Certificate Authorities (CA) & Revocation

*Use this for short-lived signed certificates (`CertificateFile`), eliminating per-host `authorized_keys` distribution, and zero-downtime CA key rollovers.*

```bash
# Create user and host CAs
ssh-keymgr ca-init corp-user-ca --ca-type user --profile ed25519
ssh-keymgr ca-init corp-host-ca --ca-type host --profile ed25519

# Export CA public keys for sshd TrustedUserCAKeys or ~/.ssh/known_hosts
ssh-keymgr ca-pubkey corp-user-ca
ssh-keymgr ca-pubkey corp-host-ca --known-hosts-pattern '*.corp.internal'

# Sign a managed key (short-lived) and inspect it; ssh_config auto-emits CertificateFile
ssh-keymgr cert-sign corp-user-ca prod-app --principals alice,deploy --validity +8h
ssh-keymgr cert-show prod-app

# Revoke a compromised certificate/key into a KRL (for sshd RevokedKeys)
ssh-keymgr cert-revoke corp-user-ca --key prod-app

# Zero-downtime dual-CA rollover (outputs both pending + active CA public keys until finalized)
ssh-keymgr ca-rotate corp-user-ca
ssh-keymgr ca-pubkey corp-user-ca --all-active
ssh-keymgr ca-finalize corp-user-ca
```

---

## FreeIPA Integration

The `freeipa-plugin/` directory provides a FreeIPA server + client plugin (`usersshresource`, `usersshkey`, `sshca`) with feature parity for enterprise IPA domains:

- **Self-service under IPA users**: Each user maintains their own resources and reusable **public** keys (`cn=<name>,uid=<user>,cn=users,cn=accounts,$SUFFIX`) via 389-ds self-service ACIs. Private keys never leave the workstation.
- **Automatic SSSD `ipaSshPubKey` sync**: Resources with `--deploymethod=ipa` (and keys with `--syncipa=true`) sync active + pending public keys (including `restrict,command="..."` options) to `ipaSshPubKey` so SSSD delivers them to enrolled hosts, while external forge keys (`manual`) remain isolated.
- **Smartcards & SSH CAs**: Client plugin extracts PKCS#11 keys (`pkcs11:<index|label>`), and `sshca-*` manages trusted SSH CA public keys with dual-CA rollover.

The plugin is not part of the `ssh-keymgr` wheel; install it from a source checkout or the sdist (it is installed on IPA servers/clients, not alongside the CLI).

Full server/client installation and CLI guide: [freeipa-plugin/README.md](freeipa-plugin/README.md).

---

## Command Reference

Grouped identically to `ssh-keymgr --help`:

### Setup & Policy
| Command | Purpose |
| --- | --- |
| `install-config` | Idempotently add `Include ~/.ssh/keymgr/ssh_config` to `~/.ssh/config` |
| `completion` | Print dynamic shell completion script (`bash`, `zsh`, or `fish`) |
| `profiles` | Show cryptographic profiles and local OpenSSH capabilities |
| `presets` | Show predefined Git forge presets (`codeberg`, `github`, `gitlab`, `bitbucket`, `sourcehut`, `forgejo`) |
| `policy` | View or update global default profile, max key age, and KDF rounds |

### Reusable Keys
| Command | Purpose |
| --- | --- |
| `key-add` / `key-import` | Create or import a standalone reusable named key |
| `key-list` | List all reusable keys, rotation state, and referencing resources |
| `key-remove` | Remove a reusable key (archives files by default, or `--delete-files`) |
| `pubkey` | Print public key (with `authorized_keys` restrictions on resources, or `--raw`) |

### PKCS#11 Smartcards / Tokens
| Command | Purpose |
| --- | --- |
| `pkcs11-list` | Enumerate SSH-compatible keys exposed by a PKCS#11 module |
| `pkcs11-import` | Import a token public key as a reusable key |
| `pkcs11-keygen` | Generate a new keypair on a PKCS#11 token and register it |

### Resources
| Command | Purpose |
| --- | --- |
| `add` / `import` | Register a resource (dedicated key or `--key`, optional `--preset` and `--forced-command`) |
| `list` | List managed resources, attached keys, and rotation state |
| `update` | Modify properties or command restrictions of an existing resource (`edit`, `mod`) |
| `remove` | Delete a managed resource (`rm`, `delete`), optionally archiving/deleting unused keys |
| `attach` / `detach` | Attach or detach reusable keys on a resource |

### Deployment, Verification & Rotation
| Command | Purpose |
| --- | --- |
| `deploy` | Install active (bootstrap) or pending (rotation) public key(s) via `--auth-key`, default auth, or active key |
| `verify` | Verify authentication strictly with the pending (or active) key |
| `rotate` | Phase 1: generate new key version (or select PKCS#11 key) and enable dual-key fallback |
| `finalize` | Phase 3: promote pending key to active, archive old key, optionally clean remote host |
| `rollback` | Cancel a pending rotation while keeping the existing active key intact |

### Inspection & Auditing
| Command | Purpose |
| --- | --- |
| `probe` | Detect remote server key/KEX capabilities against policy (with preset fallback) |
| `audit` | Audit keys and certs for strength, permissions, age, passphrase, and policy/preset compliance |

### SSH Certificate Authorities (CA) & Certificates
| Command | Purpose |
| --- | --- |
| `ca-init` / `ca-list` / `ca-pubkey` | Create, list, and export SSH CA public keys (`TrustedUserCAKeys` / `@cert-authority`) |
| `ca-rotate` / `ca-finalize` / `ca-rollback` | Zero-downtime dual-CA key rollover |
| `cert-sign` / `cert-show` / `cert-revoke` | Sign keys into OpenSSH certificates, inspect certs, and update KRL revocation lists |

---

## Storage Layout

By default, everything lives in `~/.ssh/keymgr` (override with `--base-dir` or `SSH_KEYMGR_DIR`):

- `inventory.json` (`0600`) — policy, SSH CAs, reusable keys, and resource metadata
- `ssh_config` (`0600`) — generated OpenSSH `Host` blocks (`IdentityFile`, `CertificateFile`, `PKCS11Provider`, `PubkeyAcceptedAlgorithms`)
- `keys/` (`0700`) — active and pending versioned keys (`0600` private, `0644` public, `-cert.pub` certs)
- `cas/` (`0700`) — managed SSH CA keys (`0600`) and KRL files (`<ca>.krl`)
- `archive/` (`0700`) — retired keys and CA keys (`0400`)

## Running Tests

```bash
python3 -m unittest -v test_ssh_keymgr.py
python3 -m unittest -v freeipa-plugin/test_usersshresource.py
```
