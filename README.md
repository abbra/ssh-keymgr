# `ssh-keymgr` & FreeIPA SSH Resource Plugin

A toolkit for generating, auditing, probing, and **upgrading SSH keys without breaking access** across multiple resources (servers, bastions, and Git forges):

- **`ssh-keymgr`** — Self-contained Python 3 CLI (standard library only) for local private/public key lifecycle management, remote capability probing, and OpenSSH config generation.
- **`freeipa-plugin/`** — FreeIPA server + client plugin (`usersshresource` & `usersshkey`) letting each IPA user maintain their own collection of SSH resources and reusable public keys directly under their IPA user entry. See [freeipa-plugin/README.md](freeipa-plugin/README.md).

## Key Capabilities

- **Dedicated or reusable multi-key management**: Create one key per resource, or maintain named reusable keys (e.g., primary hardware key + backup key) shared across multiple resources — always with `IdentitiesOnly yes` so keys are never leaked or sprayed across unrelated hosts.
- **Current cryptographic recommendations** enforced via named profiles and `audit`:
  - `ed25519` *(default)*: Ed25519 with 100 bcrypt KDF rounds, passphrase-protected, `0600` permissions.
  - `ed25519-sk`: Hardware-backed FIDO2/U2F Ed25519 (`-O verify-required`).
  - `pq-hybrid`: Post-quantum hybrid ML-DSA-44 + Ed25519 (`mldsa44-ed25519`, OpenSSH 10.6+ on both client and server).
  - `rsa-legacy`: 4096-bit RSA fallback only for legacy systems lacking Ed25519.
- **Predefined Git forge presets** (`presets`): Built-in defaults, documented supported profiles, and key-management UI URLs for `codeberg`, `github`, `gitlab`, `bitbucket`, `sourcehut`, and self-hosted `forgejo`.
- **Remote capability probing** (`probe`): Inspects RFC 8308 `server-sig-algs` and negotiated KEX (including post-quantum KEX) without authenticating, with automatic preset fallback for servers that omit `server-sig-algs` (such as Codeberg/Forgejo).
- **Zero-downtime upgrades (dual-key rotation)**:
  1. `rotate` generates a new versioned key and writes **both** keys (`new` first, `old` second as fallback) into the managed SSH config for every resource using that key. Existing access never breaks.
  2. `deploy` (for SSH hosts) appends the new public key to `~/.ssh/authorized_keys` using the existing key, without removing the old key. For Git forges, `pubkey` prints the new key to add in the web UI.
  3. `verify` tests authentication strictly with the new key alone (`-o IdentitiesOnly=yes -i <new_key>`).
  4. `finalize` removes the old key from SSH config (and optionally from remote `authorized_keys` with `--remove-remote-old`) and archives the old key locally (`0400`).
  5. `rollback` cancels a pending rotation at any time before `finalize`.

## Setup

Wire the managed SSH config into `~/.ssh/config` (creates `~/.ssh/config.bak` first and is idempotent):

```bash
./ssh-keymgr install-config
```

Inspect supported profiles on your machine:

```bash
./ssh-keymgr profiles
```

Enable dynamic shell completion (completes subcommands, flags, presets, profiles, and your live resources/keys/CAs):

```bash
# Bash (add to ~/.bashrc or save to ~/.local/share/bash-completion/completions/ssh-keymgr)
eval "$(./ssh-keymgr completion bash)"

# Zsh (add to ~/.zshrc)
eval "$(./ssh-keymgr completion zsh)"

# Fish (add to ~/.config/fish/completions/ssh-keymgr.fish)
./ssh-keymgr completion fish | source
```

## Common Workflows

### 1. Add a new resource (dedicated or reusable keys)

```bash
# Standard SSH host (generates a dedicated key automatically)
./ssh-keymgr add prod-app --hostname app.example.com --user deploy

# Push the newly created key to the host without importing old keys:
#   - using your existing ssh-agent / default keys / GSSAPI:
./ssh-keymgr deploy prod-app --verify
# Push using a specific unmanaged legacy key (prompting for passphrase if needed)
./ssh-keymgr deploy prod-app --auth-key ~/.ssh/id_rsa_old --interactive --verify

# Restrict a specific key on a resource to a single forced command (+ source CIDR)
# Automatically prepends `restrict,from="...",command="..."` on deploy/pubkey and
# embeds `force-command` / `source-address` when signing with `cert-sign`:
./ssh-keymgr update prod-app \
  --restrict-key work-backup \
  --forced-command '/usr/local/bin/run-backup' \
  --from-hosts '10.0.0.0/8'
./ssh-keymgr deploy prod-app --key work-backup --verify

# Create reusable keys (e.g. primary + backup) and reuse them across multiple resources
./ssh-keymgr key-add work-primary --profile ed25519-sk
./ssh-keymgr key-add work-backup --profile ed25519
./ssh-keymgr add github-work --preset github --key work-primary --key work-backup
./ssh-keymgr add codeberg-personal --preset codeberg --key work-primary
./ssh-keymgr attach codeberg-personal work-backup
./ssh-keymgr key-list

# Rotate a shared key once -> dual-key fallback updates ALL resources using it
./ssh-keymgr rotate work-backup
./ssh-keymgr verify github-work --key work-backup
./ssh-keymgr verify codeberg-personal --key work-backup
./ssh-keymgr finalize work-backup

# Detach a key from one resource without affecting others
./ssh-keymgr detach codeberg-personal work-backup

# Self-hosted Forgejo/Gitea instance using the forgejo preset
./ssh-keymgr add git-internal --preset forgejo --hostname git.internal.example

# Post-quantum hybrid host (OpenSSH 10.6+ server)
./ssh-keymgr add pq-host --hostname pq.example.com --user admin --profile pq-hybrid
```

### 2. Adopt and upgrade an existing key without breaking access

```bash
# Bring an existing RSA key under management targeting ed25519
./ssh-keymgr import legacy-db \
  --hostname db.internal \
  --user ops \
  --key-path ~/.ssh/id_rsa \
  --profile ed25519

# Check strength, permissions, age, and policy compliance
./ssh-keymgr audit

# Phase 1: generate new key & enable dual-key fallback
./ssh-keymgr rotate legacy-db

# Phase 1b: install new public key on remote host (or paste `pubkey` in web UI)
./ssh-keymgr deploy legacy-db

# Phase 2: prove the new key works on its own
./ssh-keymgr verify legacy-db

# Phase 3: complete cutover, remove old key remotely, archive old key locally
./ssh-keymgr finalize legacy-db --verify --remove-remote-old
```

If anything goes wrong before `finalize`:

```bash
./ssh-keymgr rollback legacy-db
```

### 3. Detect what a resource supports against your policies (`probe`)

Before adding a host or upgrading an existing key (for example, to `pq-hybrid` or `ed25519`), probe what the remote SSH server actually advertises via RFC 8308 `server-sig-algs` and KEXINIT — without authenticating or triggering failed login attempts:

```bash
# Probe a managed resource
./ssh-keymgr probe prod-app

# Probe all managed resources
./ssh-keymgr probe --all

# Probe an ad-hoc host before adding it (use --accept-new for a first-time host)
./ssh-keymgr probe --hostname codeberg.org --accept-new
./ssh-keymgr probe --preset codeberg --accept-new

# Machine-readable JSON output (exits 1 if target profile is unsupported)
./ssh-keymgr probe prod-app --json
```

`probe` checks each profile (`pq-hybrid`, `ed25519`, `ed25519-sk`, `rsa-legacy`) against both your local OpenSSH client and the remote server, reports whether transport KEX is post-quantum hybrid (e.g., `mlkem768x25519-sha256`), warns if your policy's target profile would break access, and suggests the strongest safe `rotate` command when an upgrade is available. When a forge's SSH server omits RFC 8308 `server-sig-algs` (such as Codeberg/Forgejo's Go SSH server), `probe` automatically falls back to the matching preset's documented capabilities and cites its docs URL.

### 4. SSH Certificate Authorities (CA), short-lived certs & KRL revocation

Manage local user/host SSH CAs with zero-downtime dual-CA rotation, short-lived signed certificates (`CertificateFile` emitted automatically in `ssh_config`), expiration auditing, and Key Revocation Lists (KRL):

```bash
# Create a user CA and a host CA
./ssh-keymgr ca-init corp-user-ca --ca-type user --profile ed25519
./ssh-keymgr ca-init corp-host-ca --ca-type host --profile ed25519

# Export CA public keys for sshd TrustedUserCAKeys or ~/.ssh/known_hosts
./ssh-keymgr ca-pubkey corp-user-ca
./ssh-keymgr ca-pubkey corp-host-ca --known-hosts-pattern '*.corp.internal'

# Sign a managed key with short-lived validity and inspect it
./ssh-keymgr cert-sign corp-user-ca prod-app --principals alice,deploy --validity +8h
./ssh-keymgr cert-show prod-app

# Revoke a compromised certificate/key into a KRL (for sshd RevokedKeys)
./ssh-keymgr cert-revoke corp-user-ca --key prod-app

# Zero-downtime dual-CA rotation (outputs both pending + active CA keys until finalized)
./ssh-keymgr ca-rotate corp-user-ca
./ssh-keymgr ca-pubkey corp-user-ca --all-active
./ssh-keymgr ca-finalize corp-user-ca
```

### 5. PKCS#11 smartcards & hardware tokens

Use hardware smartcards (OpenSC, YubiKey PIV, Nitrokey, HSMs, or Kryoptic softtokens) without ever exporting private keys:

```bash
# List SSH-compatible keys exposed by a PKCS#11 module
./ssh-keymgr pkcs11-list --provider /usr/lib64/pkcs11/opensc-pkcs11.so

# Generate a new Ed25519 keypair directly on the token and register it
./ssh-keymgr pkcs11-keygen card-main \
  --provider /usr/lib64/pkcs11/opensc-pkcs11.so \
  --key-type ed25519

# Or import an existing token key by index or label/fingerprint match
./ssh-keymgr pkcs11-import card-backup \
  --provider /usr/lib64/pkcs11/opensc-pkcs11.so \
  --match "PIV AUTH"

# Attach to a resource (automatically emits PKCS11Provider + IdentityFile <pub>)
./ssh-keymgr add prod-bastion --hostname bastion.example.com --user ops --key card-main

# Or zero-downtime upgrade an existing software key to a PKCS#11 token key
./ssh-keymgr rotate prod-app \
  --pkcs11-provider /usr/lib64/pkcs11/opensc-pkcs11.so \
  --pkcs11-index 1
```

### 6. Update global recommendations

When recommendations evolve (for example, moving your default from `ed25519` to `pq-hybrid` or shortening rotation intervals):

```bash
./ssh-keymgr policy --default-profile pq-hybrid --max-age-days 180 --kdf-rounds 128
./ssh-keymgr audit
```

## Command Reference

| Command | Purpose |
| --- | --- |
| `profiles` | Show cryptographic profiles and local OpenSSH support |
| `presets` | Show predefined Git forge presets (`codeberg`, `github`, `gitlab`, `bitbucket`, `sourcehut`, `forgejo`) |
| `policy` | View or update global default profile, max key age, and KDF rounds |
| `key-add` / `key-import` | Create or import a standalone reusable named key |
| `key-list` | List all reusable keys, rotation state, and which resources use them |
| `key-remove` | Remove a reusable key (archives managed files by default, or `--delete-files`) |
| `pkcs11-list` / `pkcs11-import` / `pkcs11-keygen` | Enumerate, import, or generate keys on PKCS#11 smartcards/tokens |
| `attach` / `detach` | Attach or detach reusable keys on a resource |
| `add` / `import` | Register a resource (dedicated key or reusing `--key`, optional `--preset`) |
| `list` / `update` / `remove` | List, modify properties of, or delete managed resources |
| `audit` | Audit keys for strength, permissions, age, passphrase, and policy/preset compliance |
| `probe` | Detect remote server key/KEX capabilities against local policy (with preset fallback) |
| `rotate` | Phase 1: generate new key version and enable dual-key fallback on all affected resources |
| `deploy` | Install active (bootstrap) or pending (rotation) public key(s) via `--auth-key`, default SSH auth, or active key |
| `verify` | Phase 2: verify authentication strictly with the pending (or active) key |
| `finalize` | Phase 3: promote pending key to active, archive old key, optionally clean remote host |
| `rollback` | Cancel a pending rotation while keeping the existing active key intact |
| `pubkey` | Print the public key for a key or resource |
| `ca-init` / `ca-list` / `ca-pubkey` | Create, list, and export SSH CA public keys (`TrustedUserCAKeys` / `@cert-authority`) |
| `ca-rotate` / `ca-finalize` / `ca-rollback` | Zero-downtime dual-CA key rollover |
| `cert-sign` / `cert-show` / `cert-revoke` | Sign keys into OpenSSH certificates, inspect certs, and maintain KRL revocation lists |
| `install-config` | Idempotently add `Include ~/.ssh/keymgr/ssh_config` to `~/.ssh/config` |
| `completion` | Print dynamic shell completion script for `bash`, `zsh`, or `fish` |

## Storage Layout

By default, everything lives in `~/.ssh/keymgr` (override with `--base-dir` or `SSH_KEYMGR_DIR`):

- `inventory.json` (`0600`) — policy, SSH CAs, reusable keys, and resource metadata
- `ssh_config` (`0600`) — generated OpenSSH `Host` blocks (with `IdentityFile` and `CertificateFile`)
- `keys/` (`0700`) — active and pending versioned keys (`0600` private, `0644` public, `-cert.pub` certs)
- `cas/` (`0700`) — managed SSH CA keys (`0600`) and KRL files (`<ca>.krl`)
- `archive/` (`0700`) — retired keys and CA keys (`0400`)

## FreeIPA Integration

For centralized, replicated, self-service tracking of each user's SSH resources and reusable **public** keys inside FreeIPA (while private keys remain strictly local on the workstation), see [freeipa-plugin/README.md](freeipa-plugin/README.md).

## Running Tests

```bash
python3 -m unittest -v test_ssh_keymgr.py
python3 -m unittest -v freeipa-plugin/test_usersshresource.py
```
