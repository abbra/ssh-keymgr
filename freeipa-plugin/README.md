# FreeIPA Plugin: `usersshresource`

A FreeIPA server + client plugin that lets each IPA user maintain their own collection of SSH resources and manage zero-downtime public key upgrades directly under their IPA user entry.

## Security Model

- **Public keys only**: Only resource metadata and SSH **public** keys (`active`, `pending`, and retired SHA-256 fingerprints) are stored in LDAP. Private keys stay exclusively on the user's workstation.
- **Per-user subtree & self-service**: Each resource (`ipaUserSshResource`) and reusable key (`ipaUserSshKey`) is stored as a child entry under the owning user (`cn=<name>,uid=<user>,cn=users,cn=accounts,$SUFFIX`) with `ipaSshResourceOwner` / `ipaSshKeyOwner` pinned to the user's DN. 389-ds subtree-scoped macro ACIs (`target="ldap:///cn=*,uid=($$dn),cn=users,cn=accounts,$SUFFIX"`, `userdn="ldap:///uid=($$dn),cn=users,cn=accounts,$SUFFIX"`) allow users to manage only their own collections, while `User Administrators` receive standard managed permissions.
- **SSSD `ipaSshPubKey` integration & isolation**:
  - Resources with `--deploymethod=ipa` (and reusable keys with `--syncipa=true` or attached to an `ipa` resource) automatically sync their active + pending public keys into the user's `ipaSshPubKey` attribute, so **SSSD delivers both keys to all IPA-enrolled SSH servers** during zero-downtime rotation and removes the old key on `finalize`/`rollback`/`del` (without touching unrelated keys in `ipaSshPubKey`).
  - External resources (`--deploymethod=manual` like Codeberg/GitHub, or `--deploymethod=ssh` for non-IPA hosts) are **never** written to `ipaSshPubKey`, preventing external forge keys from granting access to IPA-enrolled hosts.
- **Server-side strength & preset enforcement**: Rejects invalid keys, deprecated DSA (`ssh-dss`), weak RSA (< 3072 bits), profile mismatches, and forge preset incompatibilities (including across all resources referencing a shared key) before writing to LDAP.

## Files

- `schema/90-ipa-sshresource.ldif` — 389-ds schema defining `ipaUserSshResource`, `ipaUserSshKey`, `ipaSshCA`, and their attributes (`ipaSshResourcePreset`, `ipaSshResourceKeyRef`, `ipaSshKeyCert*`, etc.). *(Replace placeholder PEN `99999` with your organization's IANA Private Enterprise Number before production use.)*
- `updates/90-ipa-sshresource.update` — `cn=sshcas,cn=etc,$SUFFIX` container, self-service ACIs on `cn=users,cn=accounts,$SUFFIX`, and indexes on `ipaSshResourceOwner` and `ipaSshKeyOwner`.
- `ipaserver/plugins/usersshresource.py` — Server plugin providing `usersshresource-*`, `usersshkey-*` (including `usersshkey-setcert`), and `sshca-{add,mod,del,show,find,rotate,finalize,rollback,trustedkeys}`.
- `ipaclient/plugins/usersshresource.py` — Client plugin overrides allowing `.pub` / `-cert.pub` file paths or `pkcs11:<label|index>` smartcard selectors (with `--pkcs11provider`) to be passed directly to `--activepubkey`, `--pubkey`, and `--cert`.
- `test_usersshresource.py` — Unit tests.

## Installation (on FreeIPA Servers)

```bash
PY_SITE=$(python3 -c 'import ipaserver, pathlib; print(pathlib.Path(ipaserver.__file__).parent.parent)')

# 1. Install schema and LDAP update file
sudo cp schema/90-ipa-sshresource.ldif /usr/share/ipa/schema.d/
sudo cp updates/90-ipa-sshresource.update /usr/share/ipa/updates/

# 2. Install server and client plugins
sudo cp ipaserver/plugins/usersshresource.py "$PY_SITE/ipaserver/plugins/"
sudo cp ipaclient/plugins/usersshresource.py "$PY_SITE/ipaclient/plugins/"

# 3. Apply schema + ACIs + managed permissions and restart httpd
sudo ipa-ldap-updater \
  --schema-file=/usr/share/ipa/schema.d/90-ipa-sshresource.ldif \
  /usr/share/ipa/updates/90-ipa-sshresource.update
sudo ipa-server-upgrade
sudo systemctl restart httpd
```

On IPA client workstations (optional, enables passing `.pub` file paths directly):

```bash
PY_SITE=$(python3 -c 'import ipaclient, pathlib; print(pathlib.Path(ipaclient.__file__).parent.parent)')
sudo cp ipaclient/plugins/usersshresource.py "$PY_SITE/ipaclient/plugins/"
```

## Usage (Self-Service by Any IPA User)

```bash
kinit alice

# View predefined Git forge presets (codeberg, github, gitlab, bitbucket, sourcehut, forgejo)
ipa usersshresource-presets

# Option A: Create reusable keys and share them across multiple resources
ipa usersshkey-add alice yubikey-main \
  --profile=ed25519-sk \
  --activepubkey=~/.ssh/keymgr/keys/yubikey-main_ed25519-sk_20261203_v1.pub
ipa usersshkey-add alice yubikey-backup \
  --profile=ed25519 \
  --activepubkey=~/.ssh/keymgr/keys/yubikey-backup_ed25519_20261203_v1.pub

ipa usersshresource-add alice codeberg-personal \
  --preset=codeberg \
  --key=yubikey-main --key=yubikey-backup
ipa usersshresource-add alice github-work \
  --preset=github \
  --key=yubikey-main --key=yubikey-backup

# Rotate a shared key once (validated against presets of ALL resources referencing it)
ipa usersshkey-rotate alice yubikey-backup \
  --pubkey=~/.ssh/keymgr/keys/yubikey-backup_ed25519_20261203_v2.pub
ipa usersshkey-finalize alice yubikey-backup

# Option B: Add a resource with a dedicated inline key
ipa usersshresource-add alice git-internal \
  --preset=forgejo \
  --hostname=git.internal.example \
  --activepubkey=~/.ssh/keymgr/keys/git-internal_ed25519_20261203_v1.pub

# Option C: IPA-enrolled hosts (SSSD automatically delivers active + pending keys via ipasshpubkey)
ipa usersshresource-add alice corp-hosts \
  --hostname='*.corp.example' \
  --deploymethod=ipa \
  --profile=ed25519 \
  --activepubkey=~/.ssh/keymgr/keys/corp-hosts_ed25519_20261203_v1.pub

# Rotating a deploymethod=ipa resource automatically publishes BOTH keys to ipasshpubkey
ipa usersshresource-rotate alice corp-hosts \
  --pubkey=~/.ssh/keymgr/keys/corp-hosts_ed25519_20261203_v2.pub
# Finalize removes the old key from ipasshpubkey once SSSD/clients have switched over
ipa usersshresource-finalize alice corp-hosts

# Or mark a reusable key with --syncipa=true so SSSD delivers it across all enrolled hosts
ipa usersshkey-add alice corp-yubikey --profile=ed25519-sk --syncipa=true \
  --activepubkey=~/.ssh/keymgr/keys/corp-yubikey_ed25519-sk_20261203_v1.pub

# Or register a PKCS#11 smartcard/token key (client plugin extracts public key & URI via ssh-keygen -D)
ipa usersshkey-add alice corp-smartcard \
  --storage=pkcs11 \
  --pkcs11provider=/usr/lib64/pkcs11/opensc-pkcs11.so \
  --activepubkey=pkcs11:1 \
  --syncipa=true

# Restrict a specific key on an IPA-enrolled resource to a forced command
# (SSSD delivers `restrict,command="..." <pubkey>` via ipasshpubkey)
ipa usersshresource-add alice backup-hosts \
  --hostname='*.backup.example' \
  --deploymethod=ipa \
  --key=yubikey-main --key=yubikey-backup \
  --keyoption='yubikey-backup:restrict,command="/usr/local/bin/run-backup"'

# List your resources (includes keys UI URL & fingerprints)
ipa usersshresource-find alice

# Start zero-downtime upgrade (dual-key mode: pending + active)
# Server validates key strength AND preset compatibility (e.g., rejects pq-hybrid on Codeberg)
ipa usersshresource-rotate alice codeberg-personal \
  --profile=ed25519-sk \
  --pubkey=~/.ssh/keymgr/keys/codeberg-personal_ed25519-sk_20261203_v2.pub

# Finalize after verifying the new key works (promotes pending -> active, logs retired fingerprint)
ipa usersshresource-finalize alice codeberg-personal

# Or roll back if anything went wrong before finalize
ipa usersshresource-rollback alice codeberg-personal

# Audit all of your resources against strength, preset compatibility, and age policies
ipa usersshresource-audit alice --max-age-days=365 --min-rsa-bits=3072

# Export an OpenSSH client config snippet (includes CertificateFile when certs are attached)
ipa usersshresource-sshconfig alice
```

## SSH CA Management & User Certificates

CA private keys are **never** stored in FreeIPA; FreeIPA stores trusted CA public keys (`ipaSshCA`) and user certificates (`ipaSshKeyCert`) for distribution, dual-CA rollover, and expiration auditing:

```bash
# Register a trusted SSH user CA (Host Administrators)
ipa sshca-add corp-user-ca --catype=user --profile=ed25519 \
  --pubkey=~/.ssh/keymgr/cas/corp-user-ca_ed25519_20261203_v1.pub

# Zero-downtime dual-CA rollover (trustedkeys exports BOTH pending and active CA keys)
ipa sshca-rotate corp-user-ca --pubkey=~/.ssh/keymgr/cas/corp-user-ca_ed25519_20261203_v2.pub
ipa sshca-trustedkeys corp-user-ca
ipa sshca-finalize corp-user-ca

# Attach a signed user certificate to a reusable key (validates wire format & tracks expiration)
ipa usersshkey-setcert alice yubikey-backup \
  --ca=corp-user-ca \
  --cert=~/.ssh/keymgr/keys/yubikey-backup_ed25519_20261203_v1-cert.pub
```

## Running Unit Tests

```bash
python3 -m unittest -v test_usersshresource.py
```
