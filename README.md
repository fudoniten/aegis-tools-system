# Aegis System Administration Tools

Command-line tools for managing Aegis encrypted secrets. Used by system administrators to build and manage secrets for infrastructure hosts.

## Installation

### NixOS (Recommended)

Add to your flake inputs:

```nix
{
  inputs = {
    aegis-tools-system.url = "github:fudoniten/aegis-tools-system";
  };
}
```

Then either:

1. **Add to environment.systemPackages:**
   ```nix
   environment.systemPackages = [ inputs.aegis-tools-system.packages.${system}.default ];
   ```

2. **Use the overlay:**
   ```nix
   nixpkgs.overlays = [ inputs.aegis-tools-system.overlays.default ];
   environment.systemPackages = [ pkgs.aegis ];
   ```

3. **Run directly:**
   ```bash
   nix run github:fudoniten/aegis-tools-system -- --help
   ```

### Development

```bash
git clone https://github.com/fudoniten/aegis-tools-system
cd aegis-tools-system
nix develop
```

## Usage

```bash
aegis --help                # the groups
aegis host --help           # what a group can do
aegis host add --help       # what one command can do
```

Commands are grouped by what they act on. The top level is small on purpose:

| Group | Holds |
|-------|-------|
| `aegis build` | every generator; bare `aegis build` runs all of them |
| `aegis status` / `check` / `verify` / `reencrypt` | inspection and repair |
| `aegis host` / `user` / `role` / `secret` | what the repo declares |
| `aegis ssh` / `nexus` / `dnssec` / `realm` / `admin` | one kind of key material each |

Every pre-grouping command name (`aegis init-host`, `aegis build-keytabs`, …)
still works and prints where it moved to, so existing scripts keep running.
Those aliases go away when beta does.

### Quick Start

A new host, end to end. Nothing is generated for a host until it has a master
key, because there would be no one to encrypt it for:

```bash
aegis host add rama --domain sea.fudo.org      # declare it
aegis host set-key rama --public-key age1...   # so it can decrypt
aegis build                                    # generate what it is missing
aegis check                                    # confirm nothing is adrift
aegis verify rama                              # confirm the host can read it
```

Bringing in material that already exists, instead of generating it:

```bash
aegis ssh import rama --key /secure/rama.ed25519.key
aegis nexus import rama --file /secure/rama.nexus.hmac

# A service secret you were handed: encrypt it, and say where it lands.
aegis secret import grafana-token --host rama \
    --file /secure/grafana.token \
    --target /run/grafana/token --user grafana --mode 0400

# The same, but tied to the SERVICE rather than to rama: encrypted once, to
# the role, so 'aegis role add-host grafana <host>' is all it takes to move
# or extend it later.
aegis secret import grafana-token --role grafana \
    --file /secure/grafana.token \
    --target /run/grafana/token --user grafana --mode 0400

# No file to hand? --stdin prompts without echo (or reads a pipe), and
# --literal takes the value inline like kubectl's --from-literal -- at the
# cost of leaving it in your shell history.
aegis secret import grafana-admin-password --role grafana \
    --stdin --target /run/grafana/admin-password --user grafana
aegis secret import smtp-user --host rama \
    --literal mailer@example.com --target /run/mailer/user

# Several environment variables as one file, for a service's EnvironmentFile=.
# A bare KEY (no '=') is prompted for without echo, so it stays out of history.
aegis secret import myapp-env --role myapp \
    --env LOG_LEVEL=info --env DB_PASSWORD --env API_KEY \
    --target /run/myapp/env --user myapp

# One you want invented rather than handed over.
aegis secret new ingest-token --host rama --host lambda \
    --target /run/aurelius/token --user aurelius

# Following a service to another machine: re-encrypt with the admin key,
# placement and all, then drop the old copy. Promote host secrets into a
# role once, and the next move is just 'aegis role add-host'.
aegis secret move nexus-server-db-passwd --from-host legatus --to-role nexus-server
```

Two rules worth knowing before you need them:

```bash
# Changing WHO can read a secret never regenerates it.
aegis admin add-key --name backup --public-key age1...
aegis reencrypt                     # until this, the new key reads nothing

# Changing WHAT the secret is does, and breaks everything holding the old one.
aegis build ssh-keys --rotate       # new SSH identity; breaks known_hosts
```

### Finding the Secrets Repository

The `aegis` command needs to know where your `aegis-secrets` repository is. It searches in this order:

1. **`--secrets-path` argument** - Explicit path
2. **`AEGIS_SYSTEM` environment variable** - Set this to your secrets repo path
3. **Current directory** - If it looks like a secrets repo
4. **Relative paths** - `./aegis-secrets` or `../aegis-secrets`

If none of these work, you'll see an error with instructions.

### Common Commands

```bash
# Show status of all secrets
aegis status

# Initialize a new host
aegis host add myhost --services=host,ssh

# Import existing secrets
aegis secret import db-password --host lambda \
    --file /secure/db.password --target /run/myservice/db-password
aegis ssh import lambda --key /secure/lambda.ed25519.key --key /secure/lambda.ecdsa.key
aegis nexus import lambda --file /secure/lambda.nexus.hmac
aegis realm import SEA.FUDO.ORG --realm-key /secure/realm.key --principals-dir /secure/principals/ --domain sea.fudo.org

# Add a user with access to specific hosts, and their own secrets repo
aegis user add alice --hosts=host1,host2 --repo-url git@github.com:alice/aegis-secrets-alice.git

# ...or to every host, or to whole sites and domains (see "Choosing hosts")
aegis user add bob --hosts='*'
aegis user add carol --hosts=role:site-seattle,role:domain-fudo.org

# Copy users' encrypted secrets from their repos into src/users/<user>/
aegis user pull

# Build all secrets (SSH keys, Nexus keys, keytabs, user secrets)
aegis build

# Build one kind
aegis build role-keys
aegis build role-secrets
aegis build ssh-keys
aegis build nexus-keys
aegis build keytabs
aegis build user-secrets
aegis build user-ssh-keys

# Report drift between src/ and deploy/ (changes nothing, exits 1 on errors)
aegis check

# Repair recipient drift without touching key material
aegis reencrypt --host myhost

# Rewrite regardless of what a file looks like (after replacing a key)
aegis reencrypt --host myhost --force

# Kerberos realms
aegis realm init EXAMPLE.ORG --domain example.org
aegis realm list
aegis realm show EXAMPLE.ORG
aegis realm add-principal EXAMPLE.ORG postgres/db.example.org --host db
aegis realm rekey-principal EXAMPLE.ORG postgres/db.example.org
aegis realm trust EXAMPLE.ORG OTHER.ORG
aegis realm export EXAMPLE.ORG

# Create a role (e.g., KDC), and give it a secret that follows the service
aegis role init kdc
aegis role add-host kdc kdchost
aegis secret import service-token --role kdc \
    --file /secure/service.token --target /run/kdc/token

# Declare where a decrypted secret belongs
aegis host set-placement myhost keytab --target /etc/krb5.keytab --mode 0600

# List secrets for a host
aegis secret list myhost

# Verify secrets are properly formatted
aegis verify myhost
```

### Environment Variables

| Variable | Description |
|----------|-------------|
| `AEGIS_SYSTEM` | Path to aegis-secrets repository |
| `AEGIS_SCRIPTS` | Path to Kerberos scripts (set automatically by Nix) |
| `AEGIS_ADMIN_KEY` | Path to this machine's admin private key (default `~/.config/aegis/key.txt`) |

## Commands Reference

### Build Commands

| Command | Description |
|---------|-------------|
| `aegis build` | Run every step below, in order (same as `aegis build all`) |
| `aegis build role-keys` | Give each role member its copy of the role key |
| `aegis build role-secrets` | Point each role member's manifest at the role's secrets |
| `aegis build ssh-keys` | Generate SSH host keys |
| `aegis build nexus-keys` | Generate Nexus DDNS authentication keys |
| `aegis build keytabs` | Generate Kerberos keytabs and the KDC principal bundle |
| `aegis build user-secrets` | Re-encrypt pulled user secrets for each host |
| `aegis build bundles` | Package secrets into host bundles |

Generators create only what is missing. `--rotate` (formerly `--force`) on the
SSH and Nexus builders mints **new key material**, breaking `known_hosts`,
SSHFP records and DDNS registrations; it prompts before doing so. To re-encrypt
existing secrets for a changed recipient set, use `aegis reencrypt`.

### Consistency Commands

| Command | Description |
|---------|-------------|
| `aegis check` | Report drift between `src/` and the deploy output; exits 1 on errors |
| `aegis reencrypt` | Re-encrypt **every** secret in the repo for the current recipient set, and refresh manifests from `src/` placement |

`reencrypt` covers the whole repository, not just per-host output: role
private keys, user private keys, realm master keys and every Kerberos
principal are encrypted for the admin set and nobody else, and they are
exactly what a lost admin key makes unrecoverable. Filter with `--host` or
`--category` (`admin-only`, `host`, `role`, `user`, `kdc`, `dnssec`); preview
with `--dry-run`.

#### Replacing a key needs `--force`

By default a file is skipped once it carries the expected *number* of
recipients, so a re-run is cheap and the git diff stays legible. age exposes
only the count, never which keys — so a key that was **added** is detected,
while a key that **replaced** another is not. Changing a host's master key
leaves every one of its files looking correct while the host can no longer
decrypt any of them:

```bash
aegis host set-key myhost --public-key age1...     # the new key
aegis reencrypt --host myhost                      # "already carries the expected recipients"
aegis reencrypt --host myhost --force              # actually rewrites them
```

`--force` rewrites everything the filters select, whatever it currently
carries. Pair it with `--host` to keep the blast radius to the host whose key
changed; without a filter it rewrites the whole repository. It never touches
key material — unlike the builders' `--rotate` (which was itself once called
`--force`), it only changes who can read the secrets that already exist.

`aegis host set-key` points you here when it replaces an existing key.

Files whose intended audience cannot be determined — anything under
`deploy/` that no current policy describes — are reported and left untouched.
age does not expose the recipients of an existing file, so rewriting one means
picking a new set blind, and a wrong guess silently destroys access.

### Admin Key Commands

Every secret is encrypted for the admin set as well as its real audience, so
those keys are the recovery path for the whole system. Keeping a second key
offline turns loss of the everyday key into a non-event.

Adding a key is two steps, and the second one matters:

```bash
aegis admin add-key --name backup --public-key age1...   # register it
aegis reencrypt                                          # make it usable
```

Registering alone changes nothing about existing files — the new key can
decrypt none of them until `reencrypt` has run. `add-key` reports how many
files are still out of its reach.

| Command | Description |
|---------|-------------|
| `aegis admin init` | Generate this machine's admin key if absent, and register it |
| `aegis admin list-keys` | Show the keys this repo encrypts for |
| `aegis admin add-key --name <n>` | Register another admin key |
| `aegis admin remove-key --name <n>` | Unregister a key (refuses to remove the last one) |
| `aegis admin migrate` | Convert a legacy `keys/admin.pub` to `keys/admin/` |

### Realm Commands

| Command | Description |
|---------|-------------|
| `aegis realm init <REALM>` | Create a realm (master key, initial principals, `realm.toml`) |
| `aegis realm import <REALM>` | Import an existing realm and its principals |
| `aegis realm list` | Realms with their domains, trusts and member hosts |
| `aegis realm show <REALM>` | Principals grouped by kind |
| `aegis realm set <REALM>` | Update domains, KDC role, etypes, lifetimes |
| `aegis realm add-principal` | Add a principal (random key or password); does not put it in a keytab |
| `aegis realm remove-principal` | Remove a principal |
| `aegis realm rekey-principal` | Rotate a key, retaining the old one for a grace period |
| `aegis realm trust <A> <B>` | Establish cross-realm trust (bidirectional by default) |
| `aegis realm untrust <A> <B>` | Remove cross-realm trust |
| `aegis realm export <REALM>` | Write the KDC principal bundle |
| `aegis realm delete <REALM>` | Delete a realm, its master key and every principal |

### Rotating a principal

A Kerberos keytab can hold several kvnos for the same principal, so rotation
does not have to be a hard cutover:

```bash
aegis realm rekey-principal REALM host/rama.sea.fudo.org   # rotate, keep the old key
aegis build keytabs --force --realm REALM                  # keytabs carry both kvnos
# ...deploy the affected hosts...
aegis realm rekey-principal REALM host/rama.sea.fudo.org --prune
```

The pre-rotation key is retained under `principals/previous/` and
`aegis build keytabs` appends it to the emitted keytab, so services keep
authenticating with the key they already have until they receive the new one.
`aegis check` reports principals mid-rotation, so an unfinished one does not go
unnoticed — the old key stays valid until you prune it.

A host reaches a realm through the roles already in the repo:

```
host --(domain-<domain> role)--> domain --(realm.toml domains)--> realm
```

so a host gets a keytab once its `domain-*` role lists it *and* some realm
declares that domain. `aegis check` reports either half being missing.

### Keytab Commands

The keytab above is the host's own: it holds `<service>/<fqdn>` for the
services listed in `src/hosts/<host>.toml`, and it is how a machine proves it
is itself. A **named keytab** is the explicit form — an arbitrary principal
list, delivered wherever it is declared to go.

| Command | Description |
|---------|-------------|
| `aegis keytab new <name> --realm <REALM>` | Declare a named keytab |
| `aegis keytab list` | Named keytabs, their delivery and whether they are built |
| `aegis keytab show <name>` | Principals, recipients, built copies |
| `aegis keytab add-principal <name> <principal>` | Add a principal (`--create` to mint it) |
| `aegis keytab remove-principal <name> <principal>` | Drop a principal from the keytab |
| `aegis keytab add-host <name> <host>` | Deliver a per-host copy |
| `aegis keytab remove-host <name> <host>` | Stop delivering to a host |
| `aegis keytab add-role <name> <role>` | Deliver one shared copy through a role |
| `aegis keytab remove-role <name> <role>` | Stop delivering through a role |
| `aegis keytab export <name>` | Decrypt to a file, for a consumer outside Aegis |
| `aegis keytab delete <name>` | Delete the declaration and every built copy |

Declarations live in the realm whose principals they hold, under `[keytabs]` in
`src/kerberos/realms/<REALM>/realm.toml`:

```toml
[keytabs.hermes]
principals = ["hermes/hermes.sea.fudo.org"]
roles = ["hermes"]          # optional: one shared copy, phase 2
hosts = ["nostromo"]        # optional: a per-host copy each, phase 1
note = "Hermes agent"
```

Names are unique across realms, because delivery is by name and a host
manifest has one flat `[keytabs]` table.

#### Three delivery modes

**To a host** (`--host`) — `deploy/hosts/<host>/keytabs/<name>.age`, encrypted
to that host's master key, decrypted in phase 1. Use it when the keytab
belongs to one machine.

**Through a role** (`--role`) — `deploy/roles/<role>/keytabs/<name>.age`, one
ciphertext encrypted to the role key, decrypted in phase 2 by every member.
Use it when the keytab belongs to a *service*: moving that service to another
machine is then `aegis role add-host`, with nothing re-extracted and no
principal rekeyed.

**Export only** (neither) — `deploy/keytabs/<name>.age`, encrypted to the admin
set. Aegis builds and rebuilds it but does not deliver it; `aegis keytab
export` hands it over. This is the mode for a consumer Aegis has no way to
reach — a workload scheduled by Kubernetes, an appliance, a machine someone
else runs:

```bash
aegis keytab new hermes --realm SEA.FUDO.ORG \
    --principal hermes/hermes.sea.fudo.org --create-missing \
    --note "Hermes agent, deployed to k8s as a secret"
aegis build keytabs --realm SEA.FUDO.ORG
aegis keytab export hermes --output /tmp/hermes.keytab
kubectl create secret generic hermes-keytab \
    --from-file=krb5.keytab=/tmp/hermes.keytab
shred -u /tmp/hermes.keytab
```

The export is plaintext key material at mode 0600 — move it and delete it.
Nothing outside Aegis is updated for you, so re-export after a rekey;
`aegis check` warns when an export-only keytab's principals are mid-rotation,
since pruning the old key is what breaks the copy you carried out by hand.

#### A client identity is not a host key

"Give X access to hosts and services" usually means X needs a principal of its
own (`hermes/hermes.sea.fudo.org`) to `kinit -kt` with, plus authorization on
each target — `.k5login`, a service ACL, a GSSAPI name mapping. Putting
`host/rama.sea.fudo.org` in X's keytab instead hands it rama's *server* key,
letting it impersonate rama and decrypt tickets issued to it. Both are
expressible here; they are not the same grant.

#### Placement

Where a named keytab lands follows the same rule as any other secret: on the
recipient, in `src/`.

```bash
aegis host set-placement nostromo keytab:hermes \
    --target /run/hermes/krb5.keytab --user hermes --mode 0400

aegis role set-placement hermes keytab:hermes \
    --target /run/hermes/krb5.keytab --user hermes --mode 0400
```

Role-delivered keytabs take placement from the role, so a host joining later
lands it in the same place without being told.

### Import Commands

Importing brings key material that already exists under Aegis management;
generating it is the `aegis build` family above.

| Command | Description |
|---------|-------------|
| `aegis ssh import <host>` | Import SSH private keys (derives public keys) |
| `aegis nexus import <host>` | Import Nexus DDNS authentication key |
| `aegis dnssec import <domain>` | Import an existing DNSSEC KSK |
| `aegis realm import <REALM>` | Import Kerberos realm with principals |
| `aegis secret import <name>` | Import a generic secret for hosts and/or roles |

### User secrets

Each user keeps their secrets in a repo of their own, which can live anywhere
git can clone from:

1. `aegis user add alice --hosts host1,host2 --repo-url <git url>` generates
   alice's keypair (the private key stays in `keys/users/`, encrypted to the
   admins) and prints her public key.
2. Alice runs `aegis-user init --key=<public key>` in her repo, adds secrets
   with `aegis-user add-env` / `add-file`, and pushes.  From any machine.
3. `aegis user pull alice` clones the repo, checks every file and copies the
   ciphertext into `src/users/alice/`, recording the commit.  It prints what
   was added, changed and removed.  Nothing is copied if any file fails:
   names must be safe (env names must be variable names), no symlinks, under
   `--max-bytes` (1 MiB), and every file must decrypt with alice's key.
4. `aegis build user-secrets` re-encrypts what was pulled to each host's
   master key, under `deploy/hosts/<host>/users/alice/`.
5. Nothing to do in nixos-config: a host decrypts the user secrets that were
   built for it, for every user it has an account for (the default of
   `aegis.secrets.users`).

#### Choosing hosts

`--hosts` (and `aegis user set-hosts <user> <hosts>`, which replaces the list
later) takes a comma-separated mix of:

| Entry | Means |
|-------|-------|
| `lambda` | that host |
| `*` | every active host |
| `role:<role>` | every active member of the role |

Every host is already a member of its `site-<site>` and `domain-<domain>`
role, so those are the host groups: `role:site-seattle` is every host at the
site, `role:domain-fudo.org` every host in the domain.  `*` and roles are
resolved on each `aegis build user-secrets`, so a new host -- or one that
joins the role -- gets the user's secrets on the next build without touching
the user.  Retired and external hosts are never included.  An unknown role is
refused; an unknown hostname is a warning (it may be added later), and
`aegis check` reports both.

Every host a user reaches can decrypt that user's secrets with its master
key, whether or not the user has an account there, so `*` makes the user's
secrets readable to root on every host.  Prefer a site or domain when that
is what is meant.

Pulling is separate from building on purpose: a push to a user's repo reaches
hosts only when an admin pulls it.  Anyone who can push to that repo can set
that user's secrets on every host they reach.  Secret *names* are visible in
the user repo even though values are encrypted.

To try a local checkout before it is pushed:
`aegis user pull alice --source ~/src/aegis-secrets-alice`, or set
`AEGIS_USER_REPO_ALICE` (dashes in a username become underscores).

### User SSH login keys

A user can have an SSH keypair of their own generated on each of their
desktops and laptops, so that logging in from any of them needs no key copied
around by hand:

```bash
aegis user set-ssh-key-hosts niten crux,jazz,system7   # same syntax as --hosts
aegis build user-ssh-keys                              # asks for a passphrase
```

Each host gets `deploy/hosts/<host>/user-ssh/<user>/id_ed25519.age`
(host + admin set, delivered by a `[secrets.user-ssh-<user>]` manifest entry to
`/run/aegis/user-ssh/<user>/id_ed25519`, owned by the user, mode 0400) and
`id_ed25519.pub` in the clear beside it.  Aegis only makes and delivers the
keys: authorizing the `.pub` files is the NixOS config's job, which can read
every `deploy/hosts/*/user-ssh/<user>/*.pub` at evaluation time.

The keys are passphrase-protected unless `--no-passphrase` is given.  That
matters here more than anywhere else: every Aegis file is also readable with
an admin key, so an unlocked login key would make an admin key plus this
repository a login as the user on every host that trusts it.  The passphrase
is asked for only when a key has to be generated (or taken from
`--passphrase-file` / `$AEGIS_USER_SSH_PASSPHRASE`); use the same one for all
of a user's keys.  A full `aegis build` with no terminal and no passphrase
source skips this step rather than failing.  The passphrase cannot be changed
on the host, since the file is rewritten from the ciphertext; use
`aegis build user-ssh-keys --user <u> --rotate` instead.

Removing a host from the list deletes its key on the next build, which
revokes it once the NixOS config is rebuilt.

### Host, User and Secret Commands

| Command | Description |
|---------|-------------|
| `aegis host add <hostname>` | Add a new host to configuration |
| `aegis host set-key <host>` | Set the host's age public key |
| `aegis host set-status <host> <status>` | Record whether Aegis manages the host |
| `aegis host set-placement <host> <kind>` | Declare where a decrypted secret belongs |
| `aegis host list` | Declared hosts, their status, key and deployed file count |
| `aegis host delete <host>` | Delete a host and everything deployed to it |
| `aegis user add <username>` | Add a user and generate their keypair |
| `aegis user set-hosts <username> <hosts>` | Replace the hosts (or `*`, or `role:<role>`) a user reaches |
| `aegis user set-repo <username> <url>` | Set the repo a user's secrets are pulled from |
| `aegis user pull [<username>...]` | Fetch, check and copy users' secrets into `src/users/` |
| `aegis user list` | Users and the hosts they reach |
| `aegis user delete <username>` | Delete a user and every host's copy of their key |
| `aegis secret new <name>` | Generate a random secret for hosts and/or roles |
| `aegis secret add <host> <name> <file>` | Encrypt a file for a host (no placement) |
| `aegis secret list [host]` | List secrets for host(s) |
| `aegis secret move <name>` | Move a secret between hosts and roles, using the admin key |
| `aegis secret delete <name>` | Delete a secret's ciphertext, manifest entries and placement |
| `aegis ssh list [host]` | SSH host keys declared, and which reach sshd |
| `aegis ssh delete <host>` | Delete a host's SSH keys (its identity) |
| `aegis nexus list` | Hosts holding a Nexus HMAC key |
| `aegis nexus delete <host>` | Delete a host's Nexus key |
| `aegis dnssec list` | Domains with a KSK, and who signs with it |
| `aegis dnssec delete <domain>` | Delete a domain's KSK |

`secret new` and `secret import` print the NixOS reference when they finish —
the `manifest.targets` key, the target path and the decrypt unit to order
against — because the `secret-` prefix is the module's, not yours:

```
Reference it in NixOS:
  config.aegis.secrets.manifest.targets."secret-adguard.passwd"
    -> /run/adguard-dns-proxy/admin.passwd

  systemd.services.<yours> = {
    after    = [ "aegis-secret-adguard.passwd.service" ];
    requires = [ "aegis-secret-adguard.passwd.service" ];
  };
```

A `targets` lookup without the prefix misses silently: the service is
configured with nothing while Aegis goes on decrypting the secret perfectly
well. Only `[keytab]` and `[nexus-key]` escape it, having their own manifest
sections rather than living under `[secrets]`.

### Role Commands

| Command | Description |
|---------|-------------|
| `aegis role init <role>` | Create a role keypair with no members |
| `aegis role add-host <role> <host>` | Give a host the role's key and its secrets |
| `aegis role remove-host <role> <host>` | Revoke a host's copy of the role key |
| `aegis role set-placement <role> secret:<name>` | Declare where a role secret belongs |
| `aegis role list` | Roles, their members and the secrets they carry |
| `aegis role delete <role>` | Delete a role, its key and its shared secrets |

#### Deleting

Every category has `list` and `delete` alongside its create verb. Deletion
refuses rather than cascading: it prints what would go, what still points at
the thing, and stops.

```bash
aegis role delete legacy-app --dry-run   # the plan, and nothing else
aegis role delete legacy-app             # refuses if a manifest still uses it
aegis role delete legacy-app --force     # delete anyway, clean up after
```

A secrets repository is a graph — a role is held by hosts, a host holds role
keys, a Nebula network signs for both — so cleaning up every edge
automatically would let one mistyped name remove a great deal, with the blast
radius visible only afterwards. Naming the references instead lets you decide
which end is the mistake.

`aegis host delete` is usually the wrong verb: a machine that is gone should be
`aegis host set-status <host> retired`, which keeps the record of what it held
so you know what to rotate. Deleting removes that record too, and refuses while
the host is active with secrets on it.

Domain membership is role membership: a host in `domain-fudo.org` is a host in
that domain. See [DOMAIN-ROLES.md](DOMAIN-ROLES.md) for the concept and the
on-disk layout.

#### Secrets that belong to a service, not a machine

A secret targeted at a **host** is encrypted to that host's master key and
stored under it. If the service moves, the secret does not follow.

A secret targeted at a **role** is encrypted once, to the role, and stored at
`deploy/roles/<role>/secrets/<name>.age`. Every member host's manifest points
at that one file and decrypts it in phase 2, using the role key it unwrapped
in phase 1. Adding a host to the role is then the whole of "give this host the
secret" — nothing is re-encrypted, and the plaintext is never needed again:

```bash
# Once, when the service is first declared
aegis role init authentik
aegis secret import ldap-bind-password --role authentik \
    --file /secure/authentik-ldap.password \
    --target /run/authentik/ldap-password \
    --user authentik --group authentik

# Whenever the service moves or scales
aegis role add-host authentik newhost      # gains the key AND the secrets
aegis role remove-host authentik oldhost   # loses both

# 'aegis secret new --role' does the same for a freshly generated secret
aegis secret new authentik-session-key --role authentik \
    --target /run/authentik/session-key
```

Revoking is not rotating: a host that has held a role key has seen everything
the role protected. `aegis role remove-host` says so. To actually rotate,
re-import with `--force` and restart whatever holds the old value.

### Nebula devices outside the fleet

A phone, tablet or other machine that Aegis never deploys to joins the mesh
as a host that keeps its own key, and `aegis nebula mobile-config` writes
the whole `config.yml` for it: CA, signed certificate, lighthouses with
their public endpoints, relays and hole punching, matching what nixos-config
gives a fleet host. The Mobile Nebula app (0.11+) imports that file when
creating a site.

```bash
# the host is declared in fudo-entities (kind = "external",
# nebula-network.local-key = true) and fudo-sync has added it
nebula-cert keygen -out-key phone.key -out-pub phone.pub
aegis nebula import-pubkey phone phone.pub
aegis build nebula
aegis nebula mobile-config phone --key phone.key -o phone.yml
# move phone.yml to the device, then delete it and phone.key
```

Without `--key` the file carries no private key, for a device that
generated its own and only handed over the public half. The firewall it
writes answers ping and allows everything outbound; a phone serves nothing.

### Utility Commands

| Command | Description |
|---------|-------------|
| `aegis status` | Show what needs building |
| `aegis verify <host>` | Verify secrets are valid |
| `aegis nexus keygen <file>` | Write a standalone Nexus HMAC key |

## Architecture

This tool manages the `aegis-secrets` repository:

```
aegis-secrets/
├── src/                    # Source of truth: what exists, and where it lands
│   ├── hosts/*.toml        # Host configs, including [placement] metadata
│   ├── users/*.toml        # User configs, incl. repo URL and last pulled commit
│   ├── users/<user>/       # Pulled user ciphertext: env/*.age, files/*.age
│   ├── roles/*.toml        # Role configs
│   └── kerberos/realms/    # Realm data: realm.toml, realm key, principals
├── keys/                   # Encrypted keys
│   ├── admin/*.pub         # Admin recipient set
│   ├── roles/*.age         # Role private keys
│   └── users/*.age         # User private keys
└── deploy/                 # Generated, host-targeted output
    ├── hosts/<host>/       # Per-host secrets + derived secrets.toml
    ├── roles/<role>.pub    # Role public keys
    ├── roles/<role>/secrets/  # Secrets encrypted to the role, one copy each
    ├── roles/<role>/keytabs/  # Named keytabs encrypted to the role
    ├── keytabs/            # Named keytabs aegis builds but does not deploy
    └── kdc/                # Per-realm KDC principal bundles
```

`deploy/` was previously called `build/`; a repo that still has `build/` and no
`deploy/` keeps using it. Note that despite the name, it holds the **only**
copy of SSH host keys, Nexus keys and DNSSEC private keys — deleting it and
rebuilding mints new identities rather than restoring the old ones.

Deployment metadata (target path, owner, mode) lives in `src/hosts/<host>.toml`
under `[placement]`, so `deploy/hosts/<host>/secrets.toml` is a derived
artifact. Change it with `aegis host set-placement`, then `aegis reencrypt`.

A role secret's placement lives in `src/roles/<role>.toml` instead, for the
same reason it is encrypted to the role: there is one destination, and a host
joining the role later has to inherit it without anybody restating it. Change
it with `aegis role set-placement`.

## See Also

- [aegis](../aegis) - NixOS modules for secret decryption
- [aegis-tools-user](../aegis-tools-user) - User CLI for managing personal secrets
- [aegis-secrets](../aegis-secrets) - Example secrets repository
