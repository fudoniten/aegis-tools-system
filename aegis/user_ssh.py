"""Per-host SSH login keys for users.

A user listed with ``ssh_key_hosts`` in src/users/<user>.toml gets an
ed25519 keypair of their own on each of those hosts -- typically their
desktops and laptops -- so that "log in from any of my machines" needs no
key to be copied around by hand:

    deploy/hosts/<host>/user-ssh/<user>/id_ed25519.age   private half,
        encrypted to the host and the admin set, like every host secret
    deploy/hosts/<host>/user-ssh/<user>/id_ed25519.pub   public half, plain

The host decrypts the private half to ``/run/aegis/user-ssh/<user>/
id_ed25519`` through an ordinary ``[secrets]`` manifest entry, owned by the
user.  The ``.pub`` files are what the other side reads: a NixOS config can
collect every ``user-ssh/<user>/*.pub`` across deploy/hosts/ at evaluation
time and authorize them for that user fleet-wide.

The private key is normally protected by a passphrase, asked for when a key
is generated.  That matters more here than for any other Aegis secret: every
file Aegis writes is also readable with an admin key, so without a
passphrase an admin key plus this repository would be a login as the user on
every host that trusts these keys.  With one, the ciphertext the admin can
decrypt is still a locked key.  The passphrase cannot be changed in place on
the host (the file is rewritten from the ciphertext at every boot and
deploy); rotate the keys through Aegis instead.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path

from . import crypto, host_secrets, ssh
from .config import SecretsRepo, UserConfig

#: Directory under deploy/hosts/<host>/ holding one subdirectory per user.
DEPLOY_DIR = "user-ssh"

#: File stem of the keypair, which is also its name on the host.
KEY_STEM = "id_ed25519"

#: Prefix of the manifest ``[secrets]`` entries this module owns.
ENTRY_PREFIX = "user-ssh-"

#: Where the private key lands on the host.  Under /run/aegis but outside
#: /run/aegis/users/<user>, which the user-secrets unit owns and rebuilds.
TARGET_ROOT = "/run/aegis/user-ssh"

#: bcrypt rounds for a passphrase-protected key: costs about a second to
#: unlock (once, into ssh-agent) and as much per guess to anyone holding the
#: ciphertext.
KDF_ROUNDS = 100


def entry_name(username: str) -> str:
    return f"{ENTRY_PREFIX}{username}"


def target_path(username: str) -> str:
    return f"{TARGET_ROOT}/{username}/{KEY_STEM}"


def make_entry(username: str) -> host_secrets.SecretEntry:
    """The manifest entry that delivers a user's key on a host.

    Group root rather than the user's primary group, which Aegis does not
    know: ssh only refuses a key that group or others can read, so owner
    plus mode 0400 is what matters.
    """
    return host_secrets.SecretEntry(
        source=f"{DEPLOY_DIR}/{username}/{KEY_STEM}.age",
        target=target_path(username),
        user=username,
        group="root",
        mode="0400",
    )


def key_paths(repo: SecretsRepo, hostname: str, username: str) -> tuple[Path, Path]:
    """(private .age, public .pub) for one user on one host."""
    base = repo.user_ssh_deploy_path(hostname, username)
    return base / f"{KEY_STEM}.age", base / f"{KEY_STEM}.pub"


def key_comment(username: str, hostname: str) -> str:
    return f"{username}@{hostname} (aegis)"


def desired_hosts(repo: SecretsRepo, user_config: UserConfig) -> set[str]:
    """Hosts that should hold a key for this user.

    Only active hosts Aegis can encrypt to: a named host with no master key
    yet is left out until it has one (``aegis check`` says so), and a host
    that is retired or external -- even one named explicitly -- loses its key
    on the next build, since a login key is exactly what should not outlive
    the machine.
    """
    deploying = set(repo.list_deploying_hosts())
    hosts = set()
    for hostname in repo.resolve_host_entries(user_config.ssh_key_hosts):
        if hostname not in deploying:
            continue
        host_config = repo.get_host_config(hostname)
        if host_config is not None and host_config.age_pubkey:
            hosts.add(hostname)
    return hosts


def deployed_users(repo: SecretsRepo, hostname: str) -> list[str]:
    """Users with a key directory under this host's user-ssh/."""
    root = repo.host_deploy_path(hostname) / DEPLOY_DIR
    if not root.is_dir():
        return []
    return sorted(p.name for p in root.iterdir() if p.is_dir())


def reconcile_manifest(
    repo: SecretsRepo,
    hostname: str,
    manifest: host_secrets.HostSecretsManifest,
) -> None:
    """Make the manifest's user-ssh entries match the keys on disk."""
    present = {
        username for username in deployed_users(repo, hostname)
        if key_paths(repo, hostname, username)[0].exists()
    }
    for name in [n for n in manifest.secrets if n.startswith(ENTRY_PREFIX)]:
        if name[len(ENTRY_PREFIX):] not in present:
            del manifest.secrets[name]
    for username in sorted(present):
        manifest.secrets[entry_name(username)] = make_entry(username)


@dataclass
class Plan:
    """What a build would do, as (username, hostname) pairs."""
    generate: list[tuple[str, str]] = field(default_factory=list)
    keep: list[tuple[str, str]] = field(default_factory=list)
    prune: list[tuple[str, str]] = field(default_factory=list)

    def users_to_generate(self) -> list[str]:
        return sorted({u for u, _ in self.generate})


def plan(
    repo: SecretsRepo,
    users: list[str] | None = None,
    hosts: list[str] | None = None,
    rotate: bool = False,
) -> Plan:
    """Work out which keys to generate, keep and remove.

    ``users`` and ``hosts`` narrow the build; ``rotate`` regenerates keys that
    already exist within that scope.  Keys for a user who no longer lists the
    host -- or no longer exists -- are pruned, which is what revokes them: the
    ``.pub`` disappears, and with it the authorization built from it.
    """
    result = Plan()
    all_users = repo.list_users()
    selected_users = users if users is not None else all_users

    for username in selected_users:
        user_config = repo.get_user_config(username)
        if user_config is None:
            continue
        for hostname in sorted(desired_hosts(repo, user_config)):
            if hosts is not None and hostname not in hosts:
                continue
            private, public = key_paths(repo, hostname, username)
            if private.exists() and public.exists() and not rotate:
                result.keep.append((username, hostname))
            else:
                result.generate.append((username, hostname))

    for hostname in repo.list_deployed_hosts():
        if hosts is not None and hostname not in hosts:
            continue
        for username in deployed_users(repo, hostname):
            if users is not None and username not in users:
                continue
            user_config = repo.get_user_config(username)
            if user_config is None or hostname not in desired_hosts(repo, user_config):
                result.prune.append((username, hostname))

    return result


def generate(
    repo: SecretsRepo,
    username: str,
    hostname: str,
    passphrase: str,
    admin_keys: list[str],
) -> ssh.SSHKeypair:
    """Generate, encrypt and write one user's key for one host."""
    host_config = repo.get_host_config(hostname)
    if host_config is None or not host_config.age_pubkey:
        raise ValueError(f"{hostname} has no age public key")

    keypair = ssh.generate_ssh_keypair(
        "ed25519",
        key_comment(username, hostname),
        passphrase=passphrase,
        kdf_rounds=KDF_ROUNDS,
    )
    private, public = key_paths(repo, hostname, username)
    private.parent.mkdir(parents=True, exist_ok=True)
    crypto.encrypt_age(
        keypair.private_key, [host_config.age_pubkey, *admin_keys], private)
    public.write_text(keypair.public_key + "\n")
    return keypair


def prune(repo: SecretsRepo, username: str, hostname: str) -> None:
    """Remove one user's key from one host's deploy output."""
    path = repo.user_ssh_deploy_path(hostname, username)
    if path.exists():
        shutil.rmtree(path)
    root = path.parent
    if root.is_dir() and not any(root.iterdir()):
        root.rmdir()


def sync_manifests(repo: SecretsRepo, hostnames: set[str]) -> None:
    """Rewrite the user-ssh entries of these hosts' manifests from disk."""
    for hostname in sorted(hostnames):
        if not repo.host_deploy_path(hostname).is_dir():
            continue
        manifest = host_secrets.load_host_manifest(repo.deploy_path, hostname)
        reconcile_manifest(repo, hostname, manifest)
        host_secrets.save_host_manifest(repo.deploy_path, manifest)
