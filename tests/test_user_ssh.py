"""`aegis build user-ssh-keys`: per-host SSH login keys for a user."""

import subprocess
import tomllib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aegis import config, crypto, user_ssh
from aegis.cli import app
from tests.conftest import add_host, requires

runner = CliRunner()

pytestmark = requires("age", "age-keygen", "ssh-keygen")

PASSPHRASE = "correct horse battery staple"


def _out(result) -> str:
    return (result.stdout or "") + (getattr(result, "stderr", "") or "")


def _invoke(repo: config.SecretsRepo, *args: str, env=None, input=None):
    return runner.invoke(
        app, [*args, "--secrets-path", str(repo.path)], env=env, input=input)


def _manifest(repo: config.SecretsRepo, host: str) -> dict:
    path = repo.host_deploy_path(host) / "secrets.toml"
    return tomllib.loads(path.read_text()) if path.exists() else {}


@pytest.fixture
def setup(repo: config.SecretsRepo, tmp_path_factory):
    """Three hosts, a user with keys on two of them."""
    hosts = {name: add_host(repo, name) for name in ("crux", "jazz", "forge")}
    result = _invoke(repo, "user", "add", "niten", "--hosts", "*")
    assert result.exit_code == 0, _out(result)
    result = _invoke(repo, "user", "set-ssh-key-hosts", "niten", "crux,jazz")
    assert result.exit_code == 0, _out(result)
    return hosts


def _build(repo, *args, passphrase=PASSPHRASE):
    env = {user_ssh_env(): passphrase} if passphrase is not None else None
    return _invoke(repo, "build", "user-ssh-keys", *args, env=env)


def user_ssh_env() -> str:
    from aegis.cli import USER_SSH_PASSPHRASE_ENV
    return USER_SSH_PASSPHRASE_ENV


def test_config_round_trip(repo, setup):
    user_config = repo.get_user_config("niten")
    assert user_config.ssh_key_hosts == ["crux", "jazz"]
    assert user_ssh.desired_hosts(repo, user_config) == {"crux", "jazz"}


def test_build_writes_keys_the_host_can_use(repo, setup, tmp_path):
    result = _build(repo)
    assert result.exit_code == 0, _out(result)

    for host in ("crux", "jazz"):
        private, public = user_ssh.key_paths(repo, host, "niten")
        assert public.read_text().startswith("ssh-ed25519 ")
        assert f"niten@{host}" in public.read_text()

        # The host decrypts with its own master key...
        key = crypto.decrypt_age(
            private, identity_content=setup[host].private_key)
        key_file = tmp_path / f"{host}.key"
        key_file.write_text(key)
        key_file.chmod(0o600)

        # ...and gets a key that is locked by the passphrase.
        locked = subprocess.run(
            ["ssh-keygen", "-y", "-P", "", "-f", str(key_file)],
            capture_output=True, text=True)
        assert locked.returncode != 0
        unlocked = subprocess.run(
            ["ssh-keygen", "-y", "-P", PASSPHRASE, "-f", str(key_file)],
            capture_output=True, text=True, check=True)
        assert unlocked.stdout.split()[:2] == public.read_text().split()[:2]

        # Host plus the admin set.
        assert crypto.recipients_of(private) == 2

        entry = _manifest(repo, host)["secrets"]["user-ssh-niten"]
        assert entry == {
            "source": "user-ssh/niten/id_ed25519.age",
            "target": "/run/aegis/user-ssh/niten/id_ed25519",
            "user": "niten",
            "group": "root",
            "mode": "0400",
        }

    assert not repo.user_ssh_deploy_path("forge", "niten").exists()
    assert "user-ssh-niten" not in _manifest(repo, "forge").get("secrets", {})


def test_rebuild_keeps_existing_keys(repo, setup):
    assert _build(repo).exit_code == 0
    _, public = user_ssh.key_paths(repo, "crux", "niten")
    before = public.read_text()

    # No passphrase source at all: nothing needs generating, so none is asked.
    result = _build(repo, passphrase=None)
    assert result.exit_code == 0, _out(result)
    assert "up to date" in _out(result)
    assert public.read_text() == before


def test_rotate_replaces_keys(repo, setup):
    assert _build(repo).exit_code == 0
    _, public = user_ssh.key_paths(repo, "crux", "niten")
    before = public.read_text()

    result = _build(repo, "--rotate", "--yes", "--host", "crux")
    assert result.exit_code == 0, _out(result)
    assert public.read_text() != before


def test_no_passphrase_without_terminal_fails(repo, setup):
    result = _build(repo, passphrase=None)
    assert result.exit_code == 1
    assert "no passphrase" in _out(result)
    assert not repo.user_ssh_deploy_path("crux", "niten").exists()


def test_explicit_no_passphrase(repo, setup, tmp_path):
    result = _build(repo, "--no-passphrase", passphrase=None)
    assert result.exit_code == 0, _out(result)
    private, _ = user_ssh.key_paths(repo, "crux", "niten")
    key_file = tmp_path / "k"
    key_file.write_text(crypto.decrypt_age(
        private, identity_content=setup["crux"].private_key))
    key_file.chmod(0o600)
    subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", str(key_file)],
                   check=True, capture_output=True)


def test_full_build_skips_without_passphrase(repo, setup):
    # What `aegis build` (all steps) passes, so an unattended full build
    # carries on rather than failing on this step.
    result = _build(repo, "--skip-if-no-passphrase", passphrase=None)
    assert result.exit_code == 0, _out(result)
    assert "skipped" in _out(result)
    assert not repo.user_ssh_deploy_path("crux", "niten").exists()


def test_dropping_a_host_revokes_its_key(repo, setup):
    assert _build(repo).exit_code == 0
    result = _invoke(repo, "user", "set-ssh-key-hosts", "niten", "crux")
    assert result.exit_code == 0, _out(result)
    assert "Loses: jazz" in _out(result)

    # Before the rebuild, check reports the stray key.
    check = _invoke(repo, "check")
    assert "still has an SSH login key on jazz" in _out(check)

    result = _build(repo, passphrase=None)
    assert result.exit_code == 0, _out(result)
    assert not repo.user_ssh_deploy_path("jazz", "niten").exists()
    assert "user-ssh-niten" not in _manifest(repo, "jazz").get("secrets", {})
    assert user_ssh.key_paths(repo, "crux", "niten")[1].exists()


def test_check_reports_unbuilt_keys(repo, setup):
    check = _invoke(repo, "check")
    assert "no SSH login key built yet on: crux, jazz" in _out(check)


def test_role_entries_resolve(repo, setup):
    result = _invoke(repo, "role", "init", "desktops")
    assert result.exit_code == 0, _out(result)
    for host in ("crux", "forge"):
        result = _invoke(repo, "role", "add-host", "desktops", host)
        assert result.exit_code == 0, _out(result)
    result = _invoke(repo, "user", "set-ssh-key-hosts", "niten", "role:desktops")
    assert result.exit_code == 0, _out(result)
    assert user_ssh.desired_hosts(
        repo, repo.get_user_config("niten")) == {"crux", "forge"}


def test_reencrypt_and_refresh_keep_the_entry(repo, setup):
    assert _build(repo).exit_code == 0
    result = _invoke(repo, "reencrypt", "--yes", "--force", "--host", "crux")
    assert result.exit_code == 0, _out(result)
    assert "user-ssh-niten" in _manifest(repo, "crux")["secrets"]
    private, _ = user_ssh.key_paths(repo, "crux", "niten")
    assert crypto.recipients_of(private) == 2


def test_user_delete_removes_keys_and_entries(repo, setup):
    assert _build(repo).exit_code == 0
    result = _invoke(repo, "user", "delete", "niten", "--yes")
    assert result.exit_code == 0, _out(result)
    for host in ("crux", "jazz"):
        assert not repo.user_ssh_deploy_path(host, "niten").exists()
        assert "user-ssh-niten" not in _manifest(repo, host).get("secrets", {})


def test_retiring_a_host_revokes_its_key(repo, setup):
    assert _build(repo).exit_code == 0
    result = _invoke(repo, "host", "set-status", "jazz", "retired")
    assert result.exit_code == 0, _out(result)

    result = _build(repo, passphrase=None)
    assert result.exit_code == 0, _out(result)
    assert "removed niten's key" in _out(result)
    assert not repo.user_ssh_deploy_path("jazz", "niten").exists()
