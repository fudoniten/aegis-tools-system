"""Where 'aegis secret import' gets the plaintext from: --file, --literal, --stdin.

What matters is that each source yields exactly the bytes the operator meant,
with no newline invented or dropped along the way, and that giving none or
several is refused before anything is written.
"""

from pathlib import Path

import pytest
import typer
from typer.testing import CliRunner

from aegis import config, crypto
from aegis.cli import app

from .conftest import add_host

runner = CliRunner()


def _out(result):
    return (result.stdout or "") + (getattr(result, "stderr", None) or "")


def _import(repo: config.SecretsRepo, *source: str, input=None):
    return runner.invoke(app, [
        "secret", "import", "tok",
        "--host", "box",
        *source,
        "--target", "/run/svc/tok",
        "--secrets-path", str(repo.path),
    ], input=input)


def _plaintext(repo: config.SecretsRepo, keypair: crypto.AgeKeypair) -> bytes:
    return crypto.decrypt_age_bytes(
        repo.host_deploy_path("box") / "secrets" / "tok.age",
        identity_content=keypair.private_key,
    )


@pytest.fixture
def box(repo: config.SecretsRepo) -> crypto.AgeKeypair:
    keypair = add_host(repo, "box")
    assert keypair is not None
    return keypair


def test_literal_is_stored_exactly_with_no_newline(
    repo: config.SecretsRepo, box: crypto.AgeKeypair,
):
    result = _import(repo, "--literal", "hunter2 with spaces")
    assert result.exit_code == 0, _out(result)
    assert _plaintext(repo, box) == b"hunter2 with spaces"


def test_literal_equals_form(repo: config.SecretsRepo, box: crypto.AgeKeypair):
    result = _import(repo, "--literal=p=ss=word")
    assert result.exit_code == 0, _out(result)
    assert _plaintext(repo, box) == b"p=ss=word"


def test_piped_stdin_is_taken_byte_for_byte(
    repo: config.SecretsRepo, box: crypto.AgeKeypair,
):
    """Same contract as --file: a trailing newline that was piped in stays."""
    result = _import(repo, "--stdin", input="s3cret\n")
    assert result.exit_code == 0, _out(result)
    assert _plaintext(repo, box) == b"s3cret\n"


class _Tty:
    def isatty(self):
        return True


def test_stdin_prompts_without_echo_on_a_terminal(monkeypatch):
    import getpass

    import aegis.cli as cli

    answers = iter(["typed-secret", "typed-secret"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
    monkeypatch.setattr(cli.sys, "stdin", _Tty())

    assert cli._read_secret_from_stdin("tok") == b"typed-secret"


def test_stdin_prompt_mismatch_is_refused(monkeypatch):
    import getpass

    import aegis.cli as cli

    answers = iter(["one", "two"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
    monkeypatch.setattr(cli.sys, "stdin", _Tty())

    with pytest.raises(typer.Exit):
        cli._read_secret_from_stdin("tok")


def test_file_still_works(repo: config.SecretsRepo, box: crypto.AgeKeypair, tmp_path: Path):
    source = tmp_path / "tok.plain"
    source.write_bytes(b"\x00binary\xff")
    result = _import(repo, "--file", str(source))
    assert result.exit_code == 0, _out(result)
    assert _plaintext(repo, box) == b"\x00binary\xff"


@pytest.mark.parametrize("source", [
    [],
    ["--literal", "a", "--stdin"],
    ["--literal", "a", "--file", "/nonexistent"],
])
def test_exactly_one_source_is_required(
    repo: config.SecretsRepo, box: crypto.AgeKeypair, source: list[str],
):
    result = _import(repo, *source, input="x")
    assert result.exit_code == 1
    assert "exactly one of --file, --literal, --stdin or --env" in _out(result)
    assert not (repo.host_deploy_path("box") / "secrets" / "tok.age").exists()


def test_empty_secret_is_refused(repo: config.SecretsRepo, box: crypto.AgeKeypair):
    result = _import(repo, "--literal", "")
    assert result.exit_code == 1
    assert "empty" in _out(result)
    assert not (repo.host_deploy_path("box") / "secrets" / "tok.age").exists()


# --env: several variables as one environment file -------------------------


def test_env_pairs_become_an_environment_file(
    repo: config.SecretsRepo, box: crypto.AgeKeypair,
):
    result = _import(repo, "--env", "A=1", "-e", "B=two words",
                     "--env", "URL=postgres://u:p@h/db?x=1")
    assert result.exit_code == 0, _out(result)
    assert _plaintext(repo, box) == (
        b'A=1\nB="two words"\nURL="postgres://u:p@h/db?x=1"\n')


def test_env_file_reads_back_exactly_in_a_shell(
    repo: config.SecretsRepo, box: crypto.AgeKeypair, tmp_path: Path,
):
    """Awkward values survive the quoting: what sh sees is what was given."""
    import subprocess

    nasty = 'p@ss "w$rd" `x` \\ \'q\' = end '
    result = _import(repo, "--env", f"PW={nasty}", "--env", "EMPTY=")
    assert result.exit_code == 0, _out(result)

    envfile = tmp_path / "env"
    envfile.write_bytes(_plaintext(repo, box))
    out = subprocess.run(
        ["sh", "-c", f'. "{envfile}"; printf "%s|%s" "$PW" "$EMPTY"'],
        capture_output=True, text=True, check=True,
    ).stdout
    assert out == nasty + "|"


def test_env_bare_key_is_prompted_for(monkeypatch):
    import getpass

    import aegis.cli as cli

    answers = iter(["hidden", "hidden"])
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
    monkeypatch.setattr(cli.sys, "stdin", _Tty())

    pairs = cli._parse_env_pairs(["A=1", "SECRET"])
    assert cli._render_env_file(pairs) == b"A=1\nSECRET=hidden\n"


def test_env_bare_key_without_a_terminal_is_refused(
    repo: config.SecretsRepo, box: crypto.AgeKeypair,
):
    result = _import(repo, "--env", "SECRET", input="")
    assert result.exit_code == 1
    assert "--env SECRET=VALUE" in _out(result)


@pytest.mark.parametrize("args, message", [
    (["--env", "1BAD=x"], "not a valid variable name"),
    (["--env", "A=1", "--env", "A=2"], "more than once"),
    (["--env", "A=line1\nline2"], "newline"),
    (["--env", "A=1", "--literal", "x"], "exactly one of"),
])
def test_env_bad_input_is_refused_before_writing(
    repo: config.SecretsRepo, box: crypto.AgeKeypair, args, message,
):
    result = _import(repo, *args)
    assert result.exit_code == 1
    assert message in _out(result)
    assert not (repo.host_deploy_path("box") / "secrets" / "tok.age").exists()


def test_repeated_literal_is_refused_not_truncated(
    repo: config.SecretsRepo, box: crypto.AgeKeypair,
):
    result = _import(repo, "--literal", "A=1", "--literal", "B=2")
    assert result.exit_code == 1
    assert "--env KEY=VALUE" in _out(result)
    assert not (repo.host_deploy_path("box") / "secrets" / "tok.age").exists()
