from pathlib import Path

import pytest

from blindproof import parse_args, resolve_store_dir


def test_parse_args_watch_with_path():
    args = parse_args(["watch", "/home/alice/novel"])

    assert args.command == "watch"
    assert args.path == "/home/alice/novel"


def test_parse_args_init():
    args = parse_args(["init"])

    assert args.command == "init"


def test_parse_args_restore_with_id():
    args = parse_args(["restore", "42"])

    assert args.command == "restore"
    assert args.snapshot_id == 42
    assert args.output is None


def test_parse_args_restore_with_output():
    args = parse_args(["restore", "42", "-o", "/tmp/out.md"])

    assert args.snapshot_id == 42
    assert args.output == "/tmp/out.md"


def test_parse_args_restore_id_must_be_int():
    with pytest.raises(SystemExit):
        parse_args(["restore", "not-an-int"])


def test_parse_args_missing_command_errors():
    with pytest.raises(SystemExit):
        parse_args([])


def test_parse_args_watch_missing_path_errors():
    with pytest.raises(SystemExit):
        parse_args(["watch"])


def test_store_dir_defaults_to_home_dot_blindproof():
    assert resolve_store_dir(env={}) == Path.home() / ".blindproof"


def test_store_dir_respects_env_override(tmp_path):
    custom = tmp_path / "custom-store"
    assert resolve_store_dir(env={"BLINDPROOF_STORE_DIR": str(custom)}) == custom
