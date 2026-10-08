"""Filesystem boundaries for the external single-use continuation protocol."""

import os

import pytest

from scripts.continue_evaluation import admission_lock, copy_private_tree


def test_continuation_lock_excludes_competing_launches(tmp_path):
    tmp_path.chmod(0o700)
    with admission_lock(tmp_path), pytest.raises(BlockingIOError):
        with admission_lock(tmp_path):
            pytest.fail("competing launch acquired the admission lock")
    with admission_lock(tmp_path):
        assert (tmp_path / ".continuation.lock").stat().st_uid == os.getuid()


def test_carried_custody_rejects_symlinks_and_public_files(tmp_path):
    origin = tmp_path / "origin"
    origin.mkdir(mode=0o700)
    outside = tmp_path / "outside"
    outside.write_bytes(b"opaque custody")
    (origin / "link").symlink_to(outside)
    with pytest.raises(ValueError, match="private regular files"):
        copy_private_tree(origin, tmp_path / "copy-link", {}, tmp_path)
    (origin / "link").unlink()
    (origin / "public").write_bytes(b"opaque custody")
    (origin / "public").chmod(0o644)
    with pytest.raises(ValueError, match="private regular files"):
        copy_private_tree(origin, tmp_path / "copy-public", {}, tmp_path)


def test_carried_custody_is_independent_hashed_and_never_overwritten(tmp_path):
    import hashlib

    origin = tmp_path / "origin"
    origin.mkdir(mode=0o700)
    nested = origin / "nested"
    nested.mkdir(mode=0o755)
    nested.chmod(0o755)
    source = nested / "record"
    source.write_bytes(b"retained custody")
    source.chmod(0o600)
    custody = {}
    copy_private_tree(origin, tmp_path / "copy", custody, tmp_path)
    copied = tmp_path / "copy/nested/record"
    assert custody == {"copy/nested/record": hashlib.sha256(source.read_bytes()).hexdigest()}
    assert (tmp_path / "copy/nested").stat().st_mode & 0o777 == 0o700
    assert copied.stat().st_ino != source.stat().st_ino
    assert copied.stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        copy_private_tree(origin, tmp_path / "copy", {}, tmp_path)
