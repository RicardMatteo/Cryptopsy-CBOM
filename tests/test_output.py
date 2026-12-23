import os

import pytest

from cbom.output import OutputError, output_error, remove_output, write_output


def test_new_file_is_for_its_owner_only_and_leaves_nothing_else(tmp_path):
    old = os.umask(0o022)
    try:
        write_output(tmp_path / "c.json", "é\n")
    finally:
        os.umask(old)
    assert (tmp_path / "c.json").read_text(encoding="utf-8") == "é\n"
    assert (tmp_path / "c.json").stat().st_mode & 0o777 == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["c.json"]


def test_replaced_file_keeps_its_permissions_and_its_link(tmp_path):
    real, link = tmp_path / "real.json", tmp_path / "link.json"
    real.write_text("old")
    real.chmod(0o644)
    link.symlink_to(real)
    write_output(link, "new")
    assert link.is_symlink() and real.read_text() == "new" and real.stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("error,raised", [(OSError("disk full"), OutputError), (KeyboardInterrupt(), KeyboardInterrupt)])
def test_failed_write_keeps_the_old_file_and_no_temporary_one(tmp_path, monkeypatch, error, raised):
    path = tmp_path / "c.json"
    path.write_text("old")

    def fail(*args):
        raise error
    monkeypatch.setattr("cbom.output.os.replace", fail)
    with pytest.raises(raised):
        write_output(path, "new")
    assert path.read_text() == "old" and [p.name for p in tmp_path.iterdir()] == ["c.json"]


def test_device_is_written_to_and_never_removed():
    from pathlib import Path
    null = Path("/dev/null")
    assert output_error(null) is None
    write_output(null, "x")
    remove_output(null)
    assert null.is_char_device()


def test_unwritable_directory_is_reported(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root can write anywhere")
    tmp_path.chmod(0o500)
    try:
        assert output_error(tmp_path / "c.json") == f"error: output directory {tmp_path} is not writable"
    finally:
        tmp_path.chmod(0o700)
