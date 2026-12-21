"""--output /dev/stdout and friends, with the redirections of a real shell."""
import json
import shlex
import subprocess
import sys

import pytest

from helpers.olddb import make_old_database

PATHS = ["/dev/stdout", "/dev/fd/1", "/proc/self/fd/1", "link"]


@pytest.fixture(params=["export", "report"])
def export(tmp_path, request):
    make_old_database(tmp_path / "m.sqlite")
    (tmp_path / "link").symlink_to("/dev/stdout")

    def run(output, redirection):
        main = "import sys; from cbom.cli import main; sys.exit(main())"
        command = shlex.join([sys.executable, "-c", main, request.param, "--db", "m.sqlite", "--output", output])
        return subprocess.run(["sh", "-c", f"{command} {redirection}"], cwd=tmp_path, capture_output=True, text=True)
    run.command = request.param
    return run


def check_document(command, text):
    """Only the document: the summary line went to stderr."""
    if command == "export":
        assert json.loads(text)["bomFormat"] == "CycloneDX"
    else:
        assert text.startswith("<!DOCTYPE html>") and text.endswith("</html>\n")


def check_summary(command, stderr):
    summary = stderr.strip().splitlines()[-1]
    assert summary.startswith("1 observations (" if command == "export" else "0 findings (")


@pytest.mark.parametrize("output", PATHS)
@pytest.mark.parametrize("redirection,kept", [("> out", ""), (">> out", "before\n")])
def test_redirected_file_is_written_in_place(tmp_path, export, output, redirection, kept):
    out = tmp_path / "out"
    out.write_text("before\n")
    inode, names = out.stat().st_ino, sorted(p.name for p in tmp_path.iterdir())
    result = export(output, redirection)
    assert result.returncode == 0
    assert out.stat().st_ino == inode and sorted(p.name for p in tmp_path.iterdir()) == names
    assert out.read_text().startswith(kept)
    check_document(export.command, out.read_text()[len(kept):])
    check_summary(export.command, result.stderr)


@pytest.mark.parametrize("output", PATHS)
def test_pipe_receives_only_the_document(export, output):
    result = export(output, "| cat")
    assert result.returncode == 0
    check_document(export.command, result.stdout)
    check_summary(export.command, result.stderr)


def test_regular_file_keeps_the_summary_on_stdout(tmp_path, export):
    result = export("file", "")
    assert result.returncode == 0
    check_summary(export.command, result.stdout)
    check_document(export.command, (tmp_path / "file").read_text())


def test_redirected_file_is_not_removed_when_a_scan_starts(tmp_path):
    out = tmp_path / "out"
    out.write_text("before\n")
    code = "from pathlib import Path; from cbom.output import remove_output; remove_output(Path('/dev/stdout'))"
    with out.open("a") as file:
        subprocess.run([sys.executable, "-c", code], stdout=file, check=True)
    assert out.read_text() == "before\n"


def test_descriptor_of_another_process_is_appended_to(tmp_path):
    out = tmp_path / "out"
    out.write_text("before\n")
    code = ("import os; from pathlib import Path; from cbom.output import write_output;"
            "write_output(Path(f'/proc/{os.getppid()}/fd/%d'), 'new')")
    with out.open("a") as file:
        subprocess.run([sys.executable, "-c", code % file.fileno()], check=True)
    assert out.read_text() == "before\nnew"
