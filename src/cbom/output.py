"""Output files: complete or absent, never half written."""
import os
import secrets
import stat
from pathlib import Path


class OutputError(Exception):
    pass


def _is_special(path: Path) -> bool:
    """A device or a pipe (/dev/stdout): written to directly, never replaced or removed."""
    return path.exists() and not path.is_file()


def path_error(name: str, path: Path) -> str | None:
    if not path.parent.is_dir():
        return f"error: {name} directory {path.parent} does not exist or is not a directory"
    if path.is_dir():
        return f"error: {name} {path} is a directory"
    return None


def output_error(path: Path, *inputs: Path) -> str | None:
    """Why `path` cannot receive the result; `inputs` are the files of the command it must not destroy."""
    if (message := path_error("output", path)):
        return message
    if path.resolve() in [p.resolve() for p in inputs]:
        return f"error: output {path} is also an input of the command"
    if not _is_special(path) and not os.access(path.resolve().parent, os.W_OK | os.X_OK):
        return f"error: output directory {path.resolve().parent} is not writable"
    return None


def write_output(path: Path, text: str) -> None:
    """Write beside the destination, then rename: a reader finds the old file or the whole new one."""
    try:
        if _is_special(path):
            path.write_text(text, encoding="utf-8")
        else:
            _replace(path.resolve(), text)  # through a symbolic link, replace the file and not the link
    except OSError as err:
        raise OutputError(f"cannot write {path}: {err}") from err


def _replace(path: Path, text: str) -> None:
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else None
    temporary = path.with_name(f".cbom-{secrets.token_hex(8)}.tmp")
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666 if mode is None else mode)
        with open(descriptor, "w", encoding="utf-8") as file:
            if mode is not None:
                os.fchmod(descriptor, mode)
            file.write(text)
            file.flush()
            os.fsync(descriptor)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def remove_output(path: Path) -> None:
    try:
        if not _is_special(path):
            path.resolve().unlink(missing_ok=True)
    except OSError as err:
        raise OutputError(f"cannot remove {path}: {err}") from err
