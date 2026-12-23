"""Output files: complete or absent, never half written."""
import os
import secrets
import stat
from pathlib import Path


_SQLITE_SUFFIXES = ("-journal", "-wal", "-shm")  # files SQLite keeps beside a database


class OutputError(Exception):
    pass


def _descriptor(path: Path) -> Path | None:
    """The /proc/<pid>/fd/<n> that `path` goes through (/dev/stdout, /dev/fd/1), whatever file is behind it."""
    while True:
        path = path.parent.resolve() / path.name
        if path.parts[1:2] == ("proc",) and path.parent.name == "fd":
            return path
        if not path.is_symlink():
            return None
        path = path.parent / path.readlink()


def is_special(path: Path) -> bool:
    """A device, a pipe or an open file (/dev/stdout): written to directly, never replaced, removed or truncated."""
    return path.exists() and (not path.is_file() or _descriptor(path) is not None)


def _write_special(path: Path, text: str) -> None:
    descriptor = _descriptor(path)
    if descriptor is not None and descriptor.parent == Path("/proc/self/fd").resolve():
        # Opening the path again would start from its own position, over what is already there.
        target = os.dup(int(descriptor.name))
    else:
        target = os.open(path, os.O_WRONLY | os.O_APPEND)
    with open(target, "w", encoding="utf-8") as file:
        file.write(text)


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
    if path.resolve() in [Path(f"{p.resolve()}{suffix}") for p in inputs for suffix in _SQLITE_SUFFIXES]:
        return f"error: output {path} is reserved for the database"
    if not is_special(path) and not os.access(path.resolve().parent, os.W_OK | os.X_OK):
        return f"error: output directory {path.resolve().parent} is not writable"
    return None


def write_output(path: Path, text: str) -> None:
    """Write beside the destination, then rename: a reader finds the old file or the whole new one."""
    try:
        if is_special(path):
            _write_special(path, text)
        else:
            _replace(path.resolve(), text)  # through a symbolic link, replace the file and not the link
    except OSError as err:
        raise OutputError(f"cannot write {path}: {err}") from err


def _replace(path: Path, text: str) -> None:
    """A new file is for its owner only; an existing one keeps the permissions it was given."""
    mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else None
    temporary = path.with_name(f".cbom-{secrets.token_hex(8)}.tmp")
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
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
        if not is_special(path):
            path.resolve().unlink(missing_ok=True)
    except OSError as err:
        raise OutputError(f"cannot remove {path}: {err}") from err
