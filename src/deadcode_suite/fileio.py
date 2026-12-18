"""Bounded text reads for project files."""
import io
from pathlib import Path
import tokenize

MAX_FILE_BYTES = 2 * 1024 * 1024


def read_text(path: Path, *, python: bool = False) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError("not a regular non-symlink file")
    with path.open("rb") as file:
        data = file.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("file exceeds 2 MiB limit")
    encoding = tokenize.detect_encoding(io.BytesIO(data).readline)[0] if python else "utf-8"
    return data.decode(encoding)


