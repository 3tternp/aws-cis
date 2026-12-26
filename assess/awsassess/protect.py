"""Keeps reports away from other people: owner-only files and an encrypted archive."""

from __future__ import annotations

import os
from pathlib import Path

MIN_PASSWORD = 12


def restrict(paths) -> None:
    for path in paths:
        try:
            os.chmod(path, 0o600)
        except OSError:  # Windows has no such mode; the user profile folder protects the file
            pass


def encrypt(paths, archive: Path, password: str) -> Path:
    """Puts the reports in an AES-256 zip and removes the readable copies."""
    import pyzipper

    if len(password) < MIN_PASSWORD:
        raise ValueError(f"the archive password needs at least {MIN_PASSWORD} characters")
    with pyzipper.AESZipFile(archive, "w", compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.WZ_AES) as bundle:
        bundle.setpassword(password.encode())
        for path in paths:
            bundle.write(path, Path(path).name)
    restrict([archive])
    for path in paths:
        Path(path).unlink()
    return Path(archive)
