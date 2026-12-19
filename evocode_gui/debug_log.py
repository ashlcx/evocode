"""Private, persistent GUI diagnostics with redaction at the file boundary."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import re
import time

_PEM = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?"
    r"-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.DOTALL)
_JSON_SECRET = re.compile(
    r"(['\"](?:d_hex|n_hex|modulus_hex|private_exponent_hex|password|private_key|token)['\"]"
    r"\s*:\s*(['\"]))[^'\"]*\2", re.IGNORECASE)
_LONG_HEX = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64,}(?![0-9A-Fa-f])")
_BYTES = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){16,}")
_VIN = re.compile(r"(?<![A-Z0-9])[A-HJ-NPR-Z0-9]{17}(?![A-Z0-9])")


def default_path() -> Path:
    state = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return state.expanduser() / "evocode" / "evocode-gui.log"


class _PrivateRotatingFileHandler(RotatingFileHandler):
    def _open(self):
        self.baseFilename = str(Path(self.baseFilename).resolve())
        Path(self.baseFilename).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.baseFilename, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        return os.fdopen(fd, "a", encoding=self.encoding, errors=self.errors or "strict")


class DebugLog:
    def __init__(self, path=None):
        self.path = Path(path or default_path()).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass
        handler = _PrivateRotatingFileHandler(
            str(self.path), maxBytes=1_000_000, backupCount=4, encoding="utf-8")
        formatter = logging.Formatter("%(asctime)s.%(msecs)03dZ %(message)s",
                                      datefmt="%Y-%m-%dT%H:%M:%S")
        formatter.converter = time.gmtime
        handler.setFormatter(formatter)
        self._logger = logging.Logger("evocode-gui", level=logging.INFO)
        self._logger.addHandler(handler)
        self._secrets = set()

    def set_secrets(self, *values) -> None:
        self._secrets = {str(value) for value in values if value}

    def redact(self, text: str) -> str:
        text = _PEM.sub("<redacted:private-key>", text)
        text = _JSON_SECRET.sub(r"\1<redacted:secret>\2", text)
        text = _LONG_HEX.sub("<redacted:hex>", text)
        text = _BYTES.sub("<redacted:bytes>", text)
        text = _VIN.sub("<redacted:vin>", text)
        for secret in sorted(self._secrets, key=len, reverse=True):
            text = text.replace(secret, "<redacted:secret>")
        return text

    def write(self, text: str) -> str:
        safe = self.redact(str(text))
        for line in safe.splitlines() or [""]:
            self._logger.info("%s", line)
        return safe

    def close(self) -> None:
        for handler in self._logger.handlers:
            handler.close()
