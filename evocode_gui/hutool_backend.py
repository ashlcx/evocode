"""Optional import of hutool-linux; no payload code or assets are duplicated."""
from __future__ import annotations

import importlib.util


class HuToolUnavailable(RuntimeError):
    pass


def available() -> bool:
    try:
        return importlib.util.find_spec("hutool.builder") is not None
    except ModuleNotFoundError:
        return False


def _modules():
    if not available():
        raise HuToolUnavailable(
            "HU Tool is optional and is not installed. Install it with "
            "`python -m pip install -e ../hutool-linux`, or use evocode's OPT_DEBUG method."
        )
    from hutool import builder, usb
    return builder, usb


def build_ssh_enable():
    """Return HU Tool's verified ``(filename, bytes)`` USB update."""
    builder, _ = _modules()
    return builder.build("evo", "ssh_enable")


def fat_mounts():
    _, usb = _modules()
    return usb.fat_mounts()


def write_ssh_enable(mountpoint: str):
    builder, usb = _modules()
    name, data = builder.build("evo", "ssh_enable")
    return usb.write(data, mountpoint, name)
