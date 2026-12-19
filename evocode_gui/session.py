"""Resumable, non-secret GUI workspace state."""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, List


@dataclass
class Session:
    workspace: str
    remote_nbt: str = "/fs/sda0/opt/car/bin/NBTCarHU"
    known_hosts: str = "~/.ssh/known_hosts"
    btld: str = ""
    cafd: str = ""
    cafd_version: str = ""
    owner_key: str = ""
    l3_key: str = ""
    stock_nbt: str = ""
    patched_nbt: str = ""
    ncd_backup: str = ""
    starter_cfg: str = ""
    carplay_fsc: str = ""
    genuine_fscs: List[str] = field(default_factory=list)
    prepared_fscs: List[str] = field(default_factory=list)
    artifacts: Dict[str, dict] = field(default_factory=dict)

    @property
    def root(self) -> Path:
        return Path(self.workspace).expanduser().resolve()

    @property
    def manifest_path(self) -> Path:
        return self.root / "evocode-gui-session.json"

    @classmethod
    def create(cls, workspace: str) -> "Session":
        session = cls(str(Path(workspace).expanduser().resolve()))
        session.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            session.root.chmod(0o700)
        except OSError:
            pass
        return session

    def record(self, role: str, path: str) -> None:
        p = Path(path).expanduser().resolve()
        data = p.read_bytes()
        self.artifacts[role] = {"path": str(p), "bytes": len(data),
                                "sha256": hashlib.sha256(data).hexdigest()}

    def save(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        data = asdict(self)
        data["version"] = 1
        tmp = self.manifest_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, self.manifest_path)

    @classmethod
    def load(cls, path: str) -> "Session":
        manifest = Path(path).expanduser().resolve()
        doc = json.loads(manifest.read_text(encoding="utf-8"))
        if doc.pop("version", None) != 1:
            raise ValueError("unsupported GUI session manifest version")
        allowed = {field for field in cls.__dataclass_fields__}
        unknown = set(doc) - allowed
        if unknown:
            raise ValueError("unknown session fields: %s" % ", ".join(sorted(unknown)))
        session = cls(**doc)
        expected = session.root
        if expected != manifest.parent:
            # A moved workspace remains usable; artifact paths are validated by their hashes.
            session.workspace = str(manifest.parent)
        return session

    def artifact_problems(self) -> List[str]:
        problems = []
        for role, item in self.artifacts.items():
            path = Path(item["path"])
            if not path.is_file():
                problems.append("%s: missing" % role)
                continue
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != item["sha256"]:
                problems.append("%s: hash changed" % role)
        return problems
