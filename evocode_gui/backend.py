"""CarPlay owner-anchor operations. Protocol and cryptography stay in evocode."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Optional

from evocode import catalog, consent, fsc as F, fw, root, srec, swdl, workflow
from evocode.hsfz import Hsfz, TGT_HU
from evocode.uds import Uds

from .session import Session

CARPLAY = 0x0143


def _write_new(path: str, data: bytes, *, private: bool = False) -> Path:
    p = Path(path).expanduser().resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600 if private else 0o666)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return p


def _owner_key(path: str) -> dict:
    key = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    n = int(key["n_hex"], 16)
    if int(key.get("e", 3)) != 3 or not 1000 <= n.bit_length() <= 1024 or "d_hex" not in key:
        raise ValueError("owner key must be a private 1024-bit e=3 FSC key")
    return key


def _l3_key(path: str) -> dict:
    if not path:
        raise ValueError("select your recovered L3 key")
    return json.loads(Path(path).expanduser().read_text(encoding="utf-8"))


def _confirm_vin(host: str, target: int, owner_vin: str) -> None:
    if not owner_vin.strip():
        raise consent.ConsentError("enter the owner VIN independently before any write")
    with Hsfz(host) as h:
        try:
            consent.assert_owned(Uds(h, target).read_vin(), owner_vin)
        except consent.ConsentError:
            raise consent.ConsentError(
                "connected VIN does not match the independently entered owner VIN; write refused"
            ) from None


class Backend:
    def __init__(self, session: Session, log=print):
        self.session = session
        self.log = log

    def save(self) -> None:
        self.session.save()

    def _check_files(self, paths) -> None:
        recorded = {item["path"]: item for item in self.session.artifacts.values()}
        for value in paths:
            if not value:
                raise ValueError("a required workflow artifact has not been selected")
            path = Path(value).expanduser().resolve()
            if not path.is_file():
                raise ValueError("required artifact is missing: %s" % path.name)
            expected = recorded.get(str(path))
            if expected and hashlib.sha256(path.read_bytes()).hexdigest() != expected["sha256"]:
                raise ValueError("recorded artifact hash changed: %s; refusing to use it" % path.name)

    def identify(self, host: str, target: int = TGT_HU) -> dict:
        with Hsfz(host) as h:
            u = Uds(h, target)
            vin = u.read_vin()
            svk = u.read_svk()
        btld = svk.btld
        cafds = svk.cafds
        self.session.btld = btld.id_hex if btld else ""
        self.session.cafd = cafds[0].id_hex if cafds else ""
        self.session.cafd_version = cafds[0].version if cafds else ""
        self.save()
        return {"vin": vin, "btld": str(btld) if btld else "not reported",
                "cafds": [str(c) for c in cafds]}

    def read_carplay(self, host: str, target: int = TGT_HU, upgrade_index: int = 1,
                     save_inventory: bool = True):
        with Hsfz(host) as h:
            batch = workflow.read_fscs(Uds(h, target), [(CARPLAY, upgrade_index)])
        result = batch.results[0]
        if batch.cleanup_error:
            raise RuntimeError(batch.cleanup_error)
        if save_inventory and result.state == "present" and len(result.token) == F.BODY_LEN + F.SIG_LEN:
            path = self.session.root / "inventory" / ("fsc_%04X_%04X.fsc" % (CARPLAY, upgrade_index))
            if path.exists():
                if path.read_bytes() != result.token:
                    raise ValueError("inventory already contains a different CarPlay FSC")
            else:
                _write_new(str(path), result.token)
            if str(path) not in self.session.genuine_fscs:
                self.session.genuine_fscs.append(str(path))
            self.session.record("genuine_%04X_%04X" % (CARPLAY, upgrade_index), str(path))
            self.save()
        return result, batch.warnings

    def backup_coding(self, host: str, output: str, target: int = TGT_HU) -> Path:
        with Hsfz(host) as h:
            mem, meta, _vin = workflow.read_coding(Uds(h, target))
        path = Path(output).expanduser().resolve()
        with path.open("x", encoding="utf-8") as f:
            f.write(srec.emit(mem, meta))
        self.session.ncd_backup = str(path)
        self.session.record("coding_backup", str(path))
        self.save()
        return path

    def check_ssh(self, host: str):
        return root.check_ports(host)

    def read_opt_debug(self, host: str, password: str = "", key_file: str = "",
                       modern: bool = False) -> str:
        conn = self._ssh_kwargs(password, key_file, modern)
        try:
            data = fw.pull(host, root.STARTER_PATH, **conn)
        except (FileNotFoundError, IOError):
            data = fw.pull(host, root.STARTER_PATH + ".orig", **conn)
        state = root.is_enabled(data.decode("latin-1"))
        return {True: "OPT_DEBUG=RUN", False: "OPT_DEBUG=STOP", None: "OPT_DEBUG not found"}.get(state)

    def _ssh_kwargs(self, password: str, key_file: str, modern: bool) -> dict:
        known_hosts = str(Path(self.session.known_hosts).expanduser()) if self.session.known_hosts else None
        return {"user": "root", "password": password or None,
                "key_filename": key_file or None, "port": 22, "modern": modern,
                "known_hosts": known_hosts}

    def pull_nbt(self, host: str, output: str, password: str = "", key_file: str = "",
                 modern: bool = False) -> Path:
        data = fw.pull(host, self.session.remote_nbt,
                       **self._ssh_kwargs(password, key_file, modern))
        path = _write_new(output, data)
        self.session.stock_nbt = str(path)
        self.session.record("stock_nbtcarhu", str(path))
        self.save()
        return path

    def generate_owner_key(self, output: str) -> dict:
        key = F.keygen(1024)
        path = _write_new(output, (json.dumps(key, indent=2) + "\n").encode(), private=True)
        self.session.owner_key = str(path)
        self.session.record("owner_private_key", str(path))
        self.save()
        return {"path": str(path), "fingerprint": F.fingerprint(int(key["n_hex"], 16))}

    def import_fscs(self, paths) -> None:
        for item in paths:
            path = Path(item).expanduser().resolve()
            if len(path.read_bytes()) != F.BODY_LEN + F.SIG_LEN:
                raise ValueError("%s is not a 188-byte FSC" % path.name)
            if str(path) not in self.session.genuine_fscs:
                self.session.genuine_fscs.append(str(path))
        self.save()

    def patch_anchor(self, output: str) -> dict:
        if not self.session.stock_nbt or not self.session.owner_key:
            raise ValueError("select the original NBTCarHU and generate/select an owner key first")
        self._check_files([self.session.stock_nbt, self.session.owner_key, *self.session.genuine_fscs])
        source = Path(self.session.stock_nbt).read_bytes()
        key = _owner_key(self.session.owner_key)
        new_n = int(key["n_hex"], 16)
        tokens = [Path(p).read_bytes() for p in self.session.genuine_fscs]
        if tokens:
            identified = F.identify_anchor(source, tokens)
            if identified is None:
                raise ValueError("no embedded anchor verifies every imported genuine FSC; not patching")
            offset, old_n, endian = identified
            if endian != "little":
                raise ValueError("big-endian anchors are not supported by the safe patcher")
            kind = "verified by imported genuine FSCs"
        else:
            anchors = F.find_anchors(source)
            if len(anchors) != 1:
                raise ValueError("anchor is unresolved: found %d candidates; import genuine FSCs "
                                 "from this unit instead of guessing an offset" % len(anchors))
            offset, old_n, kind = anchors[0]
            kind += " (sole candidate; no genuine FSC available)"
        patched = F.patch_blobb(source, offset, new_n)
        if len(patched) != len(source) or patched[:offset] != source[:offset] \
                or patched[offset + F.SIG_LEN:] != source[offset + F.SIG_LEN:] \
                or patched[offset:offset + F.SIG_LEN] != F.blobB_le(new_n):
            raise RuntimeError("internal patch check failed; output was not written")
        path = _write_new(output, patched)
        self.session.patched_nbt = str(path)
        self.session.record("patched_nbtcarhu", str(path))
        self.session.record("stock_nbtcarhu", self.session.stock_nbt)
        self.save()
        changed = sum(a != b for a, b in zip(source, patched))
        return {"path": str(path), "offset": offset, "kind": kind,
                "old_fingerprint": F.fingerprint(old_n), "new_fingerprint": F.fingerprint(new_n),
                "changed_bytes": changed}

    def resign_inventory(self, output_dir: str):
        if not self.session.genuine_fscs:
            raise ValueError("import genuine FSCs before re-signing")
        self._check_files([self.session.owner_key, *self.session.genuine_fscs])
        key = _owner_key(self.session.owner_key)
        n, d = int(key["n_hex"], 16), int(key["d_hex"], 16)
        out = Path(output_dir).expanduser().resolve()
        paths = []
        for index, source in enumerate(self.session.genuine_fscs):
            token = F.resign_body(Path(source).read_bytes()[:F.BODY_LEN], n, d)
            ok, detail = F.verify(token, n)
            if not ok:
                raise RuntimeError("re-signed FSC failed owner verification: %s" % detail)
            parsed = F.parse(token)
            name = "owner_%s_%04X.fsc" % (parsed["appno"][2:], parsed["upgrade_index"])
            path = _write_new(str(out / name), token)
            paths.append(str(path))
            self.session.record("prepared_%d" % index, str(path))
        self.session.prepared_fscs = paths
        self.save()
        return paths

    def mint_carplay(self, output: str, upgrade_index: int = 1, vin: str = "") -> Path:
        self._check_files([self.session.owner_key])
        key = _owner_key(self.session.owner_key)
        n, d = int(key["n_hex"], 16), int(key["d_hex"], 16)
        token = F.mint(n, d, CARPLAY, upgrade_idx=upgrade_index, vin=vin or None)
        ok, detail = F.verify(token, n)
        if not ok:
            raise RuntimeError("minted CarPlay FSC failed owner verification: %s" % detail)
        path = _write_new(output, token)
        self.session.carplay_fsc = str(path)
        self.session.record("carplay_fsc", str(path))
        self.save()
        return path

    def inspect_coding_gate(self, ncd_path: str, catalog_path: str) -> dict:
        if not self.session.cafd or not self.session.cafd_version:
            raise ValueError("identify the unit first so the CAFD catalog can be matched")
        self._check_files([ncd_path, catalog_path])
        doc = json.loads(Path(catalog_path).read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or doc.get("cafd", "").upper() != self.session.cafd.upper() \
                or doc.get("version") != self.session.cafd_version:
            raise ValueError("catalog must exactly match the identified CAFD id and version")
        mem, _ = srec.parse(Path(ncd_path).read_text(encoding="utf-8"))
        found = [(p, raw, label) for p, raw, label in catalog.decode(mem, catalog.load(catalog_path))
                 if p.token == "CARPLAY_SWT"]
        if len(found) != 1:
            raise ValueError("matching catalog has no unique CARPLAY_SWT coordinate")
        param, raw, label = found[0]
        return {"raw": raw, "label": label or "unknown", "datagroup": param.dg,
                "byte": param.byte, "mask": param.mask}

    def install_nbt(self, host: str, diag_host: str, owner_vin: str, *, commit: bool,
                    password: str = "", key_file: str = "", modern: bool = False,
                    restart: Optional[str] = None, target: int = TGT_HU):
        if not self.session.patched_nbt or not self.session.stock_nbt:
            raise ValueError("both original and patched NBTCarHU artifacts are required")
        self._check_files([self.session.stock_nbt, self.session.patched_nbt])
        data = Path(self.session.patched_nbt).read_bytes()
        steps = fw.plan(self.session.remote_nbt, "/fs/sda0", self.session.remote_nbt + ".new",
                        len(data), backup=True, mode="755", restart=restart)
        if not commit:
            return steps
        _confirm_vin(diag_host, target, owner_vin)
        return fw.install(host, data, self.session.remote_nbt, mount="/fs/sda0", backup=True,
                          mode="755", restart=restart,
                          **self._ssh_kwargs(password, key_file, modern))

    def apply_carplay(self, host: str, owner_vin: str, *, commit: bool,
                      anchor_installed: bool = False, preserve_confirmed: bool = False,
                      target: int = TGT_HU):
        paths = list(self.session.prepared_fscs)
        if self.session.carplay_fsc:
            paths.append(self.session.carplay_fsc)
        self._check_files([self.session.owner_key, *paths])
        tokens = [Path(p).read_bytes() for p in paths]
        n = int(_owner_key(self.session.owner_key)["n_hex"], 16)
        records = workflow.validate_tokens(tokens, n)
        if not any(app == CARPLAY for app, _index, _token in records):
            raise ValueError("the apply set does not contain a CarPlay 0x0143 FSC")
        if not commit:
            return {"dry_run": True,
                    "requests": [{"appno": app, "upgrade_index": index, "swid": F.swid_of(token).hex()}
                                 for app, index, token in records]}
        if not anchor_installed or not preserve_confirmed:
            raise ValueError("confirm the owner anchor is installed and every wanted old FSC is preserved")
        self._check_files([self.session.l3_key])
        key = _l3_key(self.session.l3_key)
        with Hsfz(host) as h:
            u = Uds(h, target)
            stored = workflow.store_fscs(u, tokens, key, expected_vin=owner_vin, owner_n=n)
            try:
                batch = workflow.read_fscs(u, [(r.appno, r.upgrade_index) for r in stored])
            finally:
                u.reset(0x01)
        reads = {(r.appno, r.upgrade_index): r for r in batch.results}
        results = []
        for store, token in zip(stored, tokens):
            read = reads.get((store.appno, store.upgrade_index))
            signature_ok = read is not None and read.token is not None and F.verify(read.token, n)[0]
            results.append({"appno": store.appno, "upgrade_index": store.upgrade_index,
                            "stored": store.stored, "store_error": store.error,
                            "read_state": read.state if read else "unknown",
                            "read_error": read.detail if read and read.state == "unknown" else None,
                            "byte_identical": bool(read and read.token == token),
                            "signature_valid": bool(signature_ok)})
        ok = (not batch.cleanup_error and all(r["stored"] and r["byte_identical"]
                                             and r["signature_valid"] for r in results))
        return {"dry_run": False, "ok": ok, "results": results, "warnings": batch.warnings,
                "cleanup_error": batch.cleanup_error}

    def verify_carplay(self, host: str, target: int = TGT_HU) -> dict:
        if not self.session.carplay_fsc:
            raise ValueError("mint/select the CarPlay FSC first")
        self._check_files([self.session.carplay_fsc, self.session.owner_key])
        expected = Path(self.session.carplay_fsc).read_bytes()
        parsed = F.parse(expected)
        result, warnings = self.read_carplay(host, target, parsed["upgrade_index"], save_inventory=False)
        n = int(_owner_key(self.session.owner_key)["n_hex"], 16)
        exact = result.token == expected
        signature_ok = exact and F.verify(result.token, n)[0]
        return {"ok": result.state == "present" and exact and signature_ok,
                "state": result.state, "detail": result.detail, "byte_identical": exact,
                "signature_valid": bool(signature_ok), "warnings": warnings}

    def _flash_root(self, enable: bool, host: str, owner_vin: str, *, commit: bool,
                    btld: Optional[str] = None, target: int = TGT_HU, reset_timeout: int = 50):
        if not self.session.starter_cfg:
            raise ValueError("select the unit's original, version-matched starter.cfg")
        self._check_files([self.session.starter_cfg])
        cfg = Path(self.session.starter_cfg).read_text(encoding="latin-1")
        state = root.is_enabled(cfg)
        if state is None:
            raise ValueError("OPT_DEBUG was not found in starter.cfg")
        changed = cfg if state == enable else (root.patch(cfg) if enable else root.unpatch(cfg))
        data = changed.encode("latin-1")
        img = swdl.build_container(data, root.STARTER_PATH, root.STARTER_NAME)
        tgt, _name, live = swdl.container_target(img)
        if not commit:
            return {"state": "RUN" if enable else "STOP", "bytes": len(img),
                    "target": tgt, "live_direct": live}
        self._check_files([self.session.l3_key])
        key = _l3_key(self.session.l3_key)
        selected_btld = int(btld or self.session.btld, 16)
        with Hsfz(host) as h:
            return workflow.flash_starter(h, data, key, btld=selected_btld,
                                          expected_vin=owner_vin, target=target,
                                          reset_timeout=reset_timeout, log=self.log)

    def enable_root(self, host: str, owner_vin: str, **kwargs):
        return self._flash_root(True, host, owner_vin, **kwargs)

    def revert_root(self, host: str, owner_vin: str, **kwargs):
        return self._flash_root(False, host, owner_vin, **kwargs)

    def revert_nbt(self, host: str, diag_host: str, owner_vin: str, *, commit: bool,
                   password: str = "", key_file: str = "", modern: bool = False,
                   restart: Optional[str] = None, target: int = TGT_HU):
        self._check_files([self.session.stock_nbt])
        if not commit:
            return ["restore %s.orig over %s" % (self.session.remote_nbt, self.session.remote_nbt),
                    "remount /fs/sda0 read-only", "restart: %s" % (restart or "manual")]
        _confirm_vin(diag_host, target, owner_vin)
        return fw.revert(host, self.session.remote_nbt, mount="/fs/sda0", restart=restart,
                         **self._ssh_kwargs(password, key_file, modern))
