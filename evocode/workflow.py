# SPDX-License-Identifier: Apache-2.0
"""Reusable vehicle workflows shared by the CLI and graphical front ends.

These functions take an already-connected UDS/HSFZ object. They return structured
results for per-FSC failures and never print private token bytes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple

from . import consent, fsc as F, l3, srec
from .hsfz import Hsfz, HsfzError, TGT_HU
from .uds import Uds, UdsError

SESSION_EXTENDED = 0x03
SESSION_SWT = 0x42
SESSION_DEFAULT = 0x01
CODING_DGS = range(0x3000, 0x3011)


@dataclass
class FscReadResult:
    appno: int
    upgrade_index: int
    state: str
    detail: str
    token: Optional[bytes] = None
    routine_status: Optional[int] = None


@dataclass
class FscReadBatch:
    results: List[FscReadResult]
    warnings: List[str] = field(default_factory=list)
    cleanup_error: Optional[str] = None


class FscSessionError(RuntimeError):
    def __init__(self, message: str, cleanup_error: Optional[str] = None):
        super().__init__(message)
        self.cleanup_error = cleanup_error


@dataclass
class FscStoreResult:
    appno: int
    upgrade_index: int
    error: Optional[str] = None

    @property
    def stored(self) -> bool:
        return self.error is None


def _change_session(u: Uds, sub: int) -> None:
    if u.session(sub)[:2] != bytes([0x50, sub]):
        raise RuntimeError("unexpected session echo")


def _read_one(u: Uds, appno: int, upgrade_index: int) -> FscReadResult:
    try:
        r = u.routine(0x01, F.SWT_RID, bytes([F.RCO_READ]) + F.swid(appno, upgrade_index))
        if len(r) < 6 or not r.startswith(b"\x71\x01\x0f\x1f\x0b"):
            raise ValueError("invalid GetFSC response header or missing RoutineStatus")
        status = r[5]
        if status == 0xF6:
            return FscReadResult(appno, upgrade_index, "missing",
                                 "not present / GetFSC RoutineStatus 0xF6 (FSC_NOT_EXISTENT)",
                                 routine_status=status)
        if status:
            raise ValueError("GetFSC RoutineStatus 0x%02X" % status)
        if len(r) == 6:
            raise ValueError("GetFSC returned no FSC data")
        return FscReadResult(appno, upgrade_index, "present", "present", token=r[6:],
                             routine_status=status)
    except (UdsError, ValueError) as e:
        return FscReadResult(appno, upgrade_index, "unknown", str(e))
    except RuntimeError:
        return FscReadResult(appno, upgrade_index, "unknown", "invalid GetFSC response")


def read_fscs(u: Uds, requests: Sequence[Tuple[int, int]]) -> FscReadBatch:
    """Read ``(appno, upgrade_index)`` pairs, restoring the default session afterwards."""
    if not requests:
        raise ValueError("at least one FSC is required")
    batch = FscReadBatch([])
    session_changed = False
    fatal: Optional[Tuple[int, Exception]] = None
    try:
        for sub in (SESSION_EXTENDED, SESSION_SWT):
            try:
                _change_session(u, sub)
            except (UdsError, RuntimeError, HsfzError, OSError) as e:
                failure = "UDS session change 10 %02X failed: %s" % (sub, e)
                if sub == SESSION_SWT and isinstance(e, UdsError) and e.nrc in (0x11, 0x12, 0x7E, 0x7F):
                    batch.warnings.append(failure + ". Continuing with FSC reads in 0x03.")
                    continue
                fatal = (sub, e)
                break
            session_changed = True
        if fatal is None:
            for appno, upgrade_index in requests:
                batch.results.append(_read_one(u, appno, upgrade_index))
    finally:
        cleanup_error = None
        if session_changed:
            try:
                _change_session(u, SESSION_DEFAULT)
            except (UdsError, RuntimeError, HsfzError, OSError) as e:
                cleanup_error = "UDS session change 10 01 failed: %s" % e
        if fatal is not None:
            sub, e = fatal
            raise FscSessionError("UDS session change 10 %02X failed: %s" % (sub, e),
                                  cleanup_error) from e
        batch.cleanup_error = cleanup_error
    return batch


def validate_tokens(tokens: Sequence[bytes], owner_n: Optional[int] = None) -> List[Tuple[int, int, bytes]]:
    if not tokens:
        raise ValueError("at least one FSC is required")
    records = []
    seen = set()
    for token in tokens:
        if len(token) != F.BODY_LEN + F.SIG_LEN:
            raise ValueError("every FSC must be exactly 188 bytes")
        parsed = F.parse(token)
        appno = int(parsed["appno"], 0)
        upgrade_index = parsed["upgrade_index"]
        swid = F.swid_of(token)
        if swid in seen:
            raise ValueError("duplicate FSC SWID %s" % swid.hex())
        seen.add(swid)
        if owner_n is not None:
            ok, detail = F.verify(token, owner_n)
            if not ok:
                raise ValueError("FSC %s does not verify under the owner anchor: %s"
                                 % (swid.hex(), detail))
        records.append((appno, upgrade_index, token))
    return records


def store_fscs(u: Uds, tokens: Sequence[bytes], l3_key: dict, *, expected_vin: Optional[str] = None,
               owner_n: Optional[int] = None, store_rco: int = F.RCO_STORE,
               base32: bool = False) -> List[FscStoreResult]:
    """VIN-check, authenticate and store tokens. The caller must read back and reset."""
    records = validate_tokens(tokens, owner_n)
    consent.assert_owned(u.read_vin(), expected_vin)
    _change_session(u, SESSION_EXTENDED)
    seed = u.request_seed(0x01, 0x00000000)
    u.send_key(0x02, l3.sign_seed(seed, l3_key, user_id=0x00000000))
    results = []
    for appno, upgrade_index, token in records:
        try:
            u.routine(0x01, F.SWT_RID, bytes([store_rco]) + F.store_payload(token, base32))
            results.append(FscStoreResult(appno, upgrade_index))
        except UdsError as e:
            results.append(FscStoreResult(appno, upgrade_index, str(e)))
    return results


def read_coding(u: Uds):
    """Back up available coding datagroups and return ``(memory, SREC metadata, VIN)``."""
    mem: srec.Mem = {}
    chunks = []
    vin = u.read_vin()
    for dg in CODING_DGS:
        try:
            page = u.read_did(dg)
        except UdsError:
            continue
        base = dg << 8
        for i, b in enumerate(page):
            mem[base + i] = b
        chunks.append((base, len(page), 3))
    meta = {"header": "S0030000FC", "chunks": chunks,
            "trailer": [srec.count_record(len(chunks)), "S804000000FB"]}
    return mem, meta, vin


def flash_starter(h: Hsfz, cfg_data: bytes, l3_key: dict, *, btld: int,
                  expected_vin: Optional[str] = None, target: int = TGT_HU,
                  reset_timeout: int = 50, log: Callable = print) -> bool:
    """Flash a caller-supplied starter.cfg, with VIN consent and guaranteed teardown."""
    from . import root, swdl

    img = swdl.build_container(cfg_data, root.STARTER_PATH, root.STARTER_NAME)
    consent.assert_owned(Uds(h, target).read_vin(), expected_vin)
    h.reconnect()
    wrote = False
    try:
        wrote = swdl.apply_flash(h, img, target=target, reset_timeout=reset_timeout,
                                 key=l3_key, btld=btld, log=log)
    finally:
        try:
            h.stop_tester_present()
        except Exception:
            pass
        try:
            swdl.teardown(h, target=target, log=log)
        except Exception as e:
            log("  [finalize warn] %s" % e)
    return wrote
