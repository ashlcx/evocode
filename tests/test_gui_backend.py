# SPDX-License-Identifier: Apache-2.0
"""Offline and fake-transport tests for the optional desktop workflow."""
import json
import os
import struct
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from evocode import fsc as F, root, srec
from evocode_gui import hutool_backend
from evocode_gui.backend import Backend
from evocode_gui.debug_log import DebugLog
from evocode_gui.session import Session

VIN = "WBA0TEST000000001"


@pytest.fixture(scope="module")
def keys():
    return F.keygen(1024), F.keygen(1024)


def _backend(tmp_path):
    return Backend(Session.create(str(tmp_path / "workspace")), log=lambda text: None)


def _binary(modulus, count=1):
    blob = F.blobB_le(modulus)
    section = struct.pack("<III", 0, 3, 32) + blob
    return b"\x00" * 32 + section + (b"\x00" * 32 + section if count == 2 else b"") + b"\x00" * 32


def _activate_l3(owner):
    return {"modulus_hex": owner["n_hex"], "private_exponent_hex": owner["d_hex"],
            "public_exponent": 3}


def test_offline_owner_workflow_and_manifest(tmp_path, keys):
    old, _unused = keys
    backend = _backend(tmp_path)
    backend.session.stock_nbt = str(tmp_path / "NBTCarHU.original")
    Path(backend.session.stock_nbt).write_bytes(_binary(int(old["n_hex"], 16)))
    key_result = backend.generate_owner_key(str(tmp_path / "owner.json"))
    owner = json.loads(Path(backend.session.owner_key).read_text())

    genuine = []
    for app in (0x00A0, 0x0120):
        path = tmp_path / ("genuine-%04x.fsc" % app)
        path.write_bytes(F.mint(int(old["n_hex"], 16), int(old["d_hex"], 16), app))
        genuine.append(str(path))
    backend.import_fscs(genuine)
    patched = backend.patch_anchor(str(tmp_path / "NBTCarHU.owner"))
    prepared = backend.resign_inventory(str(tmp_path / "prepared"))
    carplay = backend.mint_carplay(str(tmp_path / "carplay.fsc"))

    source = Path(backend.session.stock_nbt).read_bytes()
    output = Path(patched["path"]).read_bytes()
    offset = patched["offset"]
    assert source[:offset] == output[:offset]
    assert source[offset + 128:] == output[offset + 128:]
    assert output[offset:offset + 128] == F.blobB_le(int(owner["n_hex"], 16))
    assert len(prepared) == 2
    for original, replacement in zip(genuine, prepared):
        before, after = Path(original).read_bytes(), Path(replacement).read_bytes()
        assert before[:60] == after[:60]
        assert F.verify(after, int(owner["n_hex"], 16))[0]
    assert F.verify(Path(carplay).read_bytes(), int(owner["n_hex"], 16))[0]
    assert key_result["fingerprint"] == F.fingerprint(int(owner["n_hex"], 16))
    assert os.stat(backend.session.owner_key).st_mode & 0o777 == 0o600

    manifest = backend.session.manifest_path.read_text()
    assert VIN not in manifest and owner["d_hex"] not in manifest and owner["n_hex"] not in manifest
    loaded = Session.load(str(backend.session.manifest_path))
    assert loaded.artifact_problems() == []
    Path(carplay).write_bytes(b"changed")
    assert any("hash changed" in problem for problem in loaded.artifact_problems())


def test_anchor_patch_requires_disambiguation_and_no_force_offset(tmp_path, keys):
    old, owner = keys
    backend = _backend(tmp_path)
    backend.session.stock_nbt = str(tmp_path / "stock")
    Path(backend.session.stock_nbt).write_bytes(_binary(int(old["n_hex"], 16), count=2))
    backend.generate_owner_key(str(tmp_path / "owner.json"))

    with pytest.raises(ValueError, match="unresolved"):
        backend.patch_anchor(str(tmp_path / "patched"))
    assert not (tmp_path / "patched").exists()


def test_apply_dry_run_is_offline_and_rejects_duplicate_swid(tmp_path, keys, monkeypatch):
    _old, owner = keys
    backend = _backend(tmp_path)
    backend.generate_owner_key(str(tmp_path / "owner.json"))
    backend.mint_carplay(str(tmp_path / "carplay.fsc"))
    monkeypatch.setattr("evocode_gui.backend.Hsfz", Mock(side_effect=AssertionError("network forbidden")))

    result = backend.apply_carplay("nbt.invalid", VIN, commit=False)
    assert result["dry_run"] and result["requests"][0]["swid"] == "01430001"
    backend.session.prepared_fscs = [backend.session.carplay_fsc]
    with pytest.raises(ValueError, match="duplicate"):
        backend.apply_carplay("nbt.invalid", VIN, commit=False)


def test_apply_requires_a_carplay_token(tmp_path):
    backend = _backend(tmp_path)
    backend.generate_owner_key(str(tmp_path / "owner.json"))
    owner = json.loads(Path(backend.session.owner_key).read_text())
    other = tmp_path / "other.fsc"
    other.write_bytes(F.mint(int(owner["n_hex"], 16), int(owner["d_hex"], 16), 0x00A0))
    backend.session.prepared_fscs = [str(other)]

    with pytest.raises(ValueError, match="CarPlay"):
        backend.apply_carplay("nbt.invalid", VIN, commit=False)


def test_apply_commit_requires_anchor_and_preservation_before_network(tmp_path, keys, monkeypatch):
    _old, _owner = keys
    backend = _backend(tmp_path)
    backend.generate_owner_key(str(tmp_path / "owner.json"))
    backend.mint_carplay(str(tmp_path / "carplay.fsc"))
    backend.session.l3_key = str(tmp_path / "l3.json")
    Path(backend.session.l3_key).write_text("{}")
    connect = Mock()
    monkeypatch.setattr("evocode_gui.backend.Hsfz", connect)

    with pytest.raises(ValueError, match="confirm"):
        backend.apply_carplay("nbt.invalid", VIN, commit=True)
    connect.assert_not_called()


@pytest.mark.parametrize("readback_matches", [True, False])
def test_apply_commit_demands_exact_valid_readback(tmp_path, keys, monkeypatch, readback_matches):
    _old, owner = keys
    backend = _backend(tmp_path)
    backend.generate_owner_key(str(tmp_path / "owner.json"))
    token_path = backend.mint_carplay(str(tmp_path / "carplay.fsc"))
    token = Path(token_path).read_bytes()
    backend.session.l3_key = str(tmp_path / "l3.json")
    Path(backend.session.l3_key).write_text(json.dumps(_activate_l3(owner)))
    returned = token if readback_matches else token[:-1] + bytes([token[-1] ^ 1])
    responses = [
        b"\x62\xf1\x90" + VIN.encode(), b"\x50\x03", b"\x67\x01" + b"12345678", b"\x67\x02",
        b"\x71\x01\x0f\x1f\x07", b"\x50\x03", b"\x50\x42",
        b"\x71\x01\x0f\x1f\x0b\x00" + returned, b"\x50\x01", b"\x51\x01",
    ]
    transport = Mock()
    transport.request.side_effect = responses
    monkeypatch.setattr("evocode_gui.backend.Hsfz", lambda host: nullcontext(transport))

    result = backend.apply_carplay("nbt.invalid", VIN, commit=True, anchor_installed=True,
                                   preserve_confirmed=True)

    assert result["ok"] is readback_matches
    assert result["results"][0]["byte_identical"] is readback_matches
    assert result["results"][0]["signature_valid"] is readback_matches
    assert transport.request.call_args_list[-1] == call(0x63, b"\x11\x01")


def test_install_refuses_changed_recorded_artifact_before_network(tmp_path, keys, monkeypatch):
    old, _owner = keys
    backend = _backend(tmp_path)
    backend.session.stock_nbt = str(tmp_path / "stock")
    Path(backend.session.stock_nbt).write_bytes(_binary(int(old["n_hex"], 16)))
    backend.generate_owner_key(str(tmp_path / "owner.json"))
    patched = Path(backend.patch_anchor(str(tmp_path / "patched"))["path"])
    patched.write_bytes(patched.read_bytes()[:-1] + b"changed")
    connect = Mock()
    monkeypatch.setattr("evocode_gui.backend.Hsfz", connect)

    with pytest.raises(ValueError, match="hash changed"):
        backend.install_nbt("nbt.invalid", "nbt.invalid", VIN, commit=True)
    connect.assert_not_called()


def test_root_enable_and_revert_dry_run(tmp_path):
    from evocode import root

    backend = _backend(tmp_path)
    cfg = tmp_path / "starter.cfg"
    cfg.write_text("<Module><Service><Name>OPT_DEBUG</Name>"
                   "<RequestState>STOP</RequestState></Service></Module>")
    backend.session.starter_cfg = str(cfg)
    assert backend.enable_root("nbt.invalid", VIN, commit=False)["state"] == "RUN"
    cfg.write_text(root.patch(cfg.read_text()))
    assert backend.revert_root("nbt.invalid", VIN, commit=False)["state"] == "STOP"


def test_coding_gate_requires_exact_cafd_metadata(tmp_path):
    backend = _backend(tmp_path)
    backend.session.cafd, backend.session.cafd_version = "00001EF6", "006.031.014"
    mem = {}
    srec.set_byte(mem, 0x3004, 0, 1, 0x04, 2)
    meta = {"header": "S0030000FC", "chunks": [(0x300400, 1, 3)],
            "trailer": [srec.count_record(1), "S804000000FB"]}
    ncd = tmp_path / "backup.ncd"
    ncd.write_text(srec.emit(mem, meta))
    doc = {"cafd": "00001EF6", "version": "006.031.014", "parameters": [
        {"name": "CarPlay", "token": "CARPLAY_SWT", "datagroup": "0x3004", "byte": 0,
         "mask": "0x04", "shift": 2, "values": {"0": "disabled", "1": "enabled"}}]}
    catalog = tmp_path / "catalog.json"
    catalog.write_text(json.dumps(doc))

    result = backend.inspect_coding_gate(str(ncd), str(catalog))
    assert result["raw"] == 1 and result["label"] == "enabled"
    doc["version"] = "different"
    catalog.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="exactly match"):
        backend.inspect_coding_gate(str(ncd), str(catalog))


def test_persistent_debug_log_redacts_secrets(tmp_path):
    path = tmp_path / "state" / "evocode-gui.log"
    log = DebugLog(path)
    password = "correct horse battery staple"
    fsc_vin = "SHORTVIN9"
    other_vin = "WBA0TEST000000002"
    modulus = "ab" * 128
    token = "01" * 188
    log.set_secrets(VIN, password, fsc_vin, "")

    safe = log.write("ERROR VIN=%s other=%s password=%s fsc_vin=%s key=%s token=%s"
                     % (VIN, other_vin, password, fsc_vin, modulus, token))
    log.write('{"d_hex": "deadbeef", "operation": "read"}')
    log.write("-----BEGIN PRIVATE KEY-----\nsensitive-key-material\n-----END PRIVATE KEY-----")
    log.write("Traceback (most recent call last):\nValueError: " + password)
    log.close()
    content = path.read_text()

    for secret in (VIN, other_vin, password, fsc_vin, modulus, token, "deadbeef", "sensitive-key-material"):
        assert secret not in content
    assert "<redacted:vin>" in safe and "<redacted:secret>" in safe
    assert '"operation": "read"' in content
    assert "Traceback (most recent call last):" in content
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_opt_debug_probe_uses_ssh_parameter_names(monkeypatch, tmp_path):
    backend = _backend(tmp_path)
    pull = Mock(return_value=b"<Module><Service><Name>OPT_DEBUG</Name>"
                             b"<RequestState>RUN</RequestState></Service></Module>")
    monkeypatch.setattr("evocode_gui.backend.fw.pull", pull)
    assert backend.read_opt_debug("nbt.invalid", password="test-password") == "OPT_DEBUG=RUN"
    pull.assert_called_once_with(
        "nbt.invalid", root.STARTER_PATH, user="root", password="test-password",
        key_filename=None, port=22, modern=False,
        known_hosts=str(Path(backend.session.known_hosts).expanduser()),
    )


def test_hutool_unavailable_is_clean(monkeypatch):
    monkeypatch.setattr(hutool_backend.importlib.util, "find_spec",
                        Mock(side_effect=ModuleNotFoundError("hutool")))
    assert not hutool_backend.available()
    with pytest.raises(hutool_backend.HuToolUnavailable):
        hutool_backend.build_ssh_enable()
