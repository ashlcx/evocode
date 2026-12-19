# SPDX-License-Identifier: Apache-2.0
"""Structured FSC store workflow; all transport objects are fake."""
from unittest.mock import Mock, call

import pytest

from evocode import consent, fsc as F, workflow
from evocode.uds import UdsError

VIN = "WBA0TEST000000001"


@pytest.fixture(scope="module")
def key():
    return F.keygen(1024)


def _l3(key):
    return {"modulus_hex": key["n_hex"], "private_exponent_hex": key["d_hex"], "public_exponent": 3}


def _uds():
    u = Mock()
    u.read_vin.return_value = VIN
    u.session.return_value = b"\x50\x03"
    u.request_seed.return_value = b"12345678"
    u.send_key.return_value = b"\x67\x02"
    u.routine.return_value = b"\x71\x01\x0f\x1f\x07"
    return u


def test_store_checks_vin_and_sends_exact_raw_token(key):
    token = F.mint(int(key["n_hex"], 16), int(key["d_hex"], 16), 0x0143)
    u = _uds()

    results = workflow.store_fscs(u, [token], _l3(key), expected_vin=VIN,
                                  owner_n=int(key["n_hex"], 16))

    assert results[0].stored
    u.routine.assert_called_once_with(0x01, F.SWT_RID, bytes([F.RCO_STORE]) + F.store_payload(token))
    assert not token.hex() in repr(u.send_key.call_args), "the L3 key, not an FSC, answers the seed"


def test_store_rejects_bad_owner_signature_and_duplicate_swid_before_network(key):
    n, d = int(key["n_hex"], 16), int(key["d_hex"], 16)
    token = F.mint(n, d, 0x0143)
    tampered = bytes([token[0] ^ 1]) + token[1:]
    for tokens in ([tampered], [token, token]):
        u = _uds()
        with pytest.raises(ValueError):
            workflow.store_fscs(u, tokens, _l3(key), expected_vin=VIN, owner_n=n)
        u.read_vin.assert_not_called()
        u.routine.assert_not_called()


def test_store_refuses_vin_mismatch_before_unlock(key):
    token = F.mint(int(key["n_hex"], 16), int(key["d_hex"], 16), 0x0143)
    u = _uds()
    u.read_vin.return_value = "WBA0DIFFERENT00002"

    with pytest.raises(consent.ConsentError):
        workflow.store_fscs(u, [token], _l3(key), expected_vin=VIN,
                            owner_n=int(key["n_hex"], 16))

    u.session.assert_not_called()
    u.routine.assert_not_called()


def test_store_returns_per_token_nrc(key):
    n, d = int(key["n_hex"], 16), int(key["d_hex"], 16)
    tokens = [F.mint(n, d, 0x0143), F.mint(n, d, 0x00A0)]
    u = _uds()
    u.routine.side_effect = [UdsError(0x31, 0x22), b"\x71\x01\x0f\x1f\x07"]

    results = workflow.store_fscs(u, tokens, _l3(key), expected_vin=VIN, owner_n=n)

    assert [r.stored for r in results] == [False, True]
    assert "0x22" in results[0].error


def test_explicit_consent_retains_cli_environment_default(monkeypatch):
    monkeypatch.setenv(consent.ENV_VIN, VIN)
    consent.assert_owned(VIN)
    consent.assert_owned(VIN, VIN)
    with pytest.raises(consent.ConsentError):
        consent.assert_owned(VIN, " ")
    with pytest.raises(consent.ConsentError) as mismatch:
        consent.assert_owned(VIN, "WBA0TEST000000002")
    assert VIN not in str(mismatch.value) and "WBA0TEST000000002" not in str(mismatch.value)
