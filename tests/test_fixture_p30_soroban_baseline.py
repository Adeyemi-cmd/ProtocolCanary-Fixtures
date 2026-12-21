"""Focused offline checks for the Protocol 30 baseline Soroban simulation fixtures (issue #728).

``protocol-30/soroban/`` holds three ``simulateTransaction`` fixtures. Their expected results
were observed once, against the Testnet RPC reporting protocol 30, and are recorded in each
fixture's header. Nothing here contacts a network.

What this module can check offline, and does:

* the fixtures are structurally valid and name only the two contract addresses the suite
  is allowed to invoke;
* every ``message_contains`` names a real ``SCErrorType``/``SCErrorCode`` pair from
  ``Stellar-contract.x``, derived from the enum names rather than hard-coded;
* the missing-contract id really is the strkey of SHA-256 of the documented preimage;
* the unsigned envelope the observation script built for each fixture decodes with the
  repository's independent codec to exactly the documented shape and re-encodes byte for byte;
* the recorded positive-control values decode to the documented ScVals;
* each evidence record binds the fixture bytes, and the docs section the headers point at exists.

What it cannot check: that a live endpoint still returns these results.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import re
import struct
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests import xdr_codec  # noqa: E402

PACK = REPO_ROOT / "protocol-30"
SOROBAN = PACK / "soroban"
DOC = REPO_ROOT / "docs" / "protocol-30-live-verification.md"

_spec = importlib.util.spec_from_file_location("scval_xdr", REPO_ROOT / "tests" / "scval_xdr.py")
assert _spec is not None and _spec.loader is not None
scval_xdr = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("scval_xdr", scval_xdr)
_spec.loader.exec_module(scval_xdr)

SMOKE = "p30-soroban-native-asset-name"
UNKNOWN_FUNCTION = "p30-soroban-sim-error-unknown-function"
MISSING_CONTRACT = "p30-soroban-sim-error-missing-contract"
ERROR_IDS = (UNKNOWN_FUNCTION, MISSING_CONTRACT)
ALL_IDS = (SMOKE, *ERROR_IDS)

NATIVE_SAC = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
NONEXISTENT_CONTRACT = "CBKPSY6IA5QBMJP5FKMKSSCGQQ6NAIQ4RX3HETMJFJ4VQUKEJTKG2ZSM"
NONEXISTENT_PREIMAGE = b"protocol-canary-nonexistent-contract"
ZERO_ACCOUNT = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"

# Transcribed from Stellar-contract.x in stellar/stellar-xdr at commit
# 9c9c145953e80990d6ff1ae3a6a973a0ce6d0694 (tag v28.0). SCE_CONTRACT is excluded: it carries a
# contract-defined uint32, so the host cannot render it as Error(<type>, <code>).
SC_ERROR_TYPES = (
    "SCE_WASM_VM",
    "SCE_CONTEXT",
    "SCE_STORAGE",
    "SCE_OBJECT",
    "SCE_CRYPTO",
    "SCE_EVENTS",
    "SCE_BUDGET",
    "SCE_VALUE",
    "SCE_AUTH",
)
SC_ERROR_CODES = (
    "SCEC_ARITH_DOMAIN",
    "SCEC_INDEX_BOUNDS",
    "SCEC_INVALID_INPUT",
    "SCEC_MISSING_VALUE",
    "SCEC_EXISTING_VALUE",
    "SCEC_EXCEEDED_LIMIT",
    "SCEC_INVALID_ACTION",
    "SCEC_INTERNAL_ERROR",
    "SCEC_UNEXPECTED_TYPE",
    "SCEC_UNEXPECTED_SIZE",
)
ERROR_PATTERN = re.compile(r"^Error\(([A-Za-z]+), ([A-Za-z]+)\)$")


def rendered(member: str, prefix: str) -> str:
    return "".join(part.capitalize() for part in member.removeprefix(prefix).split("_"))


def load(fixture_id: str) -> tuple[dict, str, bytes]:
    path = SOROBAN / f"{fixture_id}.toml"
    return (
        tomllib.loads(path.read_text(encoding="utf-8")),
        path.read_text(encoding="utf-8"),
        path.read_bytes(),
    )


def crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def strkey_payload(address: str) -> bytes:
    raw = base64.b32decode(address + "=" * (-len(address) % 8))
    assert len(raw) == 35, f"{address} decodes to {len(raw)} bytes"
    assert crc16_xmodem(raw[:-2]).to_bytes(2, "little") == raw[-2:], (
        f"{address} has a bad checksum"
    )
    return raw[0], raw[1:-2]


def u32(value: int) -> bytes:
    return struct.pack(">I", value)


def opaque(data: bytes) -> bytes:
    return u32(len(data)) + data + b"\x00" * (-len(data) % 4)


def build_envelope(fixture: dict) -> bytes:
    """The unsigned envelope the observation script posted, built field by field."""
    _version, source = strkey_payload(fixture["source_account"])
    _version, contract = strkey_payload(fixture["contract_id"])
    tx = u32(0) + source  # MuxedAccount::Ed25519
    tx += u32(100) + struct.pack(">q", fixture["sequence_number"])
    tx += u32(0) + u32(0)  # Preconditions::None, Memo::None
    tx += u32(1) + u32(0)  # one operation, no operation source
    tx += u32(24) + u32(0)  # InvokeHostFunction, InvokeContract
    tx += u32(1) + contract + opaque(fixture["function"].encode()) + u32(0)
    tx += u32(0) + u32(0)  # empty auth, TransactionExt::V0
    return u32(2) + tx + u32(0)  # ENVELOPE_TYPE_TX, no signatures


class Protocol30SorobanBaselineTests(unittest.TestCase):
    def test_metadata_and_expectations(self) -> None:
        expected = {
            SMOKE: ("smoke", {"kind": "simulation-success"}),
            UNKNOWN_FUNCTION: (
                "simulation-error",
                {"kind": "simulation-error", "message_contains": "Error(Value, InvalidInput)"},
            ),
            MISSING_CONTRACT: (
                "simulation-error",
                {"kind": "simulation-error", "message_contains": "Error(Storage, MissingValue)"},
            ),
        }
        for fixture_id, (category, expect) in expected.items():
            with self.subTest(fixture_id=fixture_id):
                data, _text, _raw = load(fixture_id)
                self.assertEqual(data["id"], fixture_id)
                self.assertEqual(
                    (data["protocol"], data["surface"], data["category"]),
                    (30, "soroban", category),
                )
                self.assertEqual(data["expect"], expect)
                self.assertEqual(data["source_account"], ZERO_ACCOUNT)
                self.assertEqual(data["sequence_number"], 1)

    def test_only_the_two_allowed_contracts_are_invoked(self) -> None:
        for fixture_id, contract in (
            (SMOKE, NATIVE_SAC),
            (UNKNOWN_FUNCTION, NATIVE_SAC),
            (MISSING_CONTRACT, NONEXISTENT_CONTRACT),
        ):
            with self.subTest(fixture_id=fixture_id):
                self.assertEqual(load(fixture_id)[0]["contract_id"], contract)

    def test_missing_contract_id_is_the_documented_hash(self) -> None:
        version, payload = strkey_payload(NONEXISTENT_CONTRACT)
        self.assertEqual(version, 2 << 3)  # strkey CONTRACT
        self.assertEqual(payload, hashlib.sha256(NONEXISTENT_PREIMAGE).digest())

    def test_each_message_names_a_real_type_and_code_pair(self) -> None:
        types = {rendered(m, "SCE_") for m in SC_ERROR_TYPES}
        codes = {rendered(m, "SCEC_") for m in SC_ERROR_CODES}
        for fixture_id in ERROR_IDS:
            with self.subTest(fixture_id=fixture_id):
                needle = load(fixture_id)[0]["expect"]["message_contains"]
                match = ERROR_PATTERN.match(needle)
                self.assertIsNotNone(match, needle)
                self.assertIn(match.group(1), types)
                self.assertIn(match.group(2), codes)

    def test_invocations_differ_only_as_documented(self) -> None:
        smoke, unknown, missing = (load(i)[0] for i in ALL_IDS)
        self.assertEqual((smoke["function"], smoke["contract_id"]), ("name", NATIVE_SAC))
        self.assertEqual(
            (unknown["function"], unknown["contract_id"]),
            ("canary_nonexistent_function", NATIVE_SAC),
        )
        self.assertEqual(
            (missing["function"], missing["contract_id"]), ("name", NONEXISTENT_CONTRACT)
        )
        self.assertNotIn("args", smoke)

    def test_observation_envelope_decodes_to_the_documented_shape(self) -> None:
        for fixture_id in ALL_IDS:
            with self.subTest(fixture_id=fixture_id):
                data, _text, _raw = load(fixture_id)
                raw = build_envelope(data)
                envelope = xdr_codec.decode_transaction_envelope(raw)
                self.assertEqual(xdr_codec.encode_transaction_envelope(envelope), raw)
                self.assertEqual(envelope.envelope_type, 2)
                tx = envelope.v1.tx
                self.assertEqual((tx.fee, tx.seq_num), (100, data["sequence_number"]))
                self.assertEqual(tx.source_account.ed25519, bytes(32))
                self.assertEqual((tx.cond.precond_type, tx.memo.memo_type), (0, 0))
                self.assertEqual(envelope.v1.signatures, [])
                self.assertEqual(len(tx.operations), 1)
                operation = tx.operations[0]
                self.assertIsNone(operation.source_account)
                self.assertEqual(operation.body.op_type, 24)
                invoke = operation.body.invoke_host_function
                self.assertEqual(invoke.auth, [])
                call = invoke.host_function.invoke_contract
                self.assertEqual(call.function_name, data["function"])
                self.assertEqual(call.args, [])
                self.assertEqual(
                    call.contract_address.contract_id, strkey_payload(data["contract_id"])[1]
                )

    def test_recorded_positive_control_values_decode(self) -> None:
        self.assertEqual(
            scval_xdr.decode(base64.b64decode("AAAADgAAAAZuYXRpdmUAAA==")), ("string", "native")
        )
        self.assertEqual(scval_xdr.decode(base64.b64decode("AAAAAwAAAAc=")), ("u32", 7))

    def test_headers_record_the_observation(self) -> None:
        for fixture_id in ALL_IDS:
            with self.subTest(fixture_id=fixture_id):
                text = load(fixture_id)[1]
                self.assertIn("2026-12-20 (UTC)", text)
                self.assertIn("protocolVersion 30", text)
                self.assertIn("Positive control", text)
                self.assertIn("Nothing was signed or submitted", text)
                self.assertIn("docs/protocol-30-live-verification.md", text)

    def test_the_docs_section_the_headers_cite_exists(self) -> None:
        text = DOC.read_text(encoding="utf-8")
        self.assertIn("## Soroban simulation fixtures", text)
        for fixture_id in ALL_IDS:
            self.assertIn(fixture_id, text)

    def test_evidence_records_bind_the_fixture_bytes(self) -> None:
        for fixture_id in ALL_IDS:
            with self.subTest(fixture_id=fixture_id):
                record = json.loads(
                    (PACK / "evidence" / "records" / f"{fixture_id}.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(
                    (record["fixtureId"], record["method"], record["outcome"]),
                    (fixture_id, "structural", "matched"),
                )
                self.assertEqual(
                    record["fixtureSha256"], hashlib.sha256(load(fixture_id)[2]).hexdigest()
                )


if __name__ == "__main__":
    unittest.main()
