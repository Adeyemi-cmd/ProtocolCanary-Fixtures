"""Round-trip and malformed-input tests for the seven OperationType arms added to the codec.

Covers SET_OPTIONS (5), CHANGE_TRUST (6), ALLOW_TRUST (7), CREATE_CLAIMABLE_BALANCE (14),
REVOKE_SPONSORSHIP (18), LIQUIDITY_POOL_DEPOSIT (22) and LIQUIDITY_POOL_WITHDRAW (23), defined in
Stellar-transaction.x at stellar/stellar-xdr commit 9c9c145953e80990d6ff1ae3a6a973a0ce6d0694.
With these, every OperationType value 0-26 is handled by the independent codec.
"""

from __future__ import annotations

import base64
import unittest
from dataclasses import replace

from tests import claimant_xdr, ledger_key_xdr, operation_xdr, price_xdr, xdr_codec

# Each value was produced with the official stellar-xdr 28.0.1 crate (rustc/cargo 1.97.1):
# a TransactionEnvelope::Tx(TransactionV1Envelope) with source account 0x77 * 32, fee 100,
# sequence number 3_456_789, no preconditions, no memo, one Operation with no source account
# and the named body, no signatures, serialised with WriteXdr::to_xdr_base64(Limits::none()).
# The generating program asserted the crate's own decode and re-encode of every value and
# is reproduced by the generation expressions below.
#
# Typed construction helpers: acct(b) = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([b; 32])));
# usd(b) = Asset::CreditAlphanum4 with code b"USD\0" issued by acct(b); claimant(b, p) = a V0
# Claimant for acct(b) with predicate p; rk(k) = RevokeSponsorshipOp::LedgerEntry(k).
OPERATION_ENVELOPES = {
    "set-options-empty": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAA="
    ),
    "set-options-all": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAFAAAAAQAAAAAREREREREREREREREREREREREREREREREREREREREREQAA"
        "AAEAAAABAAAAAQAAAAYAAAABAAAA/wAAAAEAAAABAAAAAQAAAAIAAAABAAAAAwAAAAEAAAALZXhh"
        "bXBsZS5vcmcAAAAAAQAAAAAiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIgAAAAUAAAAA"
        "AAAAAA=="
    ),
    "set-options-signer-payload": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAyIi"
        "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiAAAABe7u7u7uAAAAAAAAAAAAAAAAAAAA"
    ),
    "set-options-signer-hashx": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAFAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAA"
        "AAIzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMwAAAAEAAAAAAAAAAA=="
    ),
    "set-options-signer-preauth": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAFAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAAQAA"
        "AAFERERERERERERERERERERERERERERERERERERERERERAAAAAEAAAAAAAAAAA=="
    ),
    "change-trust-native": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAGAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    ),
    "change-trust-alphanum4": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAGAAAAAVVTRAAAAAAARERERERERERERERERERERERERERERERERERERERE"
        "RER//////////wAAAAAAAAAA"
    ),
    "change-trust-alphanum12": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAGAAAAAkxPTkdFUkNPREUAAAAAAABERERERERERERERERERERERERERERE"
        "RERERERERERERAAAAAAAD0JAAAAAAAAAAAA="
    ),
    "change-trust-pool-share": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAGAAAAAwAAAAAAAAAAAAAAAVVTRAAAAAAARERERERERERERERERERERERE"
        "REREREREREREREREREQAAAAeAAAAAAAAE4gAAAAAAAAAAA=="
    ),
    "allow-trust-alphanum4": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAHAAAAABERERERERERERERERERERERERERERERERERERERERERAAAAAVVT"
        "RAAAAAABAAAAAAAAAAA="
    ),
    "allow-trust-alphanum12": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAHAAAAABERERERERERERERERERERERERERERERERERERERERERAAAAAkxP"
        "TkdFUkNPREUAAAAAAAIAAAAAAAAAAA=="
    ),
    "create-claimable-balance-none": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAOAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAA"
    ),
    "create-claimable-balance-two": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAOAAAAAVVTRAAAAAAARERERERERERERERERERERERERERERERERERERERE"
        "REQAAAAAAExLQAAAAAIAAAAAAAAAABERERERERERERERERERERERERERERERERERERERERERAAAA"
        "AAAAAAAAAAAAIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIAAAABAAAAAgAAAAQAAAAA"
        "a0nSAAAAAAMAAAABAAAABQAAAAAAAVGAAAAAAAAAAAA="
    ),
    "create-claimable-balance-ten": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAOAAAAAAAAAAAAAAAKAAAACgAAAAAAAAAAAQEBAQEBAQEBAQEBAQEBAQEB"
        "AQEBAQEBAQEBAQEBAQEAAAAAAAAAAAAAAAACAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC"
        "AgAAAAAAAAAAAAAAAAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAAAAAAAAAAAAAAAA"
        "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQAAAAAAAAAAAAAAAAFBQUFBQUFBQUFBQUF"
        "BQUFBQUFBQUFBQUFBQUFBQUFBQAAAAAAAAAAAAAAAAYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYG"
        "BgYGBgYGAAAAAAAAAAAAAAAABwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcAAAAAAAAA"
        "AAAAAAAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAAAAAAAAAAAAAAAAAkJCQkJCQkJ"
        "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJAAAAAAAAAAAAAAAACgoKCgoKCgoKCgoKCgoKCgoKCgoK"
        "CgoKCgoKCgoKCgoAAAAAAAAAAAAAAAA="
    ),
    "revoke-account": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAAAAAAAERERERERERERERERERERERERERERERERERERERER"
        "EREAAAAAAAAAAA=="
    ),
    "revoke-trustline": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAEAAAAAERERERERERERERERERERERERERERERERERERERER"
        "EREAAAABVVNEAAAAAABERERERERERERERERERERERERERERERERERERERERERAAAAAAAAAAA"
    ),
    "revoke-trustline-pool": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAEAAAAAERERERERERERERERERERERERERERERERERERERER"
        "EREAAAADZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmYAAAAAAAAAAA=="
    ),
    "revoke-offer": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAIAAAAAERERERERERERERERERERERERERERERERERERERER"
        "EREAAAAAAA8SBgAAAAAAAAAA"
    ),
    "revoke-data": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAMAAAAAERERERERERERERERERERERERERERERERERERERER"
        "EREAAAAGY29uZmlnAAAAAAAAAAAAAA=="
    ),
    "revoke-claimable-balance": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAQAAAAAVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV"
        "VVUAAAAAAAAAAA=="
    ),
    "revoke-liquidity-pool": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAVmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZgAA"
        "AAAAAAAA"
    ),
    "revoke-contract-data": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAYAAAABq6urq6urq6urq6urq6urq6urq6urq6urq6urq6ur"
        "q6sAAAAQAAAAAQAAAAIAAAAPAAAAB2JhbGFuY2UAAAAAAwAAAAcAAAABAAAAAAAAAAA="
    ),
    "revoke-contract-code": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAfNzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3NzQAA"
        "AAAAAAAA"
    ),
    "revoke-config-setting": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAgAAAAAAAAAAAAAAAA="
    ),
    "revoke-ttl": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAAAAAAnv7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7wAA"
        "AAAAAAAA"
    ),
    "revoke-signer": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAASAAAAAQAAAAAREREREREREREREREREREREREREREREREREREREREREQAA"
        "AAMiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIgAAAAPu7u4AAAAAAAAAAAA="
    ),
    "lp-deposit": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAWZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmYAAAAAAA9CQAAA"
        "AAAAHoSAAAAAAQAAAAMAAAAFAAAAAgAAAAAAAAAA"
    ),
    "lp-withdraw": (
        "AAAAAgAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAGQAAAAAADS/FQAAAAAA"
        "AAAAAAAAAQAAAAAAAAAXZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmYAAAAAAAAB9AAA"
        "AAAAAAABAAAAAAAAAAIAAAAAAAAAAA=="
    ),
}

BODY_OFFSET = (
    72  # envelope type, source account, fee, seq num, cond, memo, op count, no source, op type
)
OP_TYPES = {
    "set-options": 5,
    "change-trust": 6,
    "allow-trust": 7,
    "create-claimable-balance": 14,
    "revoke": 18,
    "lp-deposit": 22,
    "lp-withdraw": 23,
}
ACCOUNT_11 = b"\x11" * 32


def _raw(name: str) -> bytes:
    return base64.b64decode(OPERATION_ENVELOPES[name])


def _decode(raw: bytes):
    return xdr_codec.decode_xdr("TransactionEnvelope", raw)


def _op(env) -> object:
    return env.v1.tx.operations[0].body.operation


def _with_op(env, new_op):
    operation = env.v1.tx.operations[0]
    body = replace(operation.body, operation=new_op)
    tx = replace(env.v1.tx, operations=[replace(operation, body=body)])
    return replace(env, v1=replace(env.v1, tx=tx))


def _put(raw: bytes, offset: int, value: int) -> bytes:
    return raw[:offset] + value.to_bytes(4, "big") + raw[offset + 4 :]


class OperationArmRoundTripTests(unittest.TestCase):
    def test_every_vector_round_trips_byte_for_byte(self) -> None:
        for name in OPERATION_ENVELOPES:
            with self.subTest(name):
                raw = _raw(name)
                env = _decode(raw)
                self.assertEqual(xdr_codec.encode_xdr("TransactionEnvelope", env), raw)

    def test_operation_type_is_the_expected_arm(self) -> None:
        for name in OPERATION_ENVELOPES:
            with self.subTest(name):
                prefix = next(p for p in OP_TYPES if name.startswith(p))
                body = _decode(_raw(name)).v1.tx.operations[0].body
                self.assertEqual(body.op_type, OP_TYPES[prefix])

    def test_all_27_operation_types_are_supported_or_dispatched(self) -> None:
        # PAYMENT (1) and INVOKE_HOST_FUNCTION (24) are dispatched in xdr_codec itself;
        # every other defined value is handled by operation_xdr.
        for op_type in range(27):
            if op_type in (1, 24):
                continue
            with self.subTest(op_type):
                self.assertTrue(operation_xdr.supports_operation_type(op_type))
        self.assertFalse(operation_xdr.supports_operation_type(27))

    def test_set_options_all_fields(self) -> None:
        op = _op(_decode(_raw("set-options-all")))
        self.assertEqual(op.inflation_dest.ed25519, b"\x11" * 32)
        self.assertEqual((op.clear_flags, op.set_flags, op.master_weight), (1, 6, 255))
        self.assertEqual((op.low_threshold, op.med_threshold, op.high_threshold), (1, 2, 3))
        self.assertEqual(op.home_domain, "example.org")
        self.assertEqual(op.signer.weight, 5)
        self.assertEqual(op.signer.key.key_type, operation_xdr.SIGNER_KEY_TYPE_ED25519)

    def test_set_options_distinguishes_absent_from_zero(self) -> None:
        empty = _op(_decode(_raw("set-options-empty")))
        self.assertIsNone(empty.master_weight)
        zero = _op(_decode(_raw("set-options-signer-hashx")))
        self.assertEqual(zero.master_weight, 0)
        self.assertEqual(zero.signer.key.key_type, operation_xdr.SIGNER_KEY_TYPE_HASH_X)
        # An empty string is present (flag 1, length 0), not absent.
        self.assertEqual(_op(_decode(_raw("set-options-signer-preauth"))).home_domain, "")

    def test_set_options_signed_payload_signer(self) -> None:
        key = _op(_decode(_raw("set-options-signer-payload"))).signer.key
        self.assertEqual(key.key_type, operation_xdr.SIGNER_KEY_TYPE_ED25519_SIGNED_PAYLOAD)
        self.assertEqual(key.payload, b"\xee" * 5)

    def test_change_trust_arms(self) -> None:
        native = _op(_decode(_raw("change-trust-native")))
        self.assertEqual(native.line.asset_type, operation_xdr.ASSET_TYPE_NATIVE)
        self.assertEqual(native.limit, 0)
        a4 = _op(_decode(_raw("change-trust-alphanum4")))
        self.assertEqual(a4.line.asset_code, b"USD\x00")
        self.assertEqual(a4.limit, 2**63 - 1)
        a12 = _op(_decode(_raw("change-trust-alphanum12")))
        self.assertEqual(a12.line.asset_code, b"LONGERCODE\x00\x00")
        pool = _op(_decode(_raw("change-trust-pool-share"))).line
        self.assertEqual(pool.asset_type, operation_xdr.ASSET_TYPE_POOL_SHARE)
        self.assertEqual(pool.pool.fee, 30)

    def test_allow_trust_arms(self) -> None:
        a4 = _op(_decode(_raw("allow-trust-alphanum4")))
        self.assertEqual((a4.asset_code, a4.authorize), (b"USD\x00", 1))
        a12 = _op(_decode(_raw("allow-trust-alphanum12")))
        self.assertEqual((len(a12.asset_code), a12.authorize), (12, 2))

    def test_create_claimable_balance_claimants(self) -> None:
        self.assertEqual(_op(_decode(_raw("create-claimable-balance-none"))).claimants, ())
        two = _op(_decode(_raw("create-claimable-balance-two")))
        self.assertEqual(two.amount, 5_000_000)
        self.assertEqual(len(two.claimants), 2)
        self.assertEqual(len(_op(_decode(_raw("create-claimable-balance-ten"))).claimants), 10)

    def test_revoke_sponsorship_every_ledger_key_arm(self) -> None:
        expected = {
            "revoke-account": ledger_key_xdr.LEDGER_KEY_ACCOUNT,
            "revoke-trustline": ledger_key_xdr.LEDGER_KEY_TRUSTLINE,
            "revoke-trustline-pool": ledger_key_xdr.LEDGER_KEY_TRUSTLINE,
            "revoke-offer": ledger_key_xdr.LEDGER_KEY_OFFER,
            "revoke-data": ledger_key_xdr.LEDGER_KEY_DATA,
            "revoke-claimable-balance": ledger_key_xdr.LEDGER_KEY_CLAIMABLE_BALANCE,
            "revoke-liquidity-pool": ledger_key_xdr.LEDGER_KEY_LIQUIDITY_POOL,
            "revoke-contract-data": ledger_key_xdr.LEDGER_KEY_CONTRACT_DATA,
            "revoke-contract-code": ledger_key_xdr.LEDGER_KEY_CONTRACT_CODE,
            "revoke-config-setting": ledger_key_xdr.LEDGER_KEY_CONFIG_SETTING,
            "revoke-ttl": ledger_key_xdr.LEDGER_KEY_TTL,
        }
        self.assertEqual(sorted(expected.values()), [0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9])
        for name, key_type in expected.items():
            with self.subTest(name):
                op = _op(_decode(_raw(name)))
                self.assertEqual(op.revoke_type, operation_xdr.REVOKE_SPONSORSHIP_LEDGER_ENTRY)
                self.assertEqual(op.ledger_key.key_type, key_type)

    def test_revoke_sponsorship_key_details(self) -> None:
        self.assertEqual(_op(_decode(_raw("revoke-offer"))).ledger_key.offer_id, 987_654)
        self.assertEqual(_op(_decode(_raw("revoke-data"))).ledger_key.data_name, b"config")
        cd = _op(_decode(_raw("revoke-contract-data"))).ledger_key
        self.assertEqual(cd.durability, ledger_key_xdr.CONTRACT_DATA_DURABILITY_PERSISTENT)
        self.assertEqual(cd.key[0], "vec")
        pool = _op(_decode(_raw("revoke-trustline-pool"))).ledger_key
        self.assertEqual(pool.asset.pool_id, b"\x66" * 32)

    def test_revoke_sponsorship_signer_arm(self) -> None:
        op = _op(_decode(_raw("revoke-signer")))
        self.assertEqual(op.revoke_type, operation_xdr.REVOKE_SPONSORSHIP_SIGNER)
        self.assertEqual(op.account_id.ed25519, ACCOUNT_11)
        self.assertEqual(op.signer_key.payload, b"\xee" * 3)

    def test_liquidity_pool_operations(self) -> None:
        dep = _op(_decode(_raw("lp-deposit")))
        self.assertEqual(dep.pool_id, b"\x66" * 32)
        self.assertEqual((dep.max_amount_a, dep.max_amount_b), (1_000_000, 2_000_000))
        self.assertEqual((dep.min_price.n, dep.min_price.d), (1, 3))
        self.assertEqual((dep.max_price.n, dep.max_price.d), (5, 2))
        wd = _op(_decode(_raw("lp-withdraw")))
        self.assertEqual((wd.amount, wd.min_amount_a, wd.min_amount_b), (500, 1, 2))


class OperationArmMalformedInputTests(unittest.TestCase):
    def test_every_truncation_is_rejected(self) -> None:
        for name in OPERATION_ENVELOPES:
            raw = _raw(name)
            for length in range(BODY_OFFSET - 4, len(raw)):
                with self.subTest(name=name, length=length):
                    with self.assertRaises(xdr_codec.XdrCodecError):
                        _decode(raw[:length])

    def test_trailing_bytes_are_rejected(self) -> None:
        for name in ("set-options-all", "revoke-contract-data", "lp-deposit"):
            with self.subTest(name), self.assertRaises(xdr_codec.XdrCodecError):
                _decode(_raw(name) + b"\x00\x00\x00\x00")

    def _rejects(self, name: str, offset: int, value: int, message: str) -> None:
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            _decode(_put(_raw(name), offset, value))
        self.assertIn(message, str(caught.exception))

    def test_set_options_presence_flag_must_be_zero_or_one(self) -> None:
        self._rejects("set-options-empty", BODY_OFFSET, 2, "invalid optional presence flag")
        self._rejects(
            "set-options-empty", BODY_OFFSET + 4, 0xFFFFFFFF, "invalid optional presence flag"
        )

    def test_set_options_signer_key_type_must_be_defined(self) -> None:
        raw = _raw("set-options-signer-hashx")
        offset = raw.index(b"\x33" * 32) - 4
        self._rejects(
            "set-options-signer-hashx", offset, 4, "unknown SignerKeyType discriminant: 4"
        )

    def test_signed_payload_longer_than_64_bytes_is_rejected(self) -> None:
        raw = _raw("set-options-signer-payload")
        offset = raw.index(b"\xee" * 5) - 4
        self._rejects("set-options-signer-payload", offset, 65, "exceeds")

    def test_home_domain_longer_than_32_bytes_is_rejected(self) -> None:
        raw = _raw("set-options-all")
        offset = raw.index(b"example.org") - 4
        self._rejects("set-options-all", offset, 33, "exceeds")

    def test_change_trust_asset_type_must_be_defined(self) -> None:
        self._rejects("change-trust-native", BODY_OFFSET, 4, "unknown AssetType discriminant: 4")

    def test_change_trust_pool_type_must_be_constant_product(self) -> None:
        self._rejects(
            "change-trust-pool-share",
            BODY_OFFSET + 4,
            1,
            "unknown LiquidityPoolType discriminant: 1",
        )

    def test_allow_trust_asset_type_must_be_credit(self) -> None:
        for bad in (0, 3, 5):
            with self.subTest(bad):
                self._rejects(
                    "allow-trust-alphanum4",
                    BODY_OFFSET + 36,
                    bad,
                    "unknown AssetCode type discriminant",
                )

    def test_create_claimable_balance_claimants_are_bounded_at_ten(self) -> None:
        # native asset (4) + int64 amount (8) precede the claimants length prefix.
        self._rejects(
            "create-claimable-balance-none",
            BODY_OFFSET + 12,
            11,
            "length prefix 11 exceeds maximum 10",
        )

    def test_create_claimable_balance_claimant_type_must_be_v0(self) -> None:
        with self.assertRaises(xdr_codec.XdrCodecError):
            _decode(_put(_raw("create-claimable-balance-ten"), BODY_OFFSET + 16, 1))

    def test_revoke_sponsorship_type_must_be_defined(self) -> None:
        self._rejects(
            "revoke-account", BODY_OFFSET, 2, "unknown RevokeSponsorshipType discriminant: 2"
        )

    def test_revoke_sponsorship_ledger_key_type_must_be_defined(self) -> None:
        self._rejects(
            "revoke-account", BODY_OFFSET + 4, 10, "unknown LedgerEntryType discriminant: 10"
        )

    def test_revoke_sponsorship_claimable_balance_id_type_must_be_v0(self) -> None:
        self._rejects(
            "revoke-claimable-balance",
            BODY_OFFSET + 8,
            1,
            "unknown ClaimableBalanceIDType discriminant: 1",
        )

    def test_revoke_sponsorship_config_setting_id_must_be_defined(self) -> None:
        self._rejects(
            "revoke-config-setting",
            BODY_OFFSET + 8,
            21,
            "unknown ConfigSettingID discriminant: 21",
        )

    def test_revoke_sponsorship_data_name_is_bounded_at_64_bytes(self) -> None:
        raw = _raw("revoke-data")
        offset = raw.index(b"config") - 4
        self._rejects("revoke-data", offset, 65, "exceeds")

    def test_revoke_sponsorship_contract_data_durability_must_be_defined(self) -> None:
        raw = _raw("revoke-contract-data")
        # durability is followed only by tx ext (4 bytes) and the empty signature list (4 bytes)
        self._rejects(
            "revoke-contract-data",
            len(raw) - 12,
            2,
            "unknown ContractDataDurability discriminant: 2",
        )


class OperationArmEncodeValidationTests(unittest.TestCase):
    def _encode_rejects(self, name: str, new_op, message: str) -> None:
        env = _with_op(_decode(_raw(name)), new_op)
        with self.assertRaises(xdr_codec.XdrCodecError) as caught:
            xdr_codec.encode_xdr("TransactionEnvelope", env)
        self.assertIn(message, str(caught.exception))

    def test_boundary_values_are_accepted(self) -> None:
        op = _op(_decode(_raw("set-options-all")))
        signer = replace(op.signer, key=replace(op.signer.key, key_type=3, payload=b"\x01" * 64))
        wide = replace(op, home_domain="d" * 32, signer=signer)
        env = _with_op(_decode(_raw("set-options-all")), wide)
        raw = xdr_codec.encode_xdr("TransactionEnvelope", env)
        self.assertEqual(_op(_decode(raw)), wide)

    def test_set_options_home_domain_too_long(self) -> None:
        op = _op(_decode(_raw("set-options-all")))
        self._encode_rejects("set-options-all", replace(op, home_domain="d" * 33), "homeDomain")

    def test_set_options_uint32_out_of_range(self) -> None:
        op = _op(_decode(_raw("set-options-all")))
        self._encode_rejects("set-options-all", replace(op, master_weight=2**32), "masterWeight")
        self._encode_rejects("set-options-all", replace(op, clear_flags=-1), "clearFlags")

    def test_signed_payload_signer_needs_a_bounded_payload(self) -> None:
        op = _op(_decode(_raw("set-options-signer-payload")))
        key = op.signer.key
        too_long = replace(op, signer=replace(op.signer, key=replace(key, payload=b"\x00" * 65)))
        self._encode_rejects("set-options-signer-payload", too_long, "exceeds maximum 64")
        missing = replace(op, signer=replace(op.signer, key=replace(key, payload=None)))
        self._encode_rejects("set-options-signer-payload", missing, "payload required")

    def test_signer_key_must_be_32_bytes_and_defined(self) -> None:
        op = _op(_decode(_raw("set-options-all")))
        self._encode_rejects(
            "set-options-all",
            replace(op, signer=replace(op.signer, key=replace(op.signer.key, key=b"\x00" * 31))),
            "32 bytes",
        )
        self._encode_rejects(
            "set-options-all",
            replace(op, signer=replace(op.signer, key=replace(op.signer.key, key_type=9))),
            "unknown SignerKeyType",
        )

    def test_change_trust_limit_out_of_int64_range(self) -> None:
        op = _op(_decode(_raw("change-trust-native")))
        self._encode_rejects(
            "change-trust-native", replace(op, limit=2**63), "ChangeTrustOp.limit"
        )

    def test_change_trust_credit_code_length_is_enforced(self) -> None:
        op = _op(_decode(_raw("change-trust-alphanum4")))
        self._encode_rejects(
            "change-trust-alphanum4",
            replace(op, line=replace(op.line, asset_code=b"USDX1")),
            "4-byte",
        )

    def test_change_trust_pool_fee_must_fit_int32(self) -> None:
        op = _op(_decode(_raw("change-trust-pool-share")))
        bad = replace(op, line=replace(op.line, pool=replace(op.line.pool, fee=2**31)))
        self._encode_rejects("change-trust-pool-share", bad, "fee")

    def test_allow_trust_code_length_and_type_are_enforced(self) -> None:
        op = _op(_decode(_raw("allow-trust-alphanum4")))
        self._encode_rejects(
            "allow-trust-alphanum4", replace(op, asset_code=b"USD"), "must be 4 bytes"
        )
        self._encode_rejects("allow-trust-alphanum4", replace(op, asset_type=0), "AssetCode type")

    def test_create_claimable_balance_rejects_eleven_claimants(self) -> None:
        ten = _op(_decode(_raw("create-claimable-balance-ten")))
        too_many = replace(ten, claimants=ten.claimants + (ten.claimants[0],))
        self._encode_rejects("create-claimable-balance-ten", too_many, "exceeds maximum 10")

    def test_revoke_sponsorship_needs_matching_fields(self) -> None:
        op = _op(_decode(_raw("revoke-account")))
        self._encode_rejects("revoke-account", replace(op, ledger_key=None), "ledger_key required")
        self._encode_rejects("revoke-account", replace(op, revoke_type=2), "RevokeSponsorshipType")
        signer = _op(_decode(_raw("revoke-signer")))
        self._encode_rejects(
            "revoke-signer", replace(signer, signer_key=None), "signer_key required"
        )

    def test_revoke_sponsorship_ledger_key_validation(self) -> None:
        op = _op(_decode(_raw("revoke-offer")))
        bad_id = replace(op, ledger_key=replace(op.ledger_key, offer_id=2**63))
        self._encode_rejects("revoke-offer", bad_id, "offer_id")
        data = _op(_decode(_raw("revoke-data")))
        long_name = replace(data, ledger_key=replace(data.ledger_key, data_name=b"n" * 65))
        self._encode_rejects("revoke-data", long_name, "data_name length 65 exceeds maximum 64")
        ttl = _op(_decode(_raw("revoke-ttl")))
        short = replace(ttl, ledger_key=replace(ttl.ledger_key, hash=b"\x00" * 31))
        self._encode_rejects("revoke-ttl", short, "32 bytes")

    def test_liquidity_pool_id_must_be_32_bytes(self) -> None:
        dep = _op(_decode(_raw("lp-deposit")))
        self._encode_rejects(
            "lp-deposit", replace(dep, pool_id=b"\x66" * 31), "PoolID must be 32 bytes"
        )
        wd = _op(_decode(_raw("lp-withdraw")))
        self._encode_rejects(
            "lp-withdraw", replace(wd, pool_id=b"\x66" * 33), "PoolID must be 32 bytes"
        )

    def test_liquidity_pool_amounts_and_prices_are_validated(self) -> None:
        dep = _op(_decode(_raw("lp-deposit")))
        self._encode_rejects("lp-deposit", replace(dep, max_amount_a=2**63), "maxAmountA")
        # Price validity (d > 0) is not a structural rule; only the int32 range is checked.
        bad_price = replace(dep, max_price=price_xdr.Price(n=1, d=2**31))
        self._encode_rejects("lp-deposit", bad_price, "int32")
        wd = _op(_decode(_raw("lp-withdraw")))
        self._encode_rejects("lp-withdraw", replace(wd, min_amount_b=-(2**63) - 1), "minAmountB")

    def test_wrong_payload_type_is_rejected(self) -> None:
        wd = _op(_decode(_raw("lp-withdraw")))
        self._encode_rejects("lp-deposit", wd, "LiquidityPoolDepositOp required")

    def test_claimant_errors_surface_as_operation_errors(self) -> None:
        self.assertTrue(issubclass(claimant_xdr.ClaimantCodecError, ValueError))


if __name__ == "__main__":
    unittest.main()
