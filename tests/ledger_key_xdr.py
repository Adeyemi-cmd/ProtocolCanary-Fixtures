"""Independent XDR codec for ``LedgerKey``.

Definitions follow ``stellar/stellar-xdr`` v28.0 at commit
``9c9c145953e80990d6ff1ae3a6a973a0ce6d0694``, ``Stellar-ledger-entries.x``:
``union LedgerKey`` (lines 588-651). This module handles XDR structure only.
The ``CONTRACT_DATA`` key's ``SCVal`` is read with :mod:`tests.scval_xdr`.

The AccountID, TrustLineAsset and SCAddress codecs are supplied by the caller so
this module does not import :mod:`tests.xdr_codec`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import scval_xdr


class LedgerKeyCodecError(ValueError):
    """Raised for unsupported or malformed LedgerKey payloads."""


# LedgerEntryType values (Stellar-ledger-entries.x lines 92-103)
LEDGER_KEY_ACCOUNT = 0
LEDGER_KEY_TRUSTLINE = 1
LEDGER_KEY_OFFER = 2
LEDGER_KEY_DATA = 3
LEDGER_KEY_CLAIMABLE_BALANCE = 4
LEDGER_KEY_LIQUIDITY_POOL = 5
LEDGER_KEY_CONTRACT_DATA = 6
LEDGER_KEY_CONTRACT_CODE = 7
LEDGER_KEY_CONFIG_SETTING = 8
LEDGER_KEY_TTL = 9

DATA_NAME_LIMIT = 64  # string64
CLAIMABLE_BALANCE_ID_TYPE_V0 = 0
CONTRACT_DATA_DURABILITY_TEMPORARY = 0
CONTRACT_DATA_DURABILITY_PERSISTENT = 1
# ConfigSettingID values defined by Stellar-contract-config-setting.x lines 373-396 (0-20)
CONFIG_SETTING_ID_MAX = 20
_INT64_MIN, _INT64_MAX = -(2**63), 2**63 - 1


@dataclass(frozen=True)
class LedgerKey:
    """One ``LedgerKey``; only the fields of its ``key_type`` arm are set."""

    key_type: int
    account_id: Any = None  # ACCOUNT, TRUSTLINE, DATA (accountID) and OFFER (sellerID)
    asset: Any = None  # TRUSTLINE: a TrustLineAsset
    offer_id: int | None = None  # OFFER (int64)
    data_name: bytes | None = None  # DATA (string64, kept as raw bytes)
    balance_id: bytes | None = None  # CLAIMABLE_BALANCE, ClaimableBalanceID arm V0 (32 bytes)
    pool_id: bytes | None = None  # LIQUIDITY_POOL (32 bytes)
    contract: Any = None  # CONTRACT_DATA: an SCAddress
    key: tuple | None = None  # CONTRACT_DATA: a tests/scval_xdr.py (kind, payload) tuple
    durability: int | None = None  # CONTRACT_DATA
    hash: bytes | None = None  # CONTRACT_CODE hash and TTL keyHash (32 bytes)
    config_setting_id: int | None = None  # CONFIG_SETTING (ConfigSettingID, 0-20)


def decode_ledger_key(
    reader: Any,
    *,
    decode_account_id: Callable[[Any], Any],
    decode_trustline_asset: Callable[[Any], Any],
    decode_sc_address: Callable[[Any], Any],
) -> LedgerKey:
    key_type = reader.read_int32()
    if key_type == LEDGER_KEY_ACCOUNT:
        return LedgerKey(key_type=key_type, account_id=decode_account_id(reader))
    if key_type == LEDGER_KEY_TRUSTLINE:
        account_id = decode_account_id(reader)
        return LedgerKey(
            key_type=key_type, account_id=account_id, asset=decode_trustline_asset(reader)
        )
    if key_type == LEDGER_KEY_OFFER:
        return LedgerKey(
            key_type=key_type, account_id=decode_account_id(reader), offer_id=reader.read_int64()
        )
    if key_type == LEDGER_KEY_DATA:
        account_id = decode_account_id(reader)
        return LedgerKey(
            key_type=key_type,
            account_id=account_id,
            data_name=reader.read_var_opaque(DATA_NAME_LIMIT),
        )
    if key_type == LEDGER_KEY_CLAIMABLE_BALANCE:
        id_type = reader.read_int32()
        if id_type != CLAIMABLE_BALANCE_ID_TYPE_V0:
            raise LedgerKeyCodecError(f"unknown ClaimableBalanceIDType discriminant: {id_type}")
        return LedgerKey(key_type=key_type, balance_id=reader.read_fixed_opaque(32))
    if key_type == LEDGER_KEY_LIQUIDITY_POOL:
        return LedgerKey(key_type=key_type, pool_id=reader.read_fixed_opaque(32))
    if key_type == LEDGER_KEY_CONTRACT_DATA:
        contract = decode_sc_address(reader)
        try:
            key, reader.pos = scval_xdr.decode_prefix(reader.data, reader.pos)
        except scval_xdr.XdrDecodeError as exc:
            raise LedgerKeyCodecError(f"invalid SCVal in contract data key: {exc}") from None
        durability = reader.read_int32()
        if durability not in (
            CONTRACT_DATA_DURABILITY_TEMPORARY,
            CONTRACT_DATA_DURABILITY_PERSISTENT,
        ):
            raise LedgerKeyCodecError(f"unknown ContractDataDurability discriminant: {durability}")
        return LedgerKey(key_type=key_type, contract=contract, key=key, durability=durability)
    if key_type == LEDGER_KEY_CONTRACT_CODE:
        return LedgerKey(key_type=key_type, hash=reader.read_fixed_opaque(32))
    if key_type == LEDGER_KEY_CONFIG_SETTING:
        setting_id = reader.read_int32()
        if not 0 <= setting_id <= CONFIG_SETTING_ID_MAX:
            raise LedgerKeyCodecError(f"unknown ConfigSettingID discriminant: {setting_id}")
        return LedgerKey(key_type=key_type, config_setting_id=setting_id)
    if key_type == LEDGER_KEY_TTL:
        return LedgerKey(key_type=key_type, hash=reader.read_fixed_opaque(32))
    raise LedgerKeyCodecError(f"unknown LedgerEntryType discriminant: {key_type}")


def _need(value: Any, field: str, key_type: int) -> Any:
    if value is None:
        raise LedgerKeyCodecError(f"{field} required for LedgerEntryType {key_type}")
    return value


def _hash32(value: Any, field: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise LedgerKeyCodecError(f"{field} must be 32 bytes")
    return value


def encode_ledger_key(
    writer: Any,
    key: LedgerKey,
    *,
    encode_account_id: Callable[[Any, Any], None],
    encode_trustline_asset: Callable[[Any, Any], None],
    encode_sc_address: Callable[[Any, Any], None],
) -> None:
    if not isinstance(key, LedgerKey):
        raise LedgerKeyCodecError("LedgerKey required")
    kind = key.key_type
    if kind not in range(LEDGER_KEY_TTL + 1):
        raise LedgerKeyCodecError(f"unknown LedgerEntryType discriminant: {kind}")
    writer.write_int32(kind)
    if kind == LEDGER_KEY_ACCOUNT:
        encode_account_id(writer, _need(key.account_id, "account_id", kind))
    elif kind == LEDGER_KEY_TRUSTLINE:
        encode_account_id(writer, _need(key.account_id, "account_id", kind))
        encode_trustline_asset(writer, _need(key.asset, "asset", kind))
    elif kind == LEDGER_KEY_OFFER:
        encode_account_id(writer, _need(key.account_id, "account_id", kind))
        offer_id = _need(key.offer_id, "offer_id", kind)
        if not _INT64_MIN <= offer_id <= _INT64_MAX:
            raise LedgerKeyCodecError("offer_id is outside the XDR int64 range")
        writer.write_int64(offer_id)
    elif kind == LEDGER_KEY_DATA:
        encode_account_id(writer, _need(key.account_id, "account_id", kind))
        name = _need(key.data_name, "data_name", kind)
        if len(name) > DATA_NAME_LIMIT:
            raise LedgerKeyCodecError(
                f"data_name length {len(name)} exceeds maximum {DATA_NAME_LIMIT}"
            )
        writer.write_var_opaque(name)
    elif kind == LEDGER_KEY_CLAIMABLE_BALANCE:
        writer.write_int32(CLAIMABLE_BALANCE_ID_TYPE_V0)
        writer.write_fixed_opaque(_hash32(key.balance_id, "balance_id"))
    elif kind == LEDGER_KEY_LIQUIDITY_POOL:
        writer.write_fixed_opaque(_hash32(key.pool_id, "pool_id"))
    elif kind == LEDGER_KEY_CONTRACT_DATA:
        encode_sc_address(writer, _need(key.contract, "contract", kind))
        try:
            writer.write_raw(scval_xdr.encode(_need(key.key, "key", kind)))
        except scval_xdr.XdrEncodeError as exc:
            raise LedgerKeyCodecError(f"invalid SCVal in contract data key: {exc}") from None
        if key.durability not in (
            CONTRACT_DATA_DURABILITY_TEMPORARY,
            CONTRACT_DATA_DURABILITY_PERSISTENT,
        ):
            raise LedgerKeyCodecError(
                f"unknown ContractDataDurability discriminant: {key.durability}"
            )
        writer.write_int32(key.durability)
    elif kind == LEDGER_KEY_CONTRACT_CODE:
        writer.write_fixed_opaque(_hash32(key.hash, "hash"))
    elif kind == LEDGER_KEY_CONFIG_SETTING:
        setting_id = _need(key.config_setting_id, "config_setting_id", kind)
        if not 0 <= setting_id <= CONFIG_SETTING_ID_MAX:
            raise LedgerKeyCodecError(f"unknown ConfigSettingID discriminant: {setting_id}")
        writer.write_int32(setting_id)
    else:  # LEDGER_KEY_TTL
        writer.write_fixed_opaque(_hash32(key.hash, "hash"))
