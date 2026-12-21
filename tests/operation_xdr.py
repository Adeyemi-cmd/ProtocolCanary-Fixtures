"""Independent XDR payload codecs for selected Stellar ``OperationBody`` arms.

Definitions follow ``stellar/stellar-xdr`` v28.0 at commit
``9c9c145953e80990d6ff1ae3a6a973a0ce6d0694``, principally
``Stellar-transaction.x``. This module handles XDR structure only. It does not
check transaction validity, authorization, ledger state, or host execution.

The operation dispatch in :mod:`tests.xdr_codec` supplies its existing codecs
for AccountID, MuxedAccount, and Asset (and, for REVOKE_SPONSORSHIP only,
TrustLineAsset and SCAddress, which a LedgerKey can embed). ClaimableBalanceID
and ExtensionPoint unions used here are decoded locally; ManageData pointers and bounded Asset
paths are handled in this module. Keeping operation payloads here avoids
mixing them into the reserved LedgerEntry decoder.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import claimant_xdr, ledger_key_xdr, price_xdr


class OperationCodecError(ValueError):
    """Raised for unsupported or malformed OperationBody payloads."""


# OperationType values from the pinned Protocol 28 XDR definition.
OPERATION_TYPE_CREATE_ACCOUNT = 0
OPERATION_TYPE_PATH_PAYMENT_STRICT_RECEIVE = 2
OPERATION_TYPE_MANAGE_SELL_OFFER = 3
OPERATION_TYPE_CREATE_PASSIVE_SELL_OFFER = 4
OPERATION_TYPE_SET_OPTIONS = 5
OPERATION_TYPE_CHANGE_TRUST = 6
OPERATION_TYPE_ALLOW_TRUST = 7
OPERATION_TYPE_ACCOUNT_MERGE = 8
OPERATION_TYPE_INFLATION = 9
OPERATION_TYPE_MANAGE_DATA = 10
OPERATION_TYPE_BUMP_SEQUENCE = 11
OPERATION_TYPE_MANAGE_BUY_OFFER = 12
OPERATION_TYPE_PATH_PAYMENT_STRICT_SEND = 13
OPERATION_TYPE_CREATE_CLAIMABLE_BALANCE = 14
OPERATION_TYPE_CLAIM_CLAIMABLE_BALANCE = 15
OPERATION_TYPE_BEGIN_SPONSORING_FUTURE_RESERVES = 16
OPERATION_TYPE_END_SPONSORING_FUTURE_RESERVES = 17
OPERATION_TYPE_REVOKE_SPONSORSHIP = 18
OPERATION_TYPE_CLAWBACK = 19
OPERATION_TYPE_CLAWBACK_CLAIMABLE_BALANCE = 20
OPERATION_TYPE_SET_TRUST_LINE_FLAGS = 21
OPERATION_TYPE_LIQUIDITY_POOL_DEPOSIT = 22
OPERATION_TYPE_LIQUIDITY_POOL_WITHDRAW = 23
OPERATION_TYPE_EXTEND_FOOTPRINT_TTL = 25
OPERATION_TYPE_RESTORE_FOOTPRINT = 26

EXTENSION_POINT_V0 = 0
MAX_ASSET_PATH_LENGTH = 5
MAX_DATA_NAME_LENGTH = 64
MAX_DATA_VALUE_LENGTH = 64
MAX_HOME_DOMAIN_LENGTH = 32  # string32
MAX_CLAIMANTS = 10  # Claimant claimants<10>
POOL_ID_LENGTH = 32  # PoolID is a Hash

# AssetType (Stellar-ledger-entries.x lines 24-30)
ASSET_TYPE_NATIVE = 0
ASSET_TYPE_CREDIT_ALPHANUM4 = 1
ASSET_TYPE_CREDIT_ALPHANUM12 = 2
ASSET_TYPE_POOL_SHARE = 3
LIQUIDITY_POOL_CONSTANT_PRODUCT = 0

# SignerKeyType (Stellar-types.x lines 45-51)
SIGNER_KEY_TYPE_ED25519 = 0
SIGNER_KEY_TYPE_PRE_AUTH_TX = 1
SIGNER_KEY_TYPE_HASH_X = 2
SIGNER_KEY_TYPE_ED25519_SIGNED_PAYLOAD = 3
MAX_SIGNED_PAYLOAD_LENGTH = 64

# RevokeSponsorshipType (Stellar-transaction.x lines 384-388)
REVOKE_SPONSORSHIP_LEDGER_ENTRY = 0
REVOKE_SPONSORSHIP_SIGNER = 1
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1
_INT32_MIN = -(1 << 31)
_INT32_MAX = (1 << 31) - 1
_UINT32_MAX = (1 << 32) - 1


@dataclass(frozen=True)
class CreateAccountOp:
    destination: Any  # AccountID, decoded by the shared PublicKey codec
    starting_balance: int  # int64


@dataclass(frozen=True)
class PathPaymentStrictReceiveOp:
    send_asset: Any
    send_max: int  # int64
    destination: Any  # MuxedAccount
    dest_asset: Any
    dest_amount: int  # int64
    path: list[Any]  # Asset<5>


@dataclass(frozen=True)
class ManageSellOfferOp:
    selling: Any  # Asset
    buying: Any  # Asset
    amount: int  # int64
    price: price_xdr.Price
    offer_id: int  # int64; XDR field name is offerID


@dataclass(frozen=True)
class CreatePassiveSellOfferOp:
    selling: Any  # Asset
    buying: Any  # Asset
    amount: int  # int64
    price: price_xdr.Price


@dataclass(frozen=True)
class AccountMergeOp:
    destination: Any  # MuxedAccount, decoded by the shared account codec


@dataclass(frozen=True)
class InflationOp:
    """The Protocol 28 INFLATION arm has no payload fields."""


@dataclass(frozen=True)
class ManageDataOp:
    data_name: str  # string64
    data_value: bytes | None  # DataValue*; opaque<64>


@dataclass(frozen=True)
class BumpSequenceOp:
    bump_to: int  # SequenceNumber, XDR int64


@dataclass(frozen=True)
class ManageBuyOfferOp:
    selling: Any  # Asset
    buying: Any  # Asset
    buy_amount: int  # int64; XDR field name is buyAmount
    price: price_xdr.Price
    offer_id: int  # int64; XDR field name is offerID


@dataclass(frozen=True)
class PathPaymentStrictSendOp:
    send_asset: Any
    send_amount: int  # int64
    destination: Any  # MuxedAccount
    dest_asset: Any
    dest_min: int  # int64
    path: list[Any]  # Asset<5>


@dataclass(frozen=True)
class ClaimableBalanceID:
    id_type: int  # ClaimableBalanceIDType; V0 only
    v0: bytes  # Hash, exactly 32 bytes


@dataclass(frozen=True)
class ClaimClaimableBalanceOp:
    balance_id: ClaimableBalanceID


@dataclass(frozen=True)
class BeginSponsoringFutureReservesOp:
    sponsored_id: Any  # AccountID, decoded by the shared PublicKey codec


@dataclass(frozen=True)
class EndSponsoringFutureReservesOp:
    """The Protocol 28 END_SPONSORING_FUTURE_RESERVES arm is void."""


@dataclass(frozen=True)
class ClawbackOp:
    asset: Any
    from_account: Any  # MuxedAccount; XDR field name is ``from``
    amount: int  # int64


@dataclass(frozen=True)
class ClawbackClaimableBalanceOp:
    balance_id: ClaimableBalanceID


@dataclass(frozen=True)
class SetTrustLineFlagsOp:
    trustor: Any  # AccountID, decoded by the shared PublicKey codec
    asset: Any  # Asset, not TrustLineAsset
    clear_flags: int  # uint32
    set_flags: int  # uint32


@dataclass(frozen=True)
class ExtendFootprintTTLOp:
    extension_type: int  # ExtensionPoint union discriminant; V0 only
    extend_to: int  # uint32


@dataclass(frozen=True)
class RestoreFootprintOp:
    extension_type: int  # ExtensionPoint union discriminant; V0 only


@dataclass(frozen=True)
class SignerKey:
    key_type: int  # SignerKeyType
    key: bytes  # 32 bytes
    payload: bytes | None = None  # up to 64 bytes, for the signed-payload arm only


@dataclass(frozen=True)
class Signer:
    key: SignerKey
    weight: int  # uint32


@dataclass(frozen=True)
class SetOptionsOp:
    inflation_dest: Any | None  # AccountID
    clear_flags: int | None  # uint32
    set_flags: int | None  # uint32
    master_weight: int | None  # uint32
    low_threshold: int | None  # uint32
    med_threshold: int | None  # uint32
    high_threshold: int | None  # uint32
    home_domain: str | None  # string32
    signer: Signer | None


@dataclass(frozen=True)
class LiquidityPoolConstantProductParameters:
    asset_a: Any  # Asset
    asset_b: Any  # Asset
    fee: int  # int32, basis points


@dataclass(frozen=True)
class ChangeTrustAsset:
    asset_type: int  # AssetType: native, alphanum4, alphanum12 or pool share
    asset_code: bytes | None = None  # 4 or 12 bytes, for the two credit arms
    issuer: Any | None = None  # AccountID, for the two credit arms
    pool: LiquidityPoolConstantProductParameters | None = None  # for ASSET_TYPE_POOL_SHARE


@dataclass(frozen=True)
class ChangeTrustOp:
    line: ChangeTrustAsset
    limit: int  # int64


@dataclass(frozen=True)
class AllowTrustOp:
    trustor: Any  # AccountID
    asset_type: int  # AssetType: ASSET_TYPE_CREDIT_ALPHANUM4 or ASSET_TYPE_CREDIT_ALPHANUM12
    asset_code: bytes  # 4 or 12 bytes
    authorize: int  # uint32


@dataclass(frozen=True)
class CreateClaimableBalanceOp:
    asset: Any  # Asset
    amount: int  # int64
    claimants: tuple  # claimant_xdr.Claimant values, at most 10


@dataclass(frozen=True)
class RevokeSponsorshipOp:
    revoke_type: int  # RevokeSponsorshipType
    ledger_key: ledger_key_xdr.LedgerKey | None = None  # for REVOKE_SPONSORSHIP_LEDGER_ENTRY
    account_id: Any | None = None  # AccountID, for REVOKE_SPONSORSHIP_SIGNER
    signer_key: SignerKey | None = None  # for REVOKE_SPONSORSHIP_SIGNER


@dataclass(frozen=True)
class LiquidityPoolDepositOp:
    pool_id: bytes  # PoolID, 32 bytes
    max_amount_a: int  # int64
    max_amount_b: int  # int64
    min_price: price_xdr.Price
    max_price: price_xdr.Price


@dataclass(frozen=True)
class LiquidityPoolWithdrawOp:
    pool_id: bytes  # PoolID, 32 bytes
    amount: int  # int64
    min_amount_a: int  # int64
    min_amount_b: int  # int64


_SUPPORTED_OPERATION_TYPES = frozenset(
    {
        OPERATION_TYPE_CREATE_ACCOUNT,
        OPERATION_TYPE_SET_OPTIONS,
        OPERATION_TYPE_CHANGE_TRUST,
        OPERATION_TYPE_ALLOW_TRUST,
        OPERATION_TYPE_CREATE_CLAIMABLE_BALANCE,
        OPERATION_TYPE_REVOKE_SPONSORSHIP,
        OPERATION_TYPE_LIQUIDITY_POOL_DEPOSIT,
        OPERATION_TYPE_LIQUIDITY_POOL_WITHDRAW,
        OPERATION_TYPE_PATH_PAYMENT_STRICT_RECEIVE,
        OPERATION_TYPE_MANAGE_SELL_OFFER,
        OPERATION_TYPE_CREATE_PASSIVE_SELL_OFFER,
        OPERATION_TYPE_ACCOUNT_MERGE,
        OPERATION_TYPE_INFLATION,
        OPERATION_TYPE_MANAGE_DATA,
        OPERATION_TYPE_BUMP_SEQUENCE,
        OPERATION_TYPE_MANAGE_BUY_OFFER,
        OPERATION_TYPE_PATH_PAYMENT_STRICT_SEND,
        OPERATION_TYPE_CLAIM_CLAIMABLE_BALANCE,
        OPERATION_TYPE_BEGIN_SPONSORING_FUTURE_RESERVES,
        OPERATION_TYPE_END_SPONSORING_FUTURE_RESERVES,
        OPERATION_TYPE_CLAWBACK,
        OPERATION_TYPE_CLAWBACK_CLAIMABLE_BALANCE,
        OPERATION_TYPE_SET_TRUST_LINE_FLAGS,
        OPERATION_TYPE_EXTEND_FOOTPRINT_TTL,
        OPERATION_TYPE_RESTORE_FOOTPRINT,
    }
)


def supports_operation_type(operation_type: int) -> bool:
    """Return whether this module implements the complete selected arm."""
    return operation_type in _SUPPORTED_OPERATION_TYPES


def _read_extension_point(reader: Any) -> int:
    extension_type = reader.read_int32()
    if extension_type != EXTENSION_POINT_V0:
        raise OperationCodecError(f"unknown ExtensionPoint discriminant: {extension_type}")
    return extension_type


def _write_extension_point(writer: Any, extension_type: int) -> None:
    if extension_type != EXTENSION_POINT_V0:
        raise OperationCodecError(f"unknown ExtensionPoint discriminant: {extension_type}")
    writer.write_int32(extension_type)


def _decode_claimable_balance_id(reader: Any) -> ClaimableBalanceID:
    id_type = reader.read_int32()
    if id_type != 0:
        raise OperationCodecError(f"unknown ClaimableBalanceIDType discriminant: {id_type}")
    return ClaimableBalanceID(id_type=id_type, v0=reader.read_fixed_opaque(32))


def _encode_claimable_balance_id(writer: Any, balance_id: ClaimableBalanceID) -> None:
    if not isinstance(balance_id, ClaimableBalanceID):
        raise OperationCodecError("ClaimableBalanceID required for this operation")
    if balance_id.id_type != 0:
        raise OperationCodecError(
            f"unknown ClaimableBalanceIDType discriminant: {balance_id.id_type}"
        )
    if len(balance_id.v0) != 32:
        raise OperationCodecError("ClaimableBalanceID v0 hash must be 32 bytes")
    writer.write_int32(balance_id.id_type)
    writer.write_fixed_opaque(balance_id.v0)


def _decode_asset_path(reader: Any, decode_asset: Callable[[Any], Any]) -> list[Any]:
    length = reader.read_uint32()
    if length > MAX_ASSET_PATH_LENGTH:
        raise OperationCodecError(
            f"Asset path length {length} exceeds maximum {MAX_ASSET_PATH_LENGTH}"
        )
    return [decode_asset(reader) for _ in range(length)]


def _encode_asset_path(
    writer: Any, path: list[Any], encode_asset: Callable[[Any, Any], None]
) -> None:
    if not isinstance(path, (list, tuple)):
        raise OperationCodecError("Asset path must be a list or tuple")
    if len(path) > MAX_ASSET_PATH_LENGTH:
        raise OperationCodecError(
            f"Asset path length {len(path)} exceeds maximum {MAX_ASSET_PATH_LENGTH}"
        )
    writer.write_uint32(len(path))
    for asset in path:
        encode_asset(writer, asset)


def _decode_manage_data(reader: Any) -> ManageDataOp:
    data_name = reader.read_string(max_length=MAX_DATA_NAME_LENGTH)
    pointer = reader.read_int32()
    if pointer == 0:
        data_value = None
    elif pointer == 1:
        data_value = reader.read_var_opaque(max_length=MAX_DATA_VALUE_LENGTH)
    else:
        raise OperationCodecError(
            f"invalid ManageDataOp.dataValue pointer discriminant: {pointer}"
        )
    return ManageDataOp(data_name=data_name, data_value=data_value)


def _encode_manage_data(writer: Any, value: ManageDataOp) -> None:
    writer.write_string(value.data_name, max_length=MAX_DATA_NAME_LENGTH)
    if value.data_value is None:
        writer.write_int32(0)
    else:
        if not isinstance(value.data_value, bytes):
            raise OperationCodecError("ManageDataOp.dataValue must be bytes or None")
        if len(value.data_value) > MAX_DATA_VALUE_LENGTH:
            raise OperationCodecError(
                f"ManageDataOp.dataValue length {len(value.data_value)} exceeds maximum "
                f"{MAX_DATA_VALUE_LENGTH}"
            )
        writer.write_int32(1)
        writer.write_var_opaque(value.data_value, max_length=MAX_DATA_VALUE_LENGTH)


def _read_optional(reader: Any, field_name: str) -> bool:
    flag = reader.read_int32()
    if flag not in (0, 1):
        raise OperationCodecError(f"invalid optional presence flag for {field_name}: {flag}")
    return flag == 1


def _decode_signer_key(reader: Any) -> SignerKey:
    key_type = reader.read_int32()
    if key_type in (
        SIGNER_KEY_TYPE_ED25519,
        SIGNER_KEY_TYPE_PRE_AUTH_TX,
        SIGNER_KEY_TYPE_HASH_X,
    ):
        return SignerKey(key_type=key_type, key=reader.read_fixed_opaque(32))
    if key_type == SIGNER_KEY_TYPE_ED25519_SIGNED_PAYLOAD:
        key = reader.read_fixed_opaque(32)
        payload = reader.read_var_opaque(MAX_SIGNED_PAYLOAD_LENGTH)
        return SignerKey(key_type=key_type, key=key, payload=payload)
    raise OperationCodecError(f"unknown SignerKeyType discriminant: {key_type}")


def _encode_signer_key(writer: Any, signer_key: SignerKey) -> None:
    if not isinstance(signer_key, SignerKey):
        raise OperationCodecError("SignerKey required")
    if signer_key.key_type not in (
        SIGNER_KEY_TYPE_ED25519,
        SIGNER_KEY_TYPE_PRE_AUTH_TX,
        SIGNER_KEY_TYPE_HASH_X,
        SIGNER_KEY_TYPE_ED25519_SIGNED_PAYLOAD,
    ):
        raise OperationCodecError(f"unknown SignerKeyType discriminant: {signer_key.key_type}")
    if len(signer_key.key) != 32:
        raise OperationCodecError("SignerKey key must be 32 bytes")
    writer.write_int32(signer_key.key_type)
    writer.write_fixed_opaque(signer_key.key)
    if signer_key.key_type == SIGNER_KEY_TYPE_ED25519_SIGNED_PAYLOAD:
        if signer_key.payload is None:
            raise OperationCodecError(
                "payload required for SIGNER_KEY_TYPE_ED25519_SIGNED_PAYLOAD"
            )
        if len(signer_key.payload) > MAX_SIGNED_PAYLOAD_LENGTH:
            raise OperationCodecError(
                f"signed payload length {len(signer_key.payload)} exceeds maximum "
                f"{MAX_SIGNED_PAYLOAD_LENGTH}"
            )
        writer.write_var_opaque(signer_key.payload)


def _decode_set_options(reader: Any, decode_account_id: Callable[[Any], Any]) -> SetOptionsOp:
    inflation_dest = decode_account_id(reader) if _read_optional(reader, "inflationDest") else None
    clear_flags = reader.read_uint32() if _read_optional(reader, "clearFlags") else None
    set_flags = reader.read_uint32() if _read_optional(reader, "setFlags") else None
    master_weight = reader.read_uint32() if _read_optional(reader, "masterWeight") else None
    low_threshold = reader.read_uint32() if _read_optional(reader, "lowThreshold") else None
    med_threshold = reader.read_uint32() if _read_optional(reader, "medThreshold") else None
    high_threshold = reader.read_uint32() if _read_optional(reader, "highThreshold") else None
    home_domain = (
        reader.read_string(MAX_HOME_DOMAIN_LENGTH)
        if _read_optional(reader, "homeDomain")
        else None
    )
    signer = None
    if _read_optional(reader, "signer"):
        key = _decode_signer_key(reader)
        signer = Signer(key=key, weight=reader.read_uint32())
    return SetOptionsOp(
        inflation_dest=inflation_dest,
        clear_flags=clear_flags,
        set_flags=set_flags,
        master_weight=master_weight,
        low_threshold=low_threshold,
        med_threshold=med_threshold,
        high_threshold=high_threshold,
        home_domain=home_domain,
        signer=signer,
    )


def _write_optional_uint32(writer: Any, value: int | None, field_name: str) -> None:
    writer.write_int32(0 if value is None else 1)
    if value is not None:
        _write_uint32(writer, value, field_name)


def _encode_set_options(
    writer: Any, value: SetOptionsOp, encode_account_id: Callable[[Any, Any], None]
) -> None:
    writer.write_int32(0 if value.inflation_dest is None else 1)
    if value.inflation_dest is not None:
        encode_account_id(writer, value.inflation_dest)
    _write_optional_uint32(writer, value.clear_flags, "SetOptionsOp.clearFlags")
    _write_optional_uint32(writer, value.set_flags, "SetOptionsOp.setFlags")
    _write_optional_uint32(writer, value.master_weight, "SetOptionsOp.masterWeight")
    _write_optional_uint32(writer, value.low_threshold, "SetOptionsOp.lowThreshold")
    _write_optional_uint32(writer, value.med_threshold, "SetOptionsOp.medThreshold")
    _write_optional_uint32(writer, value.high_threshold, "SetOptionsOp.highThreshold")
    writer.write_int32(0 if value.home_domain is None else 1)
    if value.home_domain is not None:
        if len(value.home_domain.encode("utf-8")) > MAX_HOME_DOMAIN_LENGTH:
            raise OperationCodecError(
                f"SetOptionsOp.homeDomain exceeds maximum length {MAX_HOME_DOMAIN_LENGTH}"
            )
        writer.write_string(value.home_domain)
    writer.write_int32(0 if value.signer is None else 1)
    if value.signer is not None:
        _encode_signer_key(writer, value.signer.key)
        _write_uint32(writer, value.signer.weight, "Signer.weight")


def _decode_change_trust_asset(
    reader: Any, decode_account_id: Callable[[Any], Any], decode_asset: Callable[[Any], Any]
) -> ChangeTrustAsset:
    asset_type = reader.read_int32()
    if asset_type == ASSET_TYPE_NATIVE:
        return ChangeTrustAsset(asset_type=asset_type)
    if asset_type in (ASSET_TYPE_CREDIT_ALPHANUM4, ASSET_TYPE_CREDIT_ALPHANUM12):
        length = 4 if asset_type == ASSET_TYPE_CREDIT_ALPHANUM4 else 12
        code = reader.read_fixed_opaque(length)
        return ChangeTrustAsset(
            asset_type=asset_type, asset_code=code, issuer=decode_account_id(reader)
        )
    if asset_type == ASSET_TYPE_POOL_SHARE:
        pool_type = reader.read_int32()
        if pool_type != LIQUIDITY_POOL_CONSTANT_PRODUCT:
            raise OperationCodecError(f"unknown LiquidityPoolType discriminant: {pool_type}")
        return ChangeTrustAsset(
            asset_type=asset_type,
            pool=LiquidityPoolConstantProductParameters(
                asset_a=decode_asset(reader),
                asset_b=decode_asset(reader),
                fee=reader.read_int32(),
            ),
        )
    raise OperationCodecError(f"unknown AssetType discriminant: {asset_type}")


def _encode_change_trust_asset(
    writer: Any,
    line: ChangeTrustAsset,
    encode_account_id: Callable[[Any, Any], None],
    encode_asset: Callable[[Any, Any], None],
) -> None:
    if not isinstance(line, ChangeTrustAsset):
        raise OperationCodecError("ChangeTrustAsset required for ChangeTrustOp.line")
    if line.asset_type == ASSET_TYPE_NATIVE:
        writer.write_int32(line.asset_type)
    elif line.asset_type in (ASSET_TYPE_CREDIT_ALPHANUM4, ASSET_TYPE_CREDIT_ALPHANUM12):
        length = 4 if line.asset_type == ASSET_TYPE_CREDIT_ALPHANUM4 else 12
        if line.asset_code is None or len(line.asset_code) != length or line.issuer is None:
            raise OperationCodecError(f"a {length}-byte asset_code and an issuer are required")
        writer.write_int32(line.asset_type)
        writer.write_fixed_opaque(line.asset_code)
        encode_account_id(writer, line.issuer)
    elif line.asset_type == ASSET_TYPE_POOL_SHARE:
        if line.pool is None:
            raise OperationCodecError("pool required for ASSET_TYPE_POOL_SHARE")
        if not _INT32_MIN <= line.pool.fee <= _INT32_MAX:
            raise OperationCodecError(
                "LiquidityPoolConstantProductParameters.fee is outside int32"
            )
        writer.write_int32(line.asset_type)
        writer.write_int32(LIQUIDITY_POOL_CONSTANT_PRODUCT)
        encode_asset(writer, line.pool.asset_a)
        encode_asset(writer, line.pool.asset_b)
        writer.write_int32(line.pool.fee)
    else:
        raise OperationCodecError(f"unknown AssetType discriminant: {line.asset_type}")


def _decode_allow_trust(reader: Any, decode_account_id: Callable[[Any], Any]) -> AllowTrustOp:
    trustor = decode_account_id(reader)
    asset_type = reader.read_int32()
    if asset_type == ASSET_TYPE_CREDIT_ALPHANUM4:
        code = reader.read_fixed_opaque(4)
    elif asset_type == ASSET_TYPE_CREDIT_ALPHANUM12:
        code = reader.read_fixed_opaque(12)
    else:
        raise OperationCodecError(f"unknown AssetCode type discriminant: {asset_type}")
    return AllowTrustOp(
        trustor=trustor, asset_type=asset_type, asset_code=code, authorize=reader.read_uint32()
    )


def _decode_pool_id(reader: Any) -> bytes:
    return reader.read_fixed_opaque(POOL_ID_LENGTH)


def _write_pool_id(writer: Any, pool_id: bytes) -> None:
    if not isinstance(pool_id, bytes) or len(pool_id) != POOL_ID_LENGTH:
        raise OperationCodecError("PoolID must be 32 bytes")
    writer.write_fixed_opaque(pool_id)


def decode_operation_body(
    reader: Any,
    operation_type: int,
    *,
    decode_account_id: Callable[[Any], Any],
    decode_muxed_account: Callable[[Any], Any],
    decode_asset: Callable[[Any], Any],
    decode_trustline_asset: Callable[[Any], Any] | None = None,
    decode_sc_address: Callable[[Any], Any] | None = None,
) -> Any:
    """Decode a selected OperationBody arm after its discriminant was read.

    ``decode_trustline_asset`` and ``decode_sc_address`` are only needed for
    ``REVOKE_SPONSORSHIP``, whose ``LedgerKey`` can name either.
    """
    if operation_type == OPERATION_TYPE_CREATE_ACCOUNT:
        return CreateAccountOp(
            destination=decode_account_id(reader), starting_balance=reader.read_int64()
        )
    if operation_type == OPERATION_TYPE_PATH_PAYMENT_STRICT_RECEIVE:
        return PathPaymentStrictReceiveOp(
            send_asset=decode_asset(reader),
            send_max=reader.read_int64(),
            destination=decode_muxed_account(reader),
            dest_asset=decode_asset(reader),
            dest_amount=reader.read_int64(),
            path=_decode_asset_path(reader, decode_asset),
        )
    if operation_type == OPERATION_TYPE_MANAGE_SELL_OFFER:
        return ManageSellOfferOp(
            selling=decode_asset(reader),
            buying=decode_asset(reader),
            amount=reader.read_int64(),
            price=price_xdr.decode_price(reader),
            offer_id=reader.read_int64(),
        )
    if operation_type == OPERATION_TYPE_CREATE_PASSIVE_SELL_OFFER:
        return CreatePassiveSellOfferOp(
            selling=decode_asset(reader),
            buying=decode_asset(reader),
            amount=reader.read_int64(),
            price=price_xdr.decode_price(reader),
        )
    if operation_type == OPERATION_TYPE_SET_OPTIONS:
        return _decode_set_options(reader, decode_account_id)
    if operation_type == OPERATION_TYPE_CHANGE_TRUST:
        return ChangeTrustOp(
            line=_decode_change_trust_asset(reader, decode_account_id, decode_asset),
            limit=reader.read_int64(),
        )
    if operation_type == OPERATION_TYPE_ALLOW_TRUST:
        return _decode_allow_trust(reader, decode_account_id)
    if operation_type == OPERATION_TYPE_CREATE_CLAIMABLE_BALANCE:
        asset = decode_asset(reader)
        amount = reader.read_int64()
        count = reader.read_uint32()
        if count > MAX_CLAIMANTS:
            raise OperationCodecError(
                f"claimants length prefix {count} exceeds maximum {MAX_CLAIMANTS}"
            )
        try:
            claimants = tuple(
                claimant_xdr.decode_claimant(reader, decode_account_id) for _ in range(count)
            )
        except claimant_xdr.ClaimantCodecError as exc:
            raise OperationCodecError(str(exc)) from None
        return CreateClaimableBalanceOp(asset=asset, amount=amount, claimants=claimants)
    if operation_type == OPERATION_TYPE_REVOKE_SPONSORSHIP:
        revoke_type = reader.read_int32()
        if revoke_type == REVOKE_SPONSORSHIP_LEDGER_ENTRY:
            if decode_trustline_asset is None or decode_sc_address is None:
                raise OperationCodecError("LedgerKey codecs are required for REVOKE_SPONSORSHIP")
            try:
                ledger_key = ledger_key_xdr.decode_ledger_key(
                    reader,
                    decode_account_id=decode_account_id,
                    decode_trustline_asset=decode_trustline_asset,
                    decode_sc_address=decode_sc_address,
                )
            except ledger_key_xdr.LedgerKeyCodecError as exc:
                raise OperationCodecError(str(exc)) from None
            return RevokeSponsorshipOp(revoke_type=revoke_type, ledger_key=ledger_key)
        if revoke_type == REVOKE_SPONSORSHIP_SIGNER:
            account_id = decode_account_id(reader)
            return RevokeSponsorshipOp(
                revoke_type=revoke_type,
                account_id=account_id,
                signer_key=_decode_signer_key(reader),
            )
        raise OperationCodecError(f"unknown RevokeSponsorshipType discriminant: {revoke_type}")
    if operation_type == OPERATION_TYPE_LIQUIDITY_POOL_DEPOSIT:
        return LiquidityPoolDepositOp(
            pool_id=_decode_pool_id(reader),
            max_amount_a=reader.read_int64(),
            max_amount_b=reader.read_int64(),
            min_price=price_xdr.decode_price(reader),
            max_price=price_xdr.decode_price(reader),
        )
    if operation_type == OPERATION_TYPE_LIQUIDITY_POOL_WITHDRAW:
        return LiquidityPoolWithdrawOp(
            pool_id=_decode_pool_id(reader),
            amount=reader.read_int64(),
            min_amount_a=reader.read_int64(),
            min_amount_b=reader.read_int64(),
        )
    if operation_type == OPERATION_TYPE_ACCOUNT_MERGE:
        return AccountMergeOp(destination=decode_muxed_account(reader))
    if operation_type == OPERATION_TYPE_INFLATION:
        return InflationOp()
    if operation_type == OPERATION_TYPE_MANAGE_DATA:
        return _decode_manage_data(reader)
    if operation_type == OPERATION_TYPE_BUMP_SEQUENCE:
        return BumpSequenceOp(bump_to=reader.read_int64())
    if operation_type == OPERATION_TYPE_MANAGE_BUY_OFFER:
        return ManageBuyOfferOp(
            selling=decode_asset(reader),
            buying=decode_asset(reader),
            buy_amount=reader.read_int64(),
            price=price_xdr.decode_price(reader),
            offer_id=reader.read_int64(),
        )
    if operation_type == OPERATION_TYPE_PATH_PAYMENT_STRICT_SEND:
        return PathPaymentStrictSendOp(
            send_asset=decode_asset(reader),
            send_amount=reader.read_int64(),
            destination=decode_muxed_account(reader),
            dest_asset=decode_asset(reader),
            dest_min=reader.read_int64(),
            path=_decode_asset_path(reader, decode_asset),
        )
    if operation_type == OPERATION_TYPE_CLAIM_CLAIMABLE_BALANCE:
        return ClaimClaimableBalanceOp(balance_id=_decode_claimable_balance_id(reader))
    if operation_type == OPERATION_TYPE_BEGIN_SPONSORING_FUTURE_RESERVES:
        return BeginSponsoringFutureReservesOp(sponsored_id=decode_account_id(reader))
    if operation_type == OPERATION_TYPE_END_SPONSORING_FUTURE_RESERVES:
        return EndSponsoringFutureReservesOp()
    if operation_type == OPERATION_TYPE_CLAWBACK:
        return ClawbackOp(
            asset=decode_asset(reader),
            from_account=decode_muxed_account(reader),
            amount=reader.read_int64(),
        )
    if operation_type == OPERATION_TYPE_CLAWBACK_CLAIMABLE_BALANCE:
        return ClawbackClaimableBalanceOp(balance_id=_decode_claimable_balance_id(reader))
    if operation_type == OPERATION_TYPE_SET_TRUST_LINE_FLAGS:
        return SetTrustLineFlagsOp(
            trustor=decode_account_id(reader),
            asset=decode_asset(reader),
            clear_flags=reader.read_uint32(),
            set_flags=reader.read_uint32(),
        )
    if operation_type == OPERATION_TYPE_EXTEND_FOOTPRINT_TTL:
        return ExtendFootprintTTLOp(
            extension_type=_read_extension_point(reader),
            extend_to=reader.read_uint32(),
        )
    if operation_type == OPERATION_TYPE_RESTORE_FOOTPRINT:
        return RestoreFootprintOp(extension_type=_read_extension_point(reader))
    raise OperationCodecError(
        f"unsupported OperationType arm: {operation_type} is not implemented by the "
        "independent codec"
    )


def _require_payload(operation_type: int, payload: Any, expected_type: type) -> Any:
    if not isinstance(payload, expected_type):
        raise OperationCodecError(
            f"{expected_type.__name__} required for OperationType {operation_type}"
        )
    return payload


def _write_int64(writer: Any, value: int, field_name: str) -> None:
    if type(value) is not int:
        raise OperationCodecError(f"{field_name} must be a signed int64 integer")
    if not _INT64_MIN <= value <= _INT64_MAX:
        raise OperationCodecError(f"{field_name} is outside the XDR int64 range")
    writer.write_int64(value)


def _write_price(writer: Any, price: price_xdr.Price) -> None:
    try:
        price_xdr.encode_price(writer, price)
    except price_xdr.PriceCodecError as exc:
        raise OperationCodecError(str(exc)) from None


def _write_uint32(writer: Any, value: int, field_name: str) -> None:
    if type(value) is not int:
        raise OperationCodecError(f"{field_name} must be an unsigned uint32 integer")
    if not 0 <= value <= _UINT32_MAX:
        raise OperationCodecError(f"{field_name} is outside the XDR uint32 range")
    writer.write_uint32(value)


def encode_operation_body(
    writer: Any,
    operation_type: int,
    payload: Any,
    *,
    encode_account_id: Callable[[Any, Any], None],
    encode_muxed_account: Callable[[Any, Any], None],
    encode_asset: Callable[[Any, Any], None],
    encode_trustline_asset: Callable[[Any, Any], None] | None = None,
    encode_sc_address: Callable[[Any, Any], None] | None = None,
) -> None:
    """Encode a selected OperationBody arm; the caller writes its discriminant.

    ``encode_trustline_asset`` and ``encode_sc_address`` are only needed for
    ``REVOKE_SPONSORSHIP``.
    """
    if operation_type == OPERATION_TYPE_CREATE_ACCOUNT:
        value = _require_payload(operation_type, payload, CreateAccountOp)
        encode_account_id(writer, value.destination)
        _write_int64(writer, value.starting_balance, "CreateAccountOp.startingBalance")
        return
    if operation_type == OPERATION_TYPE_PATH_PAYMENT_STRICT_RECEIVE:
        value = _require_payload(operation_type, payload, PathPaymentStrictReceiveOp)
        encode_asset(writer, value.send_asset)
        _write_int64(writer, value.send_max, "PathPaymentStrictReceiveOp.sendMax")
        encode_muxed_account(writer, value.destination)
        encode_asset(writer, value.dest_asset)
        _write_int64(writer, value.dest_amount, "PathPaymentStrictReceiveOp.destAmount")
        _encode_asset_path(writer, value.path, encode_asset)
        return
    if operation_type == OPERATION_TYPE_MANAGE_SELL_OFFER:
        value = _require_payload(operation_type, payload, ManageSellOfferOp)
        encode_asset(writer, value.selling)
        encode_asset(writer, value.buying)
        _write_int64(writer, value.amount, "ManageSellOfferOp.amount")
        _write_price(writer, value.price)
        _write_int64(writer, value.offer_id, "ManageSellOfferOp.offerID")
        return
    if operation_type == OPERATION_TYPE_CREATE_PASSIVE_SELL_OFFER:
        value = _require_payload(operation_type, payload, CreatePassiveSellOfferOp)
        encode_asset(writer, value.selling)
        encode_asset(writer, value.buying)
        _write_int64(writer, value.amount, "CreatePassiveSellOfferOp.amount")
        _write_price(writer, value.price)
        return
    if operation_type == OPERATION_TYPE_SET_OPTIONS:
        value = _require_payload(operation_type, payload, SetOptionsOp)
        _encode_set_options(writer, value, encode_account_id)
        return
    if operation_type == OPERATION_TYPE_CHANGE_TRUST:
        value = _require_payload(operation_type, payload, ChangeTrustOp)
        _encode_change_trust_asset(writer, value.line, encode_account_id, encode_asset)
        _write_int64(writer, value.limit, "ChangeTrustOp.limit")
        return
    if operation_type == OPERATION_TYPE_ALLOW_TRUST:
        value = _require_payload(operation_type, payload, AllowTrustOp)
        if value.asset_type not in (ASSET_TYPE_CREDIT_ALPHANUM4, ASSET_TYPE_CREDIT_ALPHANUM12):
            raise OperationCodecError(f"unknown AssetCode type discriminant: {value.asset_type}")
        length = 4 if value.asset_type == ASSET_TYPE_CREDIT_ALPHANUM4 else 12
        if len(value.asset_code) != length:
            raise OperationCodecError(f"AllowTrustOp.asset_code must be {length} bytes")
        encode_account_id(writer, value.trustor)
        writer.write_int32(value.asset_type)
        writer.write_fixed_opaque(value.asset_code)
        _write_uint32(writer, value.authorize, "AllowTrustOp.authorize")
        return
    if operation_type == OPERATION_TYPE_CREATE_CLAIMABLE_BALANCE:
        value = _require_payload(operation_type, payload, CreateClaimableBalanceOp)
        if len(value.claimants) > MAX_CLAIMANTS:
            raise OperationCodecError(
                f"claimants length {len(value.claimants)} exceeds maximum {MAX_CLAIMANTS}"
            )
        encode_asset(writer, value.asset)
        _write_int64(writer, value.amount, "CreateClaimableBalanceOp.amount")
        writer.write_uint32(len(value.claimants))
        try:
            for claimant in value.claimants:
                claimant_xdr.encode_claimant(writer, claimant, encode_account_id)
        except claimant_xdr.ClaimantCodecError as exc:
            raise OperationCodecError(str(exc)) from None
        return
    if operation_type == OPERATION_TYPE_REVOKE_SPONSORSHIP:
        value = _require_payload(operation_type, payload, RevokeSponsorshipOp)
        if value.revoke_type == REVOKE_SPONSORSHIP_LEDGER_ENTRY:
            if encode_trustline_asset is None or encode_sc_address is None:
                raise OperationCodecError("LedgerKey codecs are required for REVOKE_SPONSORSHIP")
            if value.ledger_key is None:
                raise OperationCodecError(
                    "ledger_key required for REVOKE_SPONSORSHIP_LEDGER_ENTRY"
                )
            writer.write_int32(value.revoke_type)
            try:
                ledger_key_xdr.encode_ledger_key(
                    writer,
                    value.ledger_key,
                    encode_account_id=encode_account_id,
                    encode_trustline_asset=encode_trustline_asset,
                    encode_sc_address=encode_sc_address,
                )
            except ledger_key_xdr.LedgerKeyCodecError as exc:
                raise OperationCodecError(str(exc)) from None
        elif value.revoke_type == REVOKE_SPONSORSHIP_SIGNER:
            if value.account_id is None or value.signer_key is None:
                raise OperationCodecError(
                    "account_id and signer_key required for REVOKE_SPONSORSHIP_SIGNER"
                )
            writer.write_int32(value.revoke_type)
            encode_account_id(writer, value.account_id)
            _encode_signer_key(writer, value.signer_key)
        else:
            raise OperationCodecError(
                f"unknown RevokeSponsorshipType discriminant: {value.revoke_type}"
            )
        return
    if operation_type == OPERATION_TYPE_LIQUIDITY_POOL_DEPOSIT:
        value = _require_payload(operation_type, payload, LiquidityPoolDepositOp)
        _write_pool_id(writer, value.pool_id)
        _write_int64(writer, value.max_amount_a, "LiquidityPoolDepositOp.maxAmountA")
        _write_int64(writer, value.max_amount_b, "LiquidityPoolDepositOp.maxAmountB")
        _write_price(writer, value.min_price)
        _write_price(writer, value.max_price)
        return
    if operation_type == OPERATION_TYPE_LIQUIDITY_POOL_WITHDRAW:
        value = _require_payload(operation_type, payload, LiquidityPoolWithdrawOp)
        _write_pool_id(writer, value.pool_id)
        _write_int64(writer, value.amount, "LiquidityPoolWithdrawOp.amount")
        _write_int64(writer, value.min_amount_a, "LiquidityPoolWithdrawOp.minAmountA")
        _write_int64(writer, value.min_amount_b, "LiquidityPoolWithdrawOp.minAmountB")
        return
    if operation_type == OPERATION_TYPE_ACCOUNT_MERGE:
        value = _require_payload(operation_type, payload, AccountMergeOp)
        encode_muxed_account(writer, value.destination)
        return
    if operation_type == OPERATION_TYPE_INFLATION:
        _require_payload(operation_type, payload, InflationOp)
        return
    if operation_type == OPERATION_TYPE_MANAGE_DATA:
        value = _require_payload(operation_type, payload, ManageDataOp)
        _encode_manage_data(writer, value)
        return
    if operation_type == OPERATION_TYPE_BUMP_SEQUENCE:
        value = _require_payload(operation_type, payload, BumpSequenceOp)
        _write_int64(writer, value.bump_to, "BumpSequenceOp.bumpTo")
        return
    if operation_type == OPERATION_TYPE_MANAGE_BUY_OFFER:
        value = _require_payload(operation_type, payload, ManageBuyOfferOp)
        encode_asset(writer, value.selling)
        encode_asset(writer, value.buying)
        _write_int64(writer, value.buy_amount, "ManageBuyOfferOp.buyAmount")
        _write_price(writer, value.price)
        _write_int64(writer, value.offer_id, "ManageBuyOfferOp.offerID")
        return
    if operation_type == OPERATION_TYPE_PATH_PAYMENT_STRICT_SEND:
        value = _require_payload(operation_type, payload, PathPaymentStrictSendOp)
        encode_asset(writer, value.send_asset)
        _write_int64(writer, value.send_amount, "PathPaymentStrictSendOp.sendAmount")
        encode_muxed_account(writer, value.destination)
        encode_asset(writer, value.dest_asset)
        _write_int64(writer, value.dest_min, "PathPaymentStrictSendOp.destMin")
        _encode_asset_path(writer, value.path, encode_asset)
        return
    if operation_type == OPERATION_TYPE_CLAIM_CLAIMABLE_BALANCE:
        value = _require_payload(operation_type, payload, ClaimClaimableBalanceOp)
        _encode_claimable_balance_id(writer, value.balance_id)
        return
    if operation_type == OPERATION_TYPE_BEGIN_SPONSORING_FUTURE_RESERVES:
        value = _require_payload(operation_type, payload, BeginSponsoringFutureReservesOp)
        encode_account_id(writer, value.sponsored_id)
        return
    if operation_type == OPERATION_TYPE_END_SPONSORING_FUTURE_RESERVES:
        _require_payload(operation_type, payload, EndSponsoringFutureReservesOp)
        return
    if operation_type == OPERATION_TYPE_CLAWBACK:
        value = _require_payload(operation_type, payload, ClawbackOp)
        encode_asset(writer, value.asset)
        encode_muxed_account(writer, value.from_account)
        _write_int64(writer, value.amount, "ClawbackOp.amount")
        return
    if operation_type == OPERATION_TYPE_CLAWBACK_CLAIMABLE_BALANCE:
        value = _require_payload(operation_type, payload, ClawbackClaimableBalanceOp)
        _encode_claimable_balance_id(writer, value.balance_id)
        return
    if operation_type == OPERATION_TYPE_SET_TRUST_LINE_FLAGS:
        value = _require_payload(operation_type, payload, SetTrustLineFlagsOp)
        encode_account_id(writer, value.trustor)
        encode_asset(writer, value.asset)
        _write_uint32(writer, value.clear_flags, "SetTrustLineFlagsOp.clearFlags")
        _write_uint32(writer, value.set_flags, "SetTrustLineFlagsOp.setFlags")
        return
    if operation_type == OPERATION_TYPE_EXTEND_FOOTPRINT_TTL:
        value = _require_payload(operation_type, payload, ExtendFootprintTTLOp)
        _write_extension_point(writer, value.extension_type)
        _write_uint32(writer, value.extend_to, "ExtendFootprintTTLOp.extendTo")
        return
    if operation_type == OPERATION_TYPE_RESTORE_FOOTPRINT:
        value = _require_payload(operation_type, payload, RestoreFootprintOp)
        _write_extension_point(writer, value.extension_type)
        return
    raise OperationCodecError(
        f"unsupported OperationType arm: {operation_type} is not implemented by the "
        "independent codec"
    )
