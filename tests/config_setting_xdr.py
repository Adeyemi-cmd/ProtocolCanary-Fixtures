"""Independent XDR codec for ``ConfigSettingEntry`` (the ``CONFIG_SETTING`` ledger entry).

Definitions follow ``stellar/stellar-xdr`` v28.0 at commit
``9c9c145953e80990d6ff1ae3a6a973a0ce6d0694``, ``Stellar-contract-config-setting.x``:
``enum ConfigSettingID`` (lines 373-395) and ``union ConfigSettingEntry``
(lines 398-441), with the structs it names. This module handles XDR structure
only; it does not check that a value is sensible for the network.

The decoded value of an entry is ``ConfigSettingEntry(setting_id, value)``:

* a plain ``int`` for a lone ``uint32`` or a ``uint64`` array's elements,
* a ``tuple`` of field values, in declaration order, for a struct (``ext``
  extension points are checked to be ``V0`` and carry no value),
* a ``tuple`` of such values for a vector.

The table :data:`SPECS` is the single description of every arm, so decode and
encode cannot drift apart.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


class ConfigSettingCodecError(ValueError):
    """Raised for unsupported or malformed ConfigSettingEntry payloads."""


# Field kinds. A struct is ("struct", (kind, ...)); a vector is ("vec", kind, max).
U32, I64, U64, BOOL, EXT, HASH, ENCODED_KEY = (
    "u32",
    "i64",
    "u64",
    "bool",
    "ext",
    "hash",
    "encoded_key",
)

# ``const CONTRACT_COST_COUNT_LIMIT = 1024``
CONTRACT_COST_COUNT_LIMIT = 1024

_COST_PARAMS = ("vec", ("struct", (EXT, I64, I64)), CONTRACT_COST_COUNT_LIMIT)

# ConfigSettingID -> (union arm name, kind)
SPECS: dict[int, tuple[str, Any]] = {
    0: ("contractMaxSizeBytes", U32),
    1: ("contractCompute", ("struct", (I64, I64, I64, U32))),
    2: (
        "contractLedgerCost",
        ("struct", (U32, U32, U32, U32, U32, U32, U32, U32, I64, I64, I64, I64, I64, I64, U32)),
    ),
    3: ("contractHistoricalData", ("struct", (I64,))),
    4: ("contractEvents", ("struct", (U32, I64))),
    5: ("contractBandwidth", ("struct", (U32, U32, I64))),
    6: ("contractCostParamsCpuInsns", _COST_PARAMS),
    7: ("contractCostParamsMemBytes", _COST_PARAMS),
    8: ("contractDataKeySizeBytes", U32),
    9: ("contractDataEntrySizeBytes", U32),
    10: ("stateArchivalSettings", ("struct", (U32, U32, U32, I64, I64, U32, U32, U32, U32, U32))),
    11: ("contractExecutionLanes", ("struct", (U32,))),
    12: ("liveSorobanStateSizeWindow", ("vec", U64, None)),
    13: ("evictionIterator", ("struct", (U32, BOOL, U64))),
    14: ("contractParallelCompute", ("struct", (U32,))),
    15: ("contractLedgerCostExt", ("struct", (U32, I64))),
    16: ("contractSCPTiming", ("struct", (U32, U32, U32, U32, U32))),
    17: ("frozenLedgerKeys", ("struct", (("vec", ENCODED_KEY, None),))),
    18: (
        "frozenLedgerKeysDelta",
        ("struct", (("vec", ENCODED_KEY, None), ("vec", ENCODED_KEY, None))),
    ),
    19: ("freezeBypassTxs", ("struct", (("vec", HASH, None),))),
    20: ("freezeBypassTxsDelta", ("struct", (("vec", HASH, None), ("vec", HASH, None)))),
}

U32_MAX = 2**32 - 1
I64_MIN, I64_MAX = -(2**63), 2**63 - 1
U64_MAX = 2**64 - 1


@dataclass(frozen=True)
class ConfigSettingEntry:
    setting_id: int  # ConfigSettingID
    value: Any


def _read(reader: Any, kind: Any) -> Any:
    if kind == U32:
        return reader.read_uint32()
    if kind == I64:
        return reader.read_int64()
    if kind == U64:
        return reader.read_uint64()
    if kind == BOOL:
        # stellar-xdr reads a bool as ``word == 1``, so any other word decodes to
        # false and would not re-encode to the same bytes. A round-trip codec
        # cannot represent that, so it rejects words other than 0 and 1.
        word = reader.read_uint32()
        if word not in (0, 1):
            raise ConfigSettingCodecError(f"invalid bool word: {word}")
        return word == 1
    if kind == HASH:
        return reader.read_fixed_opaque(32)
    if kind == ENCODED_KEY:
        return reader.read_var_opaque()
    if kind == EXT:
        version = reader.read_int32()
        if version != 0:
            raise ConfigSettingCodecError(f"unsupported ExtensionPoint discriminant: {version}")
        return None
    if kind[0] == "struct":
        return tuple(v for v in (_read(reader, k) for k in kind[1]) if v is not None)
    if kind[0] == "vec":
        _, element, limit = kind
        count = reader.read_uint32()
        if limit is not None and count > limit:
            raise ConfigSettingCodecError(f"vector length prefix {count} exceeds maximum {limit}")
        return tuple(_read(reader, element) for _ in range(count))
    raise ConfigSettingCodecError(f"internal: unknown kind {kind!r}")


def _check_int(value: Any, low: int, high: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ConfigSettingCodecError(f"{label} out of range: {value!r}")
    return value


def _write(writer: Any, kind: Any, value: Any) -> None:
    if kind == U32:
        writer.write_uint32(_check_int(value, 0, U32_MAX, "uint32"))
    elif kind == I64:
        writer.write_int64(_check_int(value, I64_MIN, I64_MAX, "int64"))
    elif kind == U64:
        writer.write_uint64(_check_int(value, 0, U64_MAX, "uint64"))
    elif kind == BOOL:
        if not isinstance(value, bool):
            raise ConfigSettingCodecError(f"bool required, got {value!r}")
        writer.write_uint32(1 if value else 0)
    elif kind == HASH:
        if not isinstance(value, bytes) or len(value) != 32:
            raise ConfigSettingCodecError("a 32-byte hash is required")
        writer.write_fixed_opaque(value)
    elif kind == ENCODED_KEY:
        if not isinstance(value, bytes):
            raise ConfigSettingCodecError("bytes required for an encoded ledger key")
        writer.write_var_opaque(value)
    elif kind[0] == "struct":
        fields = [k for k in kind[1] if k != EXT]
        if not isinstance(value, tuple) or len(value) != len(fields):
            raise ConfigSettingCodecError(f"a tuple of {len(fields)} field(s) is required")
        values = iter(value)
        for k in kind[1]:
            if k == EXT:
                writer.write_int32(0)
            else:
                _write(writer, k, next(values))
    elif kind[0] == "vec":
        _, element, limit = kind
        if not isinstance(value, tuple):
            raise ConfigSettingCodecError("a tuple is required for a vector")
        if limit is not None and len(value) > limit:
            raise ConfigSettingCodecError(f"vector length {len(value)} exceeds maximum {limit}")
        writer.write_uint32(len(value))
        for item in value:
            _write(writer, element, item)
    else:
        raise ConfigSettingCodecError(f"internal: unknown kind {kind!r}")


def decode_config_setting_entry(reader: Any) -> ConfigSettingEntry:
    setting_id = reader.read_int32()
    spec = SPECS.get(setting_id)
    if spec is None:
        raise ConfigSettingCodecError(f"unknown ConfigSettingID discriminant: {setting_id}")
    return ConfigSettingEntry(setting_id=setting_id, value=_read(reader, spec[1]))


def encode_config_setting_entry(writer: Any, entry: ConfigSettingEntry) -> None:
    spec = SPECS.get(entry.setting_id)
    if spec is None:
        raise ConfigSettingCodecError(f"unknown ConfigSettingID discriminant: {entry.setting_id}")
    writer.write_int32(entry.setting_id)
    _write(writer, spec[1], entry.value)
