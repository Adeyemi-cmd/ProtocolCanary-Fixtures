"""Independent XDR codec for ``Claimant`` and ``ClaimPredicate``.

Definitions follow ``stellar/stellar-xdr`` v28.0 at commit
``9c9c145953e80990d6ff1ae3a6a973a0ce6d0694``, ``Stellar-ledger-entries.x``:
``enum ClaimPredicateType`` (lines 369-377), ``union ClaimPredicate``
(lines 379-394), ``enum ClaimantType`` (lines 396-399) and ``union Claimant``
(lines 401-411). This module handles XDR structure only; it does not check
that a predicate is valid for the network (core limits predicate depth and
rejects empty ``AND``/``OR`` lists, the XDR definition does neither).

The AccountID codec is supplied by the caller so this module does not import
:mod:`tests.xdr_codec`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


class ClaimantCodecError(ValueError):
    """Raised for unsupported or malformed Claimant / ClaimPredicate payloads."""


CLAIM_PREDICATE_UNCONDITIONAL = 0
CLAIM_PREDICATE_AND = 1
CLAIM_PREDICATE_OR = 2
CLAIM_PREDICATE_NOT = 3
CLAIM_PREDICATE_BEFORE_ABSOLUTE_TIME = 4
CLAIM_PREDICATE_BEFORE_RELATIVE_TIME = 5

CLAIMANT_TYPE_V0 = 0

# ``ClaimPredicate andPredicates<2>`` and ``orPredicates<2>``: at most two.
MAX_PREDICATE_CHILDREN = 2

# The XDR definition has no depth limit and ``stellar-xdr`` imposes none under
# ``Limits::none()``. This codec recurses, so it refuses nesting past this
# bound with a ClaimantCodecError instead of letting Python raise RecursionError.
MAX_PREDICATE_DEPTH = 100


@dataclass(frozen=True)
class ClaimPredicate:
    predicate_type: int
    children: tuple = ()  # ClaimPredicate values, for AND / OR (at most two)
    child: ClaimPredicate | None = None  # for NOT, which holds an optional predicate
    time: int | None = None  # int64, for BEFORE_ABSOLUTE_TIME / BEFORE_RELATIVE_TIME


@dataclass(frozen=True)
class Claimant:
    destination: Any  # AccountID, in whatever form the caller's codec uses
    predicate: ClaimPredicate


def decode_predicate(reader: Any, depth: int = 0) -> ClaimPredicate:
    if depth >= MAX_PREDICATE_DEPTH:
        raise ClaimantCodecError(
            f"ClaimPredicate nesting exceeds this codec's limit of {MAX_PREDICATE_DEPTH}"
        )
    predicate_type = reader.read_int32()
    if predicate_type == CLAIM_PREDICATE_UNCONDITIONAL:
        return ClaimPredicate(predicate_type=predicate_type)
    if predicate_type in (CLAIM_PREDICATE_AND, CLAIM_PREDICATE_OR):
        count = reader.read_uint32()
        if count > MAX_PREDICATE_CHILDREN:
            raise ClaimantCodecError(
                f"ClaimPredicate child list length prefix {count} exceeds maximum "
                f"{MAX_PREDICATE_CHILDREN}"
            )
        children = tuple(decode_predicate(reader, depth + 1) for _ in range(count))
        return ClaimPredicate(predicate_type=predicate_type, children=children)
    if predicate_type == CLAIM_PREDICATE_NOT:
        present = reader.read_int32()
        if present not in (0, 1):
            raise ClaimantCodecError(f"invalid optional presence flag for notPredicate: {present}")
        child = decode_predicate(reader, depth + 1) if present else None
        return ClaimPredicate(predicate_type=predicate_type, child=child)
    if predicate_type in (
        CLAIM_PREDICATE_BEFORE_ABSOLUTE_TIME,
        CLAIM_PREDICATE_BEFORE_RELATIVE_TIME,
    ):
        return ClaimPredicate(predicate_type=predicate_type, time=reader.read_int64())
    raise ClaimantCodecError(f"unknown ClaimPredicateType discriminant: {predicate_type}")


def encode_predicate(writer: Any, predicate: ClaimPredicate, depth: int = 0) -> None:
    if depth >= MAX_PREDICATE_DEPTH:
        raise ClaimantCodecError(
            f"ClaimPredicate nesting exceeds this codec's limit of {MAX_PREDICATE_DEPTH}"
        )
    kind = predicate.predicate_type
    writer.write_int32(kind)
    if kind == CLAIM_PREDICATE_UNCONDITIONAL:
        return
    if kind in (CLAIM_PREDICATE_AND, CLAIM_PREDICATE_OR):
        if len(predicate.children) > MAX_PREDICATE_CHILDREN:
            raise ClaimantCodecError(
                f"ClaimPredicate child list length {len(predicate.children)} exceeds maximum "
                f"{MAX_PREDICATE_CHILDREN}"
            )
        writer.write_uint32(len(predicate.children))
        for child in predicate.children:
            encode_predicate(writer, child, depth + 1)
        return
    if kind == CLAIM_PREDICATE_NOT:
        writer.write_int32(1 if predicate.child is not None else 0)
        if predicate.child is not None:
            encode_predicate(writer, predicate.child, depth + 1)
        return
    if kind in (CLAIM_PREDICATE_BEFORE_ABSOLUTE_TIME, CLAIM_PREDICATE_BEFORE_RELATIVE_TIME):
        if predicate.time is None:
            raise ClaimantCodecError(f"time required for ClaimPredicateType {kind}")
        writer.write_int64(predicate.time)
        return
    raise ClaimantCodecError(f"unknown ClaimPredicateType discriminant: {kind}")


def decode_claimant(reader: Any, decode_account_id: Callable[[Any], Any]) -> Claimant:
    claimant_type = reader.read_int32()
    if claimant_type != CLAIMANT_TYPE_V0:
        raise ClaimantCodecError(f"unknown ClaimantType discriminant: {claimant_type}")
    return Claimant(destination=decode_account_id(reader), predicate=decode_predicate(reader))


def encode_claimant(
    writer: Any, claimant: Claimant, encode_account_id: Callable[[Any, Any], None]
) -> None:
    writer.write_int32(CLAIMANT_TYPE_V0)
    encode_account_id(writer, claimant.destination)
    encode_predicate(writer, claimant.predicate)
