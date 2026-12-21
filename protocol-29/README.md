# Protocol 29 compatibility pack

This pack contains one live RPC identity fixture.

Protocol 29 is a security-focused release that introduces no new CAPs. It has
no Protocol 29-specific top-level XDR type or Soroban host behavior recorded
in this pack, so `xdr/` and `soroban/` remain empty placeholder directories
(only `.gitkeep`). Per [this repository's contribution policy](../CONTRIBUTING.md),
no placeholder or dummy fixtures are added merely to fill a directory.

This pack's fixture is written against **fixture format `schema_version` 1**
([`schemas/fixture-v1.schema.json`](../schemas/fixture-v1.schema.json)). See
[`../CONTRIBUTING.md`](../CONTRIBUTING.md#fixture-schema) for why every pack
should record its target version.

This directory holds no `manifest.toml` — see the repository root
[`README.md`](../README.md#repository-relationship) for why: the
`Protocol-Canary` loader parses every `*.toml` file it finds as a fixture, so
a separate enumeration file in this format would either be ignored or, worse,
misparsed as a broken fixture.

| Fixture | Surface | CAP | What it proves |
|---|---|---|---|
| [`rpc/p29-rpc-version-info-protocol-29.toml`](rpc/p29-rpc-version-info-protocol-29.toml) | rpc | — | A configured RPC endpoint's `getVersionInfo` reports `protocolVersion` 29. |

> **Column legend** — *Fixture*: the fixture file, linked to its path inside
> this pack (the fixture ID is the file's name without the `.toml`
> extension). *Surface*: the Protocol-Canary checker the fixture targets —
> `rpc` (a read-only JSON-RPC call, via `canary-rpc`) — and matches the
> fixture's own `surface` field. *CAP*: the Stellar Core Advancement Proposal
> number the fixture is specific to, or `—` when it asserts general Protocol
> 29 behavior rather than one CAP. *What it proves*: the single concrete
> assertion it makes.

The fixture ID is `p29-rpc-version-info-protocol-29`. It calls the read-only
`getVersionInfo` RPC method and asserts one field,
`protocolVersion = 29`. The RPC method is defined in the [Stellar RPC
documentation](https://developers.stellar.org/docs/data/apis/rpc/api-reference/methods/getVersionInfo).
Protocol 29 adds no CAP, so the fixture cites that method reference and does
not cite a CAP. The fixture is a live-network check, not an offline vector:
its assertion is evidence only for the endpoint and instant at which it was
observed, not for Protocol 29 compatibility in general.

## Historical evidence and network status

Testnet and Futurenet have since upgraded to Protocol 30. All Protocol 29
live evidence in this directory is therefore historical evidence for the
endpoint and instant it names; it is not current Protocol 29 coverage. The
current Protocol 30 Testnet identity evidence is recorded separately in
[Protocol 30 Testnet RPC evidence](../docs/protocol-30-live-verification.md).

- `evidence/testnet/` holds the earlier read-only captures of `getNetwork`,
  `getLatestLedger` and `getVersionInfo` taken from the public Testnet
  endpoint on 2026-10-18 (UTC). See [Protocol 29 RPC
  observations](../docs/protocol-29-rpc-observations.md).
- `evidence/live/testnet/` and `evidence/live/futurenet/` hold the raw
  captures, verification records and run logs produced by the manual
  Protocol 29 workflow on 2026-11-03 (UTC).
- `evidence/history/verification/` preserves the historical structural
  verification records for the earlier `p29-rpc-network-mismatch` fixture ID.
  They are not records for a fixture in this pack.

[`.github/workflows/protocol29-live-evidence.yml`](../.github/workflows/protocol29-live-evidence.yml)
is retained as a `workflow_dispatch`-only manual historical diagnostic. It
has no scheduled trigger, uses read-only repository permissions and publishes
no release. A manual run against a network that reports Protocol 30 will fail
the fixture's `protocolVersion = 29` assertion; that mismatch is recorded, not
converted to success. See [Protocol 29 live
verification](../docs/protocol-29-live-verification.md) for the workflow
details.

## Validation and limits

`tools/validate/validate.py` checks this fixture's structure, source
reference and unique ID only. It does not contact a network. `getVersionInfo`
reporting `protocolVersion = 29` does not prove XDR, Soroban, consensus or
Mainnet behavior, and no Protocol 29 XDR or Soroban fixture is claimed here.
