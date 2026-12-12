# recovery-guardian.json

Shared vectors for social recovery with guardian identities (Varnir.Recovery, scheme `identity-v1`, live as
contract 1.0.178). THE one recovery vector file: all eight ports (Python, JVM, .NET, Go, Rust, PHP, Swift, Dart)
read it, each copying it in with its `copy-vectors` script. Generated from the TypeScript reference
(the TypeScript SDK's `src/recovery.ts` and the `VarnirClient` recovery methods) by
`generate-recovery-guardian.ts` (run instructions in its header), which also refuses to write unless every build,
helper and the bodies the main flows post agree with Varnir's live testnet drill.
Checked against the reference by the TypeScript SDK's `test/recovery-guardian-vectors.test.ts`; the reference is
itself pinned byte-for-byte to the drill by a monorepo-only TypeScript SDK test.

The emailed-code recovery it replaces is gone from the reference, so its entries are gone from `requests.json`
and `results.json` too (18 requests and 29 results, all `*Recovery*` methods), and no port drives them.

Exact group counts: `refusalTable` 40, `builds` 20, `buildErrors` 22, `configs` 24, `refusals` 67, `flows` 73.
`context`, `constants` and `helpers` are objects.

## `context`

The fixed world: the Recovery contract id (`contract`, sent as `<id>@1`), `namespace`, the two ledger `nodes`,
a `gateways` list that must never be contacted, the clock `now` (ms) and the `expire` every transaction carries
(`now + 3 min`), the node's reply to every transaction (`txReply`), and four secp256k1 parties with `privateKey`,
`publicKey` and `identity`: `owner`, `guardian`, `payer` and `newKey` (also `onWire`, `type`). `session` is the
client `startRecovery` returns (`identity` = `recordId`, key = `newKey`). `guardians` is the owner's list.

## `constants`, `refusalTable`

The exported constants, and `RECOVERY_REFUSALS` in order: `{kind, match[], reason}`. A port carries the table
as code; the vector checks it is the same table, in the same order.

## `helpers`

- `sha256[]`: `{input, expected}`: sha256 hex of the UTF-8 string.
- `carryKeysHash[]`: `{carryKeys, expected}`: sha256 of `JSON.stringify(carryKeys sorted)` (JavaScript's default
  sort: UTF-16 code units).
- `epochOf[]`: `{name, record, guardian, expected}`: `record.withdrawals[guardian]` when it is an integer above 0,
  else 0 (absent record, a string, a negative or a fraction is 0).
- `bondSplit[]`: `{credits, expected: {refund, burnt}}`: refund = floor(credits * 90 / 100).
- `recoveryIds[]`: `{publicKey, expected: {recordId, newIdentity}}`.

## `builds[]` and `buildErrors[]`: the pure inputs

    {name, builder, args, expected, json}        {name, builder, args, message}

`builder` and its `args` (named, as the TS functions take them):

| builder | args | returns |
|---|---|---|
| `setup` | `owner, guardians, threshold` | `{owner: {$stream, scheme, guardians, threshold}}` |
| `update` | `owner, guardians, threshold` or `owner, revert: true` | as setup, or `{owner: {$stream, revert: true}}` |
| `disable` | `owner` | `{owner: {$stream}}` |
| `acknowledge` | `guardian, owner, configVersion, setupUmid` | `{i, o}` |
| `bond` | `payer, newPublicKey, target, credits, now` | `{payer: {$stream, domain, keyHash, target, credits, notAfter}}` |
| `releaseBond` | `payer` | `{payer: {$stream}}` |
| `start` | `newPublicKey, type, target, payer, carryKeys` | `{i: {otk}, o: {target, payer}}` |
| `approve` | `guardian, record, newPublicKey, target, carryKeys, epoch, now` | `{i, o, body}` |
| `cancel` | `owner, record` | `{i, o}` |
| `finalize`, `expire` | `record, target` | `{i, o}` |
| `txBody` | `contract, namespace, entry, i, o (null = none), expire` | `{$namespace, $contract, $entry, $expire, $i, $o?}` |

`expected` is the value (deep equal) and `json` the exact serialisation (key order is the signed bytes). In
`buildErrors`, `message` is the exact text; the TS reference throws a plain `Error`, a port raises its
`VALIDATION` error with that message. Nothing is signed or sent when a builder refuses.

Cases a typed port cannot express may be skipped by name, and only these: `setup-threshold-fraction` and
`bond-fraction` (a fractional number where the port's type is an integer). The TS builder also refuses any
field beside `guardians` and `threshold` (an `ownerEmail` above all); a typed port has no way to pass one.

## `configs[]`

    {name, config, now, effective, configured, acknowledged, protected}

`effective` is `effectiveRecoveryConfig(config, now)`: a staged `pending` change whose `effectiveAt` has passed
(`now >= effectiveAt`) is applied unless a recovery is `active`: `version + 1`, `lastClosedAt` kept, then a
`disable` gives only those two fields; a malformed pending (guardians not an array or threshold not an integer)
is dropped and the rest kept; otherwise `scheme`, `guardians`, `threshold`, `guardianCount`, `setupUmid` (the
pending `umid`, only when present) and empty `acks`. A config that is not an `identity-v1` one comes back
unchanged. `configured`, `acknowledged` (guardians whose `acks` entry equals `version`, in guardian order) and
`protected` (`acknowledged.length >= threshold`) are computed on `config` as given.

## `refusals[]`

    {name, message, expected: {kind, reason} | null}

`recoveryRefusal(message)`: the first kind in table order with a `match` that is a substring of the message.

## `flows[]`: the client, over faked ledger nodes

    {name, client, options, method, args, docs, perNode,
     expected: {result} | {error: {code, retryable, message}}, plus {reads, posts}}

Build the client from `context`: `client` is `owner`, `guardian`, `payer` or `session` (identity and private
key from `context`), or `static` for `startRecovery`. The config: ledger nodes `options.nodes` (default
`context.nodes`), `context.gateways`, the Recovery contract `context.contract` (none at all when
`options.noRecoveryContract`), and `allowSingleNodeRecoveryReads` when `options` sets it. Pin the client's
clock to `context.now` (every `$expire` is `now + 180000`; statements and the bond's `notAfter` use it too).

Fake the network:
- `POST <node>/a/stream` with body `{"$streams": [...]}`: the node serves `perNode[<node>]` when named, else
  `docs`, filtered to the documents whose `_id` is requested, as a JSON array. `"down"` answers HTTP 500.
- any other POST is a transaction: record `{node: <url>, body: <exact text>}` and answer `context.txReply`.
- any request to `context.gateways` is a failure: recovery reads and writes never use a gateway.

`expected.reads` is every stream id requested from `/a/stream`, first-seen order, each once (a stream read asks
for `<id>` and `<id>:stream`; the bond read asks for `<contract>:data`). `expected.posts` is every transaction, in
order, byte for byte, signatures included: secp256k1 signing is deterministic (RFC 6979), so a port's body must
be identical. The one exception is PHP, whose OpenSSL ECDSA uses a random nonce: its test verifies each
signature against the signer's public key, puts the reference's signature in its place, and then needs every
other byte to match. Envelope key order: `{$tx, $sigs: {<identity>: sig}}`, and for `start`
`{$selfsign: true, $tx, $sigs: {otk: sig}}`; inside `$tx` the `txBody` order.

`args` by method (names as the TS options):

| method | args | result |
|---|---|---|
| `setupRecovery` | `guardians, threshold` | umid |
| `updateRecovery` | `guardians, threshold` or `revert: true` | umid |
| `disableRecovery`, `releaseRecoveryBond`, `finalizeRecovery`, `expireRecovery` | none | umid |
| `cancelRecovery`, `approveRecovery` | `recordId` | umid |
| `acknowledgeGuardian` | `owner`, optional `expected: {version, setupUmid}` | umid |
| `bondRecovery` | `newPublicKey, target`, optional `credits` | umid |
| `getRecoveryBond` | none | credits, or null |
| `startRecovery` | `privateKey, target, payer`, optional `carryKeys` | `{recordId, newIdentity, umid, clientIdentity}` |
| `getRecoveryConfig` | optional `identity` | the stored `recovery` block, or null |
| `getRecovery` | optional `recordId` | the record state without `_id`/`_rev`, plus `id`; or null |

A port compares `error.code` and `error.retryable` (`message` is the reference's text, for reading; the
contract-id error is a plain `Error` in TS, recorded as `VALIDATION`). The rules the flows pin:

- Recovery reads need 2 agreeing ledger nodes whatever the client's node-read quorum says, with no testnet
  exception and never the gateway fallback; only `allowSingleNodeRecoveryReads` lowers it to the client's quorum.
  Fewer configured nodes than that: `VALIDATION`, before anything is read. A read the nodes do not agree on, or
  cannot answer, is a retryable `NODE_UNREACHABLE`, never "none": an owner cannot miss an active recovery.
- `getRecoveryBond` asks every configured node for `<contract>:data` and returns the answer (an integer
  `data.bondCredits`, or null for anything else) that MORE THAN HALF of the configured nodes give; a node that
  does not answer counts against the majority. No such answer: retryable `NODE_UNREACHABLE`.
- `acknowledgeGuardian` signs the version and `setupUmid` of the EFFECTIVE config at `now`; NOT_FOUND without an
  `identity-v1` config with a string `setupUmid`, VALIDATION when this identity is not a guardian or when
  `expected` differs from what was read.
- `approveRecovery` signs the record's own `newKey.public`, `target`, `carryKeys` and this guardian's epoch. A
  stream that is not an `identity-v1` record (scheme, a non-empty `target`, a `guardians` array) is NOT_FOUND for
  it, null for `getRecovery`. The contract's guardian `withdraw` has no vectors: no SDK offers it (decision
  2026-12-07, 5).
- `bondRecovery` without `credits` reads the bond in force first (NOT_FOUND when none is set); bond bounds,
  ids and payer != target are refused before signing, as the builders.
