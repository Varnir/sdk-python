# pay-invoice.json

Shared vectors for paying a hub ledger invoice from a Varnir balance
(`payInvoice(invoiceId)`, Varnir.CryptoTransfer `payinvoice`). Generated from the
TypeScript reference by `generate-pay-invoice.ts` (run instructions in its header);
checked against the reference by the TypeScript SDK's `test/pay-invoice-vectors.test.ts`.

It is a separate file from `invoices.json`, so no port's count guard there changes.
A port starts reading it (and adds it to its `copy-vectors` script) when it ports
`payInvoice`. Exact group counts: `builds` 3, `checks` 41.

## `builds[]`: the transaction a payer signs

    {name, input, expireAt, expected, json}

`input` = `{contract, payer, invoice, wallet, creator, network, token, amount, namespace}`.
The port's builder, given `input` and `$expire = expireAt`, must produce `expected`
(deep equal) and serialise to exactly `json` (key order is the signed bytes):

    $namespace, $contract ("<contract>@1" unless it already has "@"), $entry "payinvoice",
    $i.owner = {$stream: payer, network, token, amount, invoiceId: invoice, ref: invoice},
    $o = {invoice: {$stream: invoice}, wallet: {$stream}, to: {$stream: creator}},
    $expire

Key order: follow the TS builder's order exactly (`$namespace`, `$contract`, `$entry`, `$i`,
`$o` as `{invoice, wallet, to}`, `$expire`). Varnir's testnet drill signs a different order, which the contract also accepts (it reads fields by name), but ports must
match `json` here so the signed bytes are the same everywhere.

Hub invoices only: a tenancy invoice also names the creator's shard and is refused
before signing (see `tenancy-invoice` below).

## `checks[]`: refusals before anything is signed

    {name, invoiceId, payer, now, invoice, wallet, payerDoc, expected, expectedFields}

All pure: `invoice` is the invoice document read from agreed nodes, `wallet` the
merchant wallet's document (`null` = unreadable), `payerDoc` the payer's own identity
document (`null` = unreadable), `now` in ms. Apply in this order, first hit wins:

1. `invoice.kind != "varnir.invoice"` -> NOT_FOUND
2. `invoice.creator == payer` -> VALIDATION (own invoice)
3. `invoice.state != "open"` -> ALREADY_SETTLED (text names the state)
4. `invoice.expires` not a number, or `<= now` -> ALREADY_SETTLED (expired)
5. `invoice.tenantId` present and not null -> VALIDATION (tenancy invoice)
6. `wallet` / `creator` not 64 lower-case hex -> VALIDATION
7. `network` / `token` not strings, or `amount` not a string matching `^[1-9][0-9]*$` -> VALIDATION
8. `wallet.openInvoices[invoice.key]` missing, or its `invoiceId != invoiceId` -> ALREADY_SETTLED (index missing)
9. that entry has a `reserved` field -> VALIDATION (held)
10. payer balance `payerDoc.layer2[network][token].balance` (a digits-only string; anything
    else, or absent, is 0) `< amount` as an arbitrary-precision integer -> INSUFFICIENT_BALANCE

`expected` is `{code, message}` (the SDK error code and the exact message text) or `null`
when nothing is refused. When the first seven checks pass, `expectedFields` is
`{wallet, creator, network, token, amount}` from the invoice document (what the
builder is called with); otherwise it is `null`. Checks 1-7 are one stage and 8-10
the next (the wallet read only happens once 1-7 pass); a port may split them the same
way or run one function, as long as the outputs match.

Pinned edge cases: the hex test is lower-case only, so upper-case, 63- and 65-character
wallet/creator are refused (check 6); `tenantId: ""` counts as a tenancy (only null/absent
passes check 5); `reserved` counts by key presence, so `null`, `false` and `""` still refuse
(check 9); a non-string `invoice.key` finds no index entry (check 8); amount `"0"` and
`"12a"` fail check 7.

Messages are compared exactly. Each port maps the code to its own error type.

# pay-invoice-tenancy.json

Shared vectors for paying a **tenancy** invoice, or paying as a **tenancy member**. Generated from the
TypeScript reference by `generate-pay-invoice-tenancy.ts` (run instructions in its header);
checked against the reference by the TypeScript SDK's `test/pay-invoice-tenancy-vectors.test.ts`.

It is a separate file, so the ports' exact-count guards on `pay-invoice.json` (3 builds,
41 checks) stay valid while the ports still refuse tenancy invoices. A port reads it (and
adds it to its `copy-vectors` script) when it ports tenancy payments (plan stage B). After
that, the `tenancy-invoice` and `tenant-id-empty-string-is-a-tenancy` checks in
`pay-invoice.json` describe only the hub-only form of `payInvoiceDocProblem`.

Exact group counts: `builds` 5, `docChecks` 9, `funds` 4, `payerTenancy` 18,
`memberHere` 4, `approvals` 18, `creatorShard` 8, `unpriceable` 12.

## `builds[]`

    {name, input, expireAt, expected, json}                     (input has no tenantId)
    {name, input, expireAt, now, expected, json, payerFee, payerShard, entryLabel}   (member)

- No `input.tenantId`: an untagged payer. `buildPayInvoice(input, $expire = expireAt)`, as in
  `pay-invoice.json`, plus `$o.invoiceTenant = {$stream: input.invoiceTenant}` **last** in `$o`.
- With `input.tenantId`: a member payer. `buildMemberPayInvoice(input, expireAt, now)`: the
  tenant-tagged transfer of `tenant-tag.json` (`$contract`, `$namespace`, `$entry`, `$i.owner` with
  the tag and then `invoiceId` and `ref`, `$o = {to, tenant}`, `$r`, `$expire`), with `$entry`
  set to `"payinvoice"` and `$o` extended by `invoice`, `wallet` and, when given, `invoiceTenant`,
  in that order. `payerFee` is the tag's `maxFee`; `payerShard` and `entryLabel` are the builder's.
  `json` is the exact signed bytes.

## `docChecks[]`: `payInvoiceDocProblem(invoiceId, payer, invoice, now, {tenancy: true})`

The checks of `pay-invoice.json`, except that check 5 does not refuse. When nothing is
refused, `expectedFields` carries `kind`, `tenantId` and `fees` beside the five fields:
- `kind`: `"hub"` when `tenantId` is null or absent; otherwise `"tenancy"` when `tenantId` is 64
  lower-case hex and `fees.service` is an object, else `"malformed"`;
- `tenantId` and `fees`: the invoice's, for `"tenancy"` only (null otherwise).

## `funds[]`: `payInvoiceFundsProblem(invoiceId, fields, wallet, payerDoc, payerFee)`

As checks 8-10, then: balance `< amount + payerFee` -> INSUFFICIENT_BALANCE (the second message).

## `payerTenancy[]`: `payInvoicePayerTenancy(invoice, payer, payerDoc, at, named, recordMaster?)`

`at` is max(now, `$expire`). `recordMaster` is the master that `tm.m` names, read with agreed
reads (`null`: the nodes agree it is absent); when the case has no `recordMaster` key, call
without it. `expected` is `{tenantId, named}`, `{lookup}` or `{error: {code, message}}`:
1. `named` not null -> `{tenantId: named, named: true}` (the membership is checked when built);
2. `payerDoc.tm` not an object, `tm.expires` not a safe integer, or `at >= tm.expires` -> `{tenantId: null, named: false}`;
3. `invoice.tenantId` 64 lower-case hex and `tm.h == sha256(tenantId + "||" + payer + "|varnir.tenant.member")`
   -> `{tenantId: invoice.tenantId, named: false}`;
4. `tm.m` not 64 hex -> VALIDATION (name the tenancy);
5. no `recordMaster` given -> `{lookup: tm.m}` (read it, then call again with it);
6. `recordMaster` null, or not `{kind: "varnir.tenant", tenantId: tm.m}` -> `{tenantId: null, named: false}`;
7. `tm.h` is not tenantMemberHash(recordMaster, payer) -> VALIDATION (the text differs when `tm.m` is the invoice's tenancy);
8. `tm.issued` not a safe integer above `recordMaster.revokedBefore` (default 0) -> `{tenantId: null, named: false}` (revoked);
9. `recordMaster.suspended` truthy -> CONTRACT_REJECTED;
10. otherwise VALIDATION (name it, `tenant: {id}`).

## `memberHere[]`: `payInvoiceMemberHereProblem(payerDoc, at)`

For a caller that cannot name a tenancy (`payInvoice({asMember: 'refuse'})`, the wallet window,
the agent tool): VALIDATION with the plain text when `tm` is live at `at` (rule 2 above), else null.

## `approvals[]`: `payInvoiceApprovalProblem(payerDoc, key, give, {tagged, tenancyInvoice})`

null unless `tagged` or `tenancyInvoice`. Then: `key` null -> NODE_UNREACHABLE (retryable). The
policy is `payerDoc.restrictions[key.hash].policy`, else `key.policy`. `tagged` and a policy ->
VALIDATION. Then Varnir.CryptoTransfer's approval rule -> VALIDATION:
- a treasury identity (`hasTreasury`) and `key.stake < 100`, over `requiresTreasury`. The contract
  proposes for a key below 80, and for a key of 80 to 99 raising without `$o.approved`.
  `requiresTreasury` is a string, or keyed `<network>.<token>` (a missing key is 0). "-1" means
  never, 0 means always, otherwise the threshold is exceeded when it is `< amount`;
- or the policy's `coSignOver` (the `<network>:<token>` rule first, matched case-insensitively;
  a value present there wins, even "-1"), armed at 0 and above, when `amount > coSignOver`.

## `creatorShard[]` and `unpriceable[]`

`invoiceCreatorShard(tenantId, creator, read)` over `streams` (a missing id reads as null):
`expected` is `{id}` or `{error}` (the exact message). `invoiceUnpriceable(state, tenantId, now)`:
`expected` is the reason string or null. Both mirror the gateway's own checks.

# pay-invoice-mb.json

Shared vectors for M-B: a tenancy member's invoice payment once tag-free tenancy fees are on. The
ledger then enforces a key's spending policy and raises a payment that needs approval with the
payer's tenancy fee held in escrow. Generated from the TypeScript reference by `generate-pay-invoice-mb.ts`
(run instructions in its header); checked against the reference by
the TypeScript SDK's `test/pay-invoice-mb-vectors.test.ts`.

It is a separate file, so the exact-count and key-set guards on `pay-invoice-tenancy.json` stay
valid in every port. A port reads it (and adds it to its `copy-vectors` script) when it ports M-B.

Exact group counts: `approvals` 15, `switchReads` 17, `proposals` 8, `confirms` 14. A top-level
`context` object (not a group) carries the fixed test identity, its secp256k1 key pair, the
CryptoTransfer id, namespace and network the `confirms` were made with.

## `approvals[]`: `payInvoiceApprovalProblem(payerDoc, key, give, {tagged, tenancyInvoice, tagFreeOn?})`

As `approvals[]` in `pay-invoice-tenancy.json`, plus the optional `tagFreeOn` (absent in a case:
call without it, which is OFF). With `tagged` and `tagFreeOn === true`, neither the policy refusal
nor the approval refusal applies. `key` null is still NODE_UNREACHABLE, and an untagged payment of
a tenancy invoice is refused as before, whatever the switch says.

The payment flow (not a vector; each port's own tests pin it): run the check with the switch OFF.
Only when that refuses, the payment is tagged (a member) and the key was found, read the switch
(fresh, just before signing; a read that fails is OFF) and, when ON, run the check again with
`tagFreeOn: true`. The owner key's direct payment never reads the switch.

## `switchReads[]`: `readTagFreeFeesOnFromNodes(nodes, cryptoTransferId, {fresh: true})`

    {name, nodes, cryptoTransferId, replies, expected, asked, body}

Fake each node's HTTP answer to `POST <node>/a/stream`: `replies[<node url>]` is `"down"` (the
request fails) or `{status, body}` with `body` the exact response text. `expected` is the boolean.
`asked` is the sorted list of URLs requested (one per distinct node; none when the contract id is
not 64 lower-case hex or there are no nodes), and `body` is the JSON every request carried
(`{"$streams": ["<id>:data"]}`, compared as JSON). ON only when MORE THAN HALF of the distinct
nodes serve the `<id>:data` document with `data.tenantFeeFromIdentity.enabled === true`. Anything
else (no answer, an HTTP error, not an array, another stream's document, `"true"`, `1`, absent) is
OFF. Not in the vectors, but part of the port: answers are cached per (contract id, node list) for
2 minutes, a read no node answered for 30 s, `fresh` skips the cached answer, and the read never throws.

## `proposals[]`: the proposal read (`getTransferProposal`)

    {name, id, doc, expected: {entry, recipient, invoice, tenantFee}}

`doc` is the proposal stream document. `invoice` is `{id, wallet}` only when `doc.invoice` is an
object whose `id` and `wallet` are both strings (other fields dropped), else null. `entry`,
`recipient` and `tenantFee` are read as the port already reads them (null when absent).

## `confirms[]`: `confirmTransfer(proposalId)`

    {name, identity, proposalId, proposal, streams, expected: {tx} | {error: {code, message}}}

The client is `context.identity` with `context.privateKey`, its key listed at stake 100 (role
owner, no policy), so it may confirm. `proposal` is the proposal document. `streams` are the agreed
invoice reads: an id maps to its document, or to `"unreadable"` (why: `no quorum of nodes
answered`); an id not in `streams` is not found (why: `not found on 2 agreeing nodes`).
`expected.tx` is the posted `$tx` without `$expire` (and without `$sigs`); `$o` keys are in the
signed order. For entry `payinvoice`, `$o` is `approved`, `to`, `tenant` (the escrow shard, only
while `tenantFee.state` is `"held"`), `invoice`, `wallet`, then `invoiceTenant` for a tenancy
invoice (the creator's shard worked out now, as `creatorShard` in `pay-invoice-tenancy.json`; none
for a hub or malformed invoice). A proposal without `invoice` or `recipient` is refused before
anything is read; the other errors come from the invoice read and the creator-shard read. Nothing
is posted on an error.
