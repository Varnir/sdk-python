# Changelog

## Unreleased

### Fixed: `add_key` refuses the identity's own owner key (2026-12-30)

Adding a key that is already attached replaces it on the ledger, so adding the owner's own key, in any role, would have
left the identity with no owner and nothing able to re-key it. It is now a `VALIDATION` error for every role, not only
when `expire` is set, and nothing is sent.

### Fixed: a write that nobody answered no longer says it is safe to call again (2026-12-29)

`NODE_UNREACHABLE` had `retryable` true for reads and writes alike. After a write, a node may have committed it and lost the reply,
and calling again signs a new transaction, so an app that trusted the flag could pay twice. The code is the same, but
`retryable` is now false when a transaction, an order or a scanner invoice was sent and nobody answered. **If you retry on
`retryable`, check your balance or the ledger before you send a write again.**

- Still true: reads, failures before anything was sent, `onboard`, `leave_tenant`, and `create_invoice` with a retry token
  (`fixed_expire_at`). Repeating those is safe.
- An error raised after the call claimed a wallet is never retryable, and `wallet_id` names the wallet. Use it: the same call
  again claims another. This now covers `create_scanner_invoice` with new wallets.
- `post_order`: when none accepts and any gateway does not answer, the error is `NODE_UNREACHABLE`, `retryable` false, because that
  gateway may have booked the order. It was `PLAN_LIMIT` or `TREASURY_GATED` if another gateway answered that.
  - The message says that the order may be resting and to check your open orders first. The refusal of another gateway, `PLAN_LIMIT` or `TREASURY_GATED`, is its `__cause__`.
  - Only an answer with status `ok` counts as booked. A proxy's page, or any other answer, is no answer. It counted as an accepted order.
- `place_order`: when one gateway asks for approval and another does not answer, the same signed order is raised for approval, as when all of
  them ask. If the proposal is refused, you get the `post_order` error, because the order may still be resting.
- `fill_order`: when the ledger accepts the fill but returns no transaction id, the error is `OUTCOME_UNKNOWN`. It was
  an answer with no `$umid`.

### Fixed: `market_order` could fill a second order after a lost reply (2026-12-29)

If a node took the fill and its reply was lost, the next node can refuse the same fill as already filled. `market_order`
read that as someone else's fill and filled the next order too, so the buyer could pay twice. It now stops with that
`LedgerRejection`, `after_transport_failure` set to `True`. **Check your balance or the ledger before you try again.** A clean "already
filled" still moves on to the next order.

A reply whose `commit` is not a number is an unknown outcome now. It raised `ValueError` or `TypeError`.

### Fixed: answers that do not say a transaction failed are now an unknown outcome (2026-12-29)

`send_to_any_node`, and every client method that sends through it, now gives a `LedgerRejection` with
`after_transport_failure` set to true for these answers. They looked like clean refusals, so an app could send a payment twice.

- `Result not confirmed, check <umid> before sending this transaction again`, which a coming Activeledger release adds as the
  last error. Every error is read now, not only the first.
- `Transaction Expired`: a node can answer it after an attempt that committed.
- `Transaction Exists` and `Could not check whether <umid> was already accepted`: the same bytes were accepted before, or the
  node could not tell.
- No commits and no errors, or a reply with no `$summary` (an HTTP 500 `{error}`).

`umid` is the transaction to look up when the answer names one, and `errors` is every error the node gave. When an
answer is undecided, the message is the undecided error, and the code follows it. The SDK never sends the transaction again
after such an answer. **Check the ledger before you do:** not finding the umid does not prove that nothing committed.

`VarnirClient.onboard` answers with the key's own identity when the ledger says "Stream Name Exists". It raised before.

### Changed: the bundled network registry (2026-12-29)

`src/varnir/networks.json` is regenerated from `@varnir/network-codes`. Base Sepolia: `https://base-sepolia.drpc.org` (slow and
rate-limited) is dropped from `publicRpcUrls`.

### Changed: `activeledger` 1.6.0 or later (2026-12-26)

Up from 1.4.0. Canonical JSON is stricter: an integer that would not keep its value as a JavaScript number (past 2^53,
unless a double holds it exactly) is refused before signing. Send such a value as a string; every amount this SDK
takes already is one.

Classical (secp256k1) signing now runs on `cryptography` (prebuilt wheels, OpenSSL) instead of `ecdsa`; signatures are
byte-identical. `ecdsa` is still installed, for deriving a public key from a private one.

### Removed (breaking): a guardian's withdraw is no longer offered (2026-12-07)

`withdraw_recovery_approval` and the `social_recovery.recovery_withdraw_input` builder are removed from the public surface (port of the chain-client change). Varnir.Recovery keeps its
`withdraw` entry unchanged; the SDK just does not offer it. The owner's cancel stays the way to stop a recovery.

### Changed (breaking): invoice creation never sends a tenancy member to a gateway (2026-12-06)

Breaking for a caller that matched on the code: on invoice CREATION, `TENANT_NEEDS_GATEWAY` becomes `VALIDATION` (refused
before signing: a tenancy that does not allow member-signed invoices) or `CONTRACT_REJECTED` (the ledger's own refusal). A ledger
refusal that only says the identity "belongs to a tenancy" (a hub create the ledger counts as a member's) is a generic
`CONTRACT_REJECTED`: "The ledger counts this identity as a tenancy member, so it refused the invoice: try again."

Port of the chain-client change. Every invoice is created on the ledger and signed by the member alone; the tenancy
gateway's `/v1/prepare-invoice` and `/v1/submit-invoice` are gone, so no invoice error points at them any more.

- A member whose tenancy does not allow member-signed invoices (no `memberSigned`, `live` signing, or an older
  membership record that names no tenancy) is `VALIDATION` before anything is signed, not `TENANT_NEEDS_GATEWAY`: "this
  tenancy does not allow member-signed invoices".
- The ledger's own refusal of a member's create for that reason ("this tenancy approves each invoice" or "needs a live tenancy key's signature") is `CONTRACT_REJECTED`, in the same words.
- `TENANT_NEEDS_GATEWAY` is unchanged for a `live` tenancy's transfers, withdrawals and invoice payments.

### Changed: social recovery is guardian identities (Varnir.Recovery `identity-v1`, 2026-12-04)

Port of the chain-client guardian-key recovery client (live contract Varnir.Recovery 1.0.178). No back-compat: the
emailed-code flow is gone from the contract.

- Removed: `submit_recovery_codes`, `resend_recovery_code`, the `{"id", "email"}` guardian list and `owner_email`.
- `setup_recovery(guardians=[<identity id>, ...], threshold=n)` and `update_recovery`: 3 to 10 distinct identity ids,
  not the owner's own, threshold 2 to count minus 1, checked before signing (VALIDATION).
- New: `acknowledge_guardian`, `approve_recovery`, `withdraw_recovery_approval`, `get_recovery_bond`,
  `bond_recovery`, `release_recovery_bond`. `start_recovery` takes `payer` (the identity holding the bond; never the
  target) and its `RecoverySession` carries `umid`.
- Every recovery request now goes to the ledger nodes, and every read (`get_recovery_config`, `get_recovery`, and the
  reads behind acknowledge, approve, withdraw, finalize, expire) needs 2 agreeing nodes, never a gateway. A read that
  fails raises a retryable `NODE_UNREACHABLE` instead of returning None. New client option
  `allow_single_node_recovery_reads` (a one-node dev ledger only). `get_recovery_bond` needs more than half of the nodes.
- New module `varnir.social_recovery`: the inputs, constants, `effective_recovery_config`, `acknowledged_guardians`,
  `is_recovery_protected`, `recovery_epoch_of`, `recovery_bond_split` and `recovery_refusal` (`RECOVERY_REFUSALS`).
- New shared vectors `tests/vectors/recovery-guardian.json` (generator `generate-recovery-guardian.ts`, format
  `README-recovery.md`). The emailed-code entries are gone from `requests.json` (18) and `results.json` (29).

## 0.10.0 - 2026-12-04

Version 0.10.0 in `pyproject.toml` and `varnir.__version__`. A GitHub-only release: tag `sdk-python-v0.10.0`; nothing is on PyPI. It covers everything since 0.9.0. The tag-free tenancy fee switch (`tenantFeeFromIdentity`) is OFF on testnet on 2026-12-04, so the tag-free withdrawal (W2), the fee bounds that use it and M-B on invoice payments change what this SDK signs only once it is switched ON; with it OFF a member's payment ends as before (a self-added tag the ledger refuses as switched off is sent once more untagged; an M-B payment is refused before signing). None of it is proven live yet.

### Changed: member invoice payments from policy keys and over approval thresholds (M-B, 2026-12-04)

Port of the chain-client change. Not yet proven
live; the tag-free switch is OFF on testnet.

- `pay_invoice`: a tenancy member's TAGGED payment from a key with a spending policy, or one that needs co-sign or
  treasury approval, is no longer refused before signing once tag-free tenancy fees are on (`read_tag_free_fees_on`,
  read fresh just before signing; any failure reads OFF). The ledger enforces the policy and raises the approval with
  the payer's tenancy fee in escrow (`proposal.tenant_fee`). Switch OFF: refused exactly as before. An untagged payment
  of a tenancy invoice that needs approval is still refused. The owner key's direct payment never reads the switch.
- `pay_invoice_approval_problem(..., tag_free_on=False)`: new keyword, as chain-client's `o.tagFreeOn`.
- New `VarnirClient.read_tag_free_fees_on(fresh=False)` and `varnir.tag_free_switch`
  (`read_tag_free_fees_on_from_nodes`, `clear_tag_free_switch_cache`), ported from chain-client `tag-free-switch.ts`:
  ON only when more than half of the configured ledger nodes serve `<CryptoTransfer id>:data` with
  `tenantFeeFromIdentity.enabled` exactly `true`; cached 2 minutes (a read no node answered, 30 s); never raises.
- `TransferProposal.invoice` (`{"id", "wallet"}`): what an invoice-payment proposal pays, as the ledger stored it.
- `confirm_transfer` confirms an invoice-payment proposal: it names `$o.to`, `$o.invoice`, `$o.wallet`, the escrow
  shard (`$o.tenant`) and, for a tenancy invoice, the creator's shard (`$o.invoiceTenant`, from the agreed node read at
  the confirm). One that records no invoice or recipient is refused before signing (VALIDATION).
- New shared vectors `tests/vectors/pay-invoice-mb.json` (generator `generate-pay-invoice-mb.ts`); the existing
  `pay-invoice-tenancy.json` is unchanged.

### Added: tag-free withdrawal (W2) and the tenancy fee quote (2026-12-03)

- An L1 withdrawal by a member of a tenancy (the same `identity_tenancy` rule a ledger transfer tags by) names its shard
  unsigned in `$o.tenant` with the fee bound `$i.owner.tenant = {version[, parentVersion][, maxFee]}`: no `id`, no
  `$r.tenant`, `$r.parent` for a sub-tenancy (`build_member_withdrawal`, ported from chain-client
  `buildMemberWithdrawal`). It enters at
  the tenant family's node, the advisory balance check counts amount + fee, and `SendResult.tenant` reports the shard
  and quote. The same switch-off rules as a transfer: refused because tag-free fees are off, it is sent once more plain
  and remembered for 5 minutes (the memory applies with a cap too: the capped withdrawal names no id); a remembered plain
  withdrawal refused "name its shard" clears the memory and is rebuilt with the shard once, in the same call.
- `send(max_tenant_fee=...)` now also caps an L1 withdrawal's tenancy `withdrawal` fee (below the quote: VALIDATION,
  nothing signed).
- `VarnirClient.quote_tenant_fee(amount_raw=...)` returns a `TenantFeeQuote` (`tenant_id`, `shard_id`, `transfer`,
  `withdrawal`) or `None` for a hub sender; reads only. New pure function `quote_member_fee`.
- `requests.json` and `results.json` regenerated: the four L1 withdrawal vectors (`send.toExternalAddress`,
  `send.settlementL1`, `send.toExternalAddress.ref`, `send.toExternalAddress.speed`) gain the own-stream read
  (`POST /a/stream`) before the order-book read.

### Added: tag-free tenancy fees, client side (2026-11-30)

- An on-ledger transfer with no named tenancy now reads this identity's own stream and, for a member of a live tenancy
  in `membership` signing (the ledger's `tenantOfIdentity` rule: `tm.m`, the hash, not revoked, not stopped, a sub's
  parent not stopped), names its one valid shard.
  Anyone else sends exactly as before. With the optional, highly recommended fee cap (`max_tenant_fee`) the transfer is the
  tagged form with the cap as `maxFee` (and `$r.tenant` while the shard copies are not all current, M3); a cap below
  the quoted fee is refused before signing. With no cap it is the tag-free form (`{version[, parentVersion]}`, no id,
  no bound; the ledger refuses a fee above 3% of the amount). A self-added tag the ledger refuses only because tag-free fees are off
  (a shard named without an id, a co-sign raise, a spending-policy key, a shard out of credits) is sent once more
  untagged. New pure functions mirror the reference: `membership_tenancy_id`, `identity_tenancy`, `is_switch_off_tag_refusal`, `proposal_escrow_shard`, `fee_bound_shape`.
- R2: confirming a co-sign proposal whose tenancy fee is held in escrow (`tenantFee.state` "held") names that shard as
  `$o.tenant`; the proposal carries it (`TransferProposal.tenant_fee`).
- Vectors: `tenant-tag.json` gains `identityTenancy` (28), `switchOffRefusals` (8), `escrowShards` (7) and
  `feeShapes` (13).
- Review follow-ups: a switch-off refusal that arrives after a transport failure is never retried untagged (the first
  send may have committed); after a switch-off retry the client sends untagged for 5 minutes without reading the
  tenancy (in memory, per client, never persisted; a change in the membership record ends it; an untagged send under that memory refused "name its shard", the switch now on, clears it and is sent once more, tagged, in the same call, and when that fresh read finds no usable tenancy the refusal is thrown with no second send, in every port alike; a send with a fee cap skips the memory, since the capped form names the tenancy id and the ledger accepts it with the switch off); a tenancy whose fee
  config the builder cannot use is sent untagged (the ledger decides) instead of blocking the send. `requests.json` and
  `results.json` are regenerated with the own-stream node read (`POST /a/stream`), which every harness now answers.

### Changed: no membership lease (2026-11-30)

- A tenancy membership has no lease any more (testnet contracts 1.0.168). The client no longer reads `tm.expires`: a member is judged on the record's hash and the
  tenancy's `revokedBefore` only, for a tagged transfer, a member-signed invoice, and paying an invoice as a member.
  A record past `expires` is still a member (it used to be refused with `TENANT_MEMBERSHIP_EXPIRED` or paid untagged).
  `TENANT_MEMBERSHIP_EXPIRED` is kept but no longer raised. The shared `tenant-tag.json` and
  `pay-invoice-tenancy.json` vectors gained the lease-less cases. The client assumes the lease-less ledger contracts that testnet runs.

### Added: `pay_invoice` pays tenancy invoices, and pays as a tenancy member (not yet proven live)

- `pay_invoice(invoice_id, *, tenant=None, as_member="allow")` now pays a **tenancy** invoice too: it names the creator's shard as `$o.invoiceTenant`, worked out as the contract proves it (`invoice_creator_shard`, in the new `varnir.invoice_tenancy`). It is refused before signing, with the retryable `NODE_UNREACHABLE`, when that shard cannot be worked out or the tenancy cannot price the payment (no usable fee config copy, lapsed, other epoch, or no `invoice.service` credit price).
- **A tenancy member always pays tagged** (decision Q1), for hub invoices too. The tag is added automatically for a member of the invoice's own tenancy; a member of another tenancy or a sub-tenancy must pass `tenant={"id": <master id>}`, else `VALIDATION`. A revoked membership pays untagged; a suspended tenancy is `CONTRACT_REJECTED` ("Nothing was signed"). A tenancy that signs every transfer itself is `TENANT_NEEDS_GATEWAY`. A payment that names a tenancy and would need a co-signer's or the treasury's approval, or a tagged one from a key with a spending policy, is `VALIDATION`. `as_member="refuse"` is for a surface that cannot name a tenancy.
- `VarnirInvoicePayment` gains `service_fee` (about the most the invoice's tenancy takes), `payer_fee` (the member's own fee `t`) and `shard_ids`.
- New pure helpers: `build_member_pay_invoice`, `pay_invoice_payer_tenancy`, `pay_invoice_member_here_problem`, `pay_invoice_approval_problem`, `invoice_quote`; `pay_invoice_tx` takes `invoice_tenant`, `pay_invoice_doc_problem` takes `tenancy=True` and `pay_invoice_funds_problem` takes `payer_fee`. Pinned by the shared `pay-invoice-tenancy.json` vectors (builds 5, docChecks 9, funds 4, payerTenancy 18, memberHere 4, approvals 18, creatorShard 8, unpriceable 12); `pay-invoice.json` (3 builds, 41 checks) is unchanged.
- Not yet proven live. The ledger switch (`payInvoice.enabled`) is off.

### Added: `pay_invoice(invoice_id)` (pay an open hub invoice from a balance)

- `pay_invoice(invoice_id)` builds, signs and sends a `Varnir.CryptoTransfer` `payinvoice`: the payer's ledger balance pays an open Varnir hub invoice in one transaction, no L1 transfer. Ported from `@varnir/chain-client` (`payInvoice`). The invoice, the merchant wallet's open-invoice index and the payer's balance are read from agreed ledger nodes (never a gateway) and the call is refused before signing when it cannot be paid: `NOT_FOUND`, `ALREADY_SETTLED` (not open, expired, or already paid), `VALIDATION` (your own invoice, a payment already held, a tenancy invoice: pay it on L1), `INSUFFICIENT_BALANCE`. A lost reply re-reads the invoice: paid by this identity is `ALREADY_SETTLED`, anything else `OUTCOME_UNKNOWN`. Returns `VarnirInvoicePayment` (`invoice_id`, `umid`, `held`/`hold`, `proposal`). `send()` and its routing are unchanged.
- New pure helpers in `varnir.invoices`: `pay_invoice_tx`, `pay_invoice_doc_problem`, `pay_invoice_funds_problem`, pinned by the new shared `pay-invoice.json` vectors (3 builds, 41 checks).
- Not yet proven live. The ledger switch (`payInvoice.enabled`) is off, so the ledger refuses a payment until it is switched on.

### Changed: open-invoice helpers keep a reserved entry

- `open_invoices_of` / `next_free_invoice_amount` keep a wallet index entry that carries `reserved` (a held `payinvoice` payment) past its expiry, and an entry without a string `invoiceId` is not taken, as `Varnir.Invoices` `openIndexOf` and `@varnir/chain-client` do. A listed entry names its hold. Five new shared `nextFree` vectors pin the rule.

### Changed: the cancel of a held invoice payment names its wallet

- `cancel_held_transfer` names the invoice's wallet as `$o.wallet` when the hold is a held ledger payment of an invoice (`Varnir.CryptoTransfer` `payinvoice`: the hold stream's `invoice.wallet`), which the contract requires so the invoice's reservation is cleared; any other hold's cancel is unchanged. New helper `held_invoice_wallet`. Ported from `@varnir/chain-client`. Speed-up of such a hold is refused (next entry). Paying an invoice from a balance is not live (contract switch off). Not yet proven live.
- `speed_up_transfer` of a held ledger payment of an invoice (`Varnir.CryptoTransfer` `payinvoice`: the hold stream records `invoice`) is refused with `VALIDATION` before anything is signed or any code attempt is spent: its release needs the invoice's streams (`$o.wallet`, `$o.invoice`, and `$o.invoiceTenant` for a tenancy invoice), which this call does not name. Wait for the hold to end, or cancel it with `cancel_held_transfer`. Any other hold's speed-up is unchanged. Not yet proven live.

### Changed (breaking): invoices are created on the ledger

- `create_invoice` now builds, signs and sends a `Varnir.Invoices` `create` locally (own owner key, nodes direct, like `send`), then registers the display copy with the scanner (`POST /api/invoices` with `ledgerInvoiceId`). Signature: `create_invoice(*, name, amount, chain=None, wallet_id=None, currency="native", new_wallet=False, key_method="standard", expires_at=None, expires_in=None, on_amount_taken="refuse", description=None, reference=None, callback_url=None, fixed_expire_at=None)`. It reuses a wallet the account already owns, declines an amount already open on the wallet and names the next free one (`error.next_free_amount`; `on_amount_taken="next_free"` opts in to using it, with `amount_adjusted`), and returns the invoice with `address`, `chain`, `token`, `amount`, `raw_amount`, `wallet_id`, `expires_at`, `umid` and `registered`/`registration_error`. A tenancy member gets `TENANT_NEEDS_GATEWAY`.
- Added `cancel_invoice(invoice_id)` (`Varnir.Invoices` `cancel`), `register_invoice(invoice_id, name=..., ...)`, `VarnirInvoiceCancel`, and the pure helpers in `varnir.invoices` (`invoice_create_tx`, `invoice_cancel_tx`, `invoice_id_of`, `invoice_index_key`, `next_free_invoice_amount`, `parse_invoice_amount_taken`), pinned by the new shared `invoices.json` vectors. `VarnirError.next_free_amount` names the free amount of an `INVOICE_AMOUNT_TAKEN` refusal. The testnet config now lists the `invoices` contract.
- **Renamed:** the old scanner-only path (`wallet_ids=` / `new_wallets=`) is now `create_scanner_invoice`, for a network whose scanner has not switched invoices onto the ledger. Its request vector is unchanged.

### Added: ledger-invoice follow-ups

- A clean `Transaction Exists` on a create is never `CONTRACT_REJECTED`. With `fixed_expire_at`: a fresh wallet read and the retry lookup, then the invoice the entry's umids name (sha256 of the `$tx` as sent and of the whole entry as sent; `entry_umid_candidates`), read with the agreed invoice read: ours and open is returned and registered; ours and paid, cancelled or expired is `ALREADY_SETTLED` with the new `VarnirError.invoice_id`; anything else `OUTCOME_UNKNOWN`. The same after a refusal following a transport failure. Without the token: `OUTCOME_UNKNOWN`. A retry after the first invoice was paid is now `ALREADY_SETTLED`, no longer a second invoice under the same token. A retry makes no second invoice when the rebuilt create is identical (same token, wallet and amount; classical keys at any build, every key at Activeledger build 51103 or more); below 51103 with a post-quantum key, or when the retry picks another wallet or amount, a second invoice is possible. Not yet proven live.
- Member-signed tenancy invoices: a member of a tenancy in membership signing whose invoice fee rule has `memberSigned: true` signs a tenancy invoice itself (`invoice_terms_for`, `invoice_create_tx(tenant=...)`, `$o.tenant`, `$r.tenant`, sent at the tenancy's entry node); `VarnirInvoice.tenant` (`VarnirInvoiceTenant`) carries the tenancy, shard and fees. Other tenancies stay `TENANT_NEEDS_GATEWAY` (the gateway path is not in the SDK). A wallet with the creator's own tenancy's deposit fee rule is usable. Not yet proven live.
- Deposit minimum on `create_invoice`: an amount below the asset's default deposit minimum (`varnir.deposit_minimum`, ported from `@varnir/network-codes`) is `VALIDATION` before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first). Not yet proven live.
- Pinned by the new shared `invoices-followups.json` vectors.

### Fixed: "Nothing was signed" only where true

- An error raised after a signed create was refused (no usable wallet, an unreadable wallet, a claimed wallet not visible yet, a next amount past 30 digits) says "Every create this call signed was refused, so nothing was committed." instead of "Nothing was signed."

### Fixed: invoice hardening (cross-port review pass)

- A token's address and decimals for `create_invoice` come from the token registry stream read from the ledger nodes through the agreed invoice read (never a gateway), not from `list_tokens()`/`get_token()`: a lying or stale gateway can no longer make the SDK sign wrong decimals or another token's address. An unreadable registry is a retryable `NODE_UNREACHABLE` (nothing signed); a token with `enabled: false` is refused; an ambiguous symbol is a `VALIDATION` instead of silently dropping entries without decimals; decimals must be a whole number 0 to 36. `VarnirToken` gains `enabled` (default `True`).
- A create WITHOUT `fixed_expire_at` where every node fails on submit is `OUTCOME_UNKNOWN` (check `list_invoices()`; do not retry blindly), no longer a retryable `NODE_UNREACHABLE` whose "call again" made a duplicate in `next_free` mode.
- The single-node invoice read is no longer keyed off `config.name == "testnet"` (which `network_config(..., ledger_nodes=...)` keeps). It applies only when the configured `invoices` contract is the testnet's id or `VarnirClient(allow_single_node_invoice_reads=True)`; otherwise `max(node_read_quorum, 2)`, and fewer configured ledger nodes than that is a `VALIDATION` up front from `create_invoice` and `cancel_invoice`.
- A retry token already in the past with a short `expires_in` runs the lookup-only path instead of failing `VALIDATION` "expiry must be after now".
- Pinned: a listed wallet the nodes agree does not exist, during a retry scan, is `OUTCOME_UNKNOWN` with nothing signed.

### Added: the tenant deposit fee

- `quote_deposit_fee(rule, asset_key, amount, first)`, `deposit_fee_charged(wallet_state, current, ceiling, asset_key, amount)` and `parse_deposit_fee_rule(wallet_state)` in `varnir.tenant_tag`: the tenant deposit fee on one credited amount (max(floor(amount x bps / 10000), min), plus the activation on a wallet's first credited deposit, never more than half the amount), what the ledger charges (the lower of the wallet's `depositFeeRule` snapshot and the tenant's current rule clamped to Varnir's ceiling; the snapshot only on a wallet of the rule's tenant, the activation derived from the wallet: its snapshot row has one and `depositFeeActivated` is unset; a hex token looked up in lower case; a malformed row is no row), and reading the snapshot off a wallet's state. Pinned by the shared `deposit-fee.json` vectors.

### Added: payout status "Awaiting refund" (2026-11-23)

- `payout_status(..., refund_at=None)` and `payout_status_of` (reads `refundAt`): a payout the network refused at the gas estimate reads "Awaiting refund" (`AWAITING_REFUND_LABEL`) until its refund time, then "Failed — refunded" with the same reason; one that went through after all reads "Confirmed". Shared `core.json` vectors.

### Changed: the bundled network registry (2026-11-18)

- `src/varnir/networks.json` is regenerated from `@varnir/network-codes`. Ethereum Sepolia: `https://0xrpc.io/sep` (it stopped at the 2026-11-18 fork) is dropped from both lists; `publicRpcUrls` is now publicnode, nodies, `https://ethereum-sepolia-rpc.blockreq.com` (added), and `scanner.rpcUrls` is publicnode, `https://ethereum-sepolia-rpc.blockreq.com` (added), `https://11155111.rpc.thirdweb.com` (added). Arbitrum Sepolia and Polygon Amoy gain a third, last `scanner.rpcUrls` entry: `https://421614.rpc.thirdweb.com` and `https://80002.rpc.thirdweb.com`.

### Removed

- **Removed:** `consolidate()` (the gateway route was removed; consolidation runs inside the gateway), with its `VarnirConsolidation` type. Its request vector is gone from `requests.json`.

### Fixed

- The client's memory of held transfers no longer grows without bound in a long-running process, as in the reference. `wait_for_transfer` drops an entry when it sees the hold released, and `speed_up_transfer` (on release) and `cancel_held_transfer` drop the one they act on; entries older than a hold lasts (24 h) are evicted on the next insert; at most 1,000 are kept, oldest first. Forgetting a hold is a direct lookup, not a scan. A hold that `wait_for_transfer` sees cancelled elsewhere is still remembered (until it ages out), so a repeat `wait_for_transfer` still rejects at once. No public API change.

- A recovery record whose `target` is an empty string is no record, as the reference now reads it: `get_recovery` answers `None` and the session methods raise `NOT_FOUND`, rather than signing `$o.target.$stream: ""`. Pinned by two new `results.json` cases.

- `submit_recovery_codes`, `finalize_recovery` and `expire_recovery` no longer read an unreadable recovery record as a missing one. A missing record stays `NOT_FOUND`; a read that failed is `NODE_UNREACHABLE`, retryable, with the read error as `__cause__`. Nothing is signed or sent in either case. `get_recovery` itself is unchanged: it still answers `None` for any failure. Pinned by nine new `results.json` cases.

## 0.9.0 - 2026-11-12

### SDK parity wave 1 (Python)

Added, each driven by the shared vectors (`requests.json` 155 requests over 98
methods, `results.json` 60 cases, `core.json` helpers):

- Order book: `get_order_book` reads `/book/orders` first, `/orders` when that is
  not a list; every book reader uses it. The advisory reserved/available guard
  (`strict_reserved_guard` option) now runs on `send`, `transfer_on_ledger`,
  `create_order` and `build_swap`.
- `get_balances` returns the derived list: `chain`, `reserved`, `available`,
  `reserved_known`, `held`; a native balance on an unknown network is symbolled
  by its ledger code and an unknown token by its key.
- Order proposals: `place_order`, `propose_order`, `get_order_proposal`,
  `list_pending_order_approvals`, `approve_order`, `void_order_proposal`,
  `release_order_hold`.
- New-recipient withdrawal holds: `SendResult.hold`, `get_transfer_hold`,
  `speed_up_transfer`, `cancel_held_transfer`, `get_withdrawal_hold_setting`,
  `set_withdrawal_hold`, `learn_known_addresses`, `varnir.withdrawal_hold`.
- Wallet check: `check_wallet` (with the TronGrid reader and the signed proxy
  fallback), `quote_wallet_check`, `list_wallet_checks`, `get_wallet_check`,
  `share_wallet_check`, `revoke_wallet_check_share`, and the `WalletCheck*`
  errors.
- Social recovery, all twelve methods; `leave_tenant`.
- Pure helpers: `sign_message`, `verify_message`, `find_lookalike`,
  `payout_status`, `parse_plan_limit`, `advanced_offered_on`,
  `markets_access_message`, `membership_master_of`, `order_needs_approval`.
- Error codes `IDENTITY_RECOVERED`, `WITHDRAWAL_HELD`, `HOLD_*`, and the
  wallet-check codes, classified as the reference does.
- `network_config(contracts=...)`; the testnet config carries `recovery`,
  `plans` and `plansConfig`.
- `watch_pending_approvals(on_error=...)`.
- Tests: a guard that fails when `requests.json` records a method nothing
  drives, or on a stale entry.

Changed (behaviour of existing methods):

- `gateway_get` / `gateway_post` return a plain-text body as text instead of
  raising on JSON decode (so `get_transfer` of an unknown umid is `None`).
- `wait_for_transfer` accepts a umid or a `SendResult`/dict, defaults to 120 s
  and 2 s (was 30 s and 1 s; the first parameter is now `transfer`, and `umid=` still
  works as a keyword), and raises `CONTRACT_REJECTED` on a refunded
  (`success: false`) receipt instead of returning it.
- `watch_pending_approvals`: an exception raised by `on_pending` is now swallowed
  into `on_error` (or dropped) instead of ending the watch.
- `list_transactions` default `limit` is 25 (was 20), as the reference.
- `add_key` policies are sent as the reference sends them: `version: 1`, and
  `SpendPolicy` takes `co_sign_over`, `recipients`, `assets_allowlisted`.
- `get_identity_meta` asks for `<id>%3Astream`; `list_ledger_keys` issues both
  reads even when one fails.
- `submit_swap` no longer refuses a swap carrying fewer than two signatures; it
  sends it and the ledger decides, matching the reference.
- `post_order` surfaces the gateway's `PLAN_LIMIT` and `TREASURY_GATED` refusals.

### Changed

- Node reads default to ONE node: `node_read_quorum` now defaults to 1 (was 2).
  Nodes are asked one at a time in `ledger_nodes` order; a node's usable answer
  (including "not found") is believed and no other node is asked; only a node
  giving no answer (transport failure, timeout, non-2xx, over the size caps,
  not a JSON array, locked, no string `_rev`, uncanonicalisable) falls through
  to the next. All failing is `TENANT_READ_FAILED`. `node_read_quorum` >= 2 is
  strict mode, unchanged; validation is now "at least 1". Vectors: 69 node-read
  cases (49 strict, 20 single-node with exact `requests`).

### Added

- `transfer_on_ledger(tenant={"id": ...})`: a membership-mode tenant-tagged
  transfer, built and sent by the SDK with no tenant gateway. It reads the
  tenant master, a sub-tenant's parent and the member's `tm` straight from the
  public ledger nodes (`POST /a/stream`) and accepts a read only when
  `node_read_quorum` nodes (default 1 = one node; 2 or more = strict agreement) agree on `_rev`, `umid` and
  content (`node_read_gateway_fallback`, default `False`, is the only way a
  gateway is asked). The transfer is signed by the sender alone and enters at
  the tenant family's node by rendezvous hashing (`entry_node_order`), with the
  lock-refusal retry. New codes `TENANT_NOT_MEMBER`,
  `TENANT_MEMBERSHIP_EXPIRED`, `TENANT_NEEDS_GATEWAY`, `TENANT_READ_FAILED`;
  the result carries `tenant.shard_id` and `tenant.quote`. New modules
  `tenant_tag`, `node_read`, `entry_node`; conformance to the TypeScript
  vectors in `tests/vectors/tenant-tag.json`. Every request now sends
  `Accept: application/json`. `leave_tenant` is not ported yet (the port spec
  does not cover it).

- `create_invoice(new_wallets=CreateInvoiceNewWallets(chains=[...], key_method="standard"))`
  gives an invoice its own brand-new wallets: one per distinct chain, all
  claimed and assigned in ONE AssignOwner transaction (a "Key already
  assigned" refusal is retried with fresh claims, up to three attempts), then
  sent as the invoice's `walletIds` with `"newWallets": true` appended last.
  `create_wallet` shares that path. The created wallets
  come back on `VarnirInvoice.wallets`. `wallet_ids` is now optional; give
  one or the other, not both. A native-coin invoice takes one chain only,
  refused before any wallet is created. Because the new wallets are not waited
  for in the wallet index, a POST refused with "Every wallet must belong to this
  identity" is re-signed and retried (up to 10 times, 1.5 s apart), for new
  wallets only. Without `new_wallets` the request is unchanged.

- Bitcoin Signet (`btc-signet`), beside `btc-testnet4`: the Bitcoin address
  table knows it (the same format as testnet4: `tb1...`, P2PKH 0x6f, P2SH
  0xc4; mainnet and regtest addresses are refused on it), and it is on the
  testnet chain list, from the regenerated `networks.json` and vectors.

### Changed

- `create_wallet` sends `?identity=<id>` on the pool claim, so the gateway can
  refuse an account already over its plan's wallet cap. That refusal
  (`code: "plan_limit"`) now fails at once with `VarnirErrorCode.PLAN_LIMIT`
  and the gateway's own message, rather than asking the next gateway.

- `send()` now checks the destination for the requested network before the
  by-address lookup and before signing, and refuses with `VALIDATION` (nothing
  is looked up, signed or sent). Inputs now refused that were passed through
  before: a mixed-case EVM address with a bad EIP-55 checksum; an address with
  surrounding whitespace; an EVM address without `0x`; a Tron address in its
  42-hex `41...` form (only the `T...` base58check form is a destination);
  an upper-case 64-hex identity id (identity ids are lower-case); an identity
  id under `settlement` `l1` (it is a ledger target, not an L1 address); an
  address of the wrong family for the network (a Tron address on an EVM
  network, an EVM address on Tron or Bitcoin, a mainnet Bitcoin address on
  testnet4); and any network whose family has no destination rules (Solana
  today), which fails closed. A send with no destination is refused too where
  the type allows it. Core contract section 5.2.

### Changed (scanner API, no SDK code change)

- `createInvoice` with a native coin (`currency: "native"`), or a token that
  is not a USD stablecoin, now needs every wallet on ONE network: wallets on
  more than one network are refused with HTTP 400 ("An invoice in a native coin
  or a non-stablecoin token accepts wallets on that coin's network only.").
  Stablecoin invoices may still span networks. The scanner also accepts a
  `currencies` list (several USD stablecoins, each payable as the full amount),
  which this SDK does not send yet.

### Added

- Arbitrum Sepolia is a chain: `VarnirChain.ARB_SEPOLIA` (`"arb-sepolia"`).
- Polygon Amoy is a chain: `VarnirChain.POLYGON_AMOY` (`"polygon-amoy"`).
- Base Sepolia is a chain: `VarnirChain.BASE_SEPOLIA` (`"base-sepolia"`, its
  own ledger code), from the regenerated `networks.json`.

## 0.1.0 - 2026-09-28

### Changed

- Activeledger's SDK now comes from PyPI as `activeledger>=1.4.0,<2` (the
  distribution was renamed from `activeledger-sdk`; the import package is
  unchanged). The git-tag pin and hatch's `allow-direct-references` are gone.

### Fixed

- **A co-sign proposal behind a lagging read.** `send` / `transfer_on_ledger`
  decided "held or sent" by reading the streams the transaction created, and a
  not-found read meant "not a proposal". Under Activeledger v5's P2P commit the
  gateway can read a node that has not written the commit yet, so a held
  transfer was reported as sent. Every created stream is now re-read with
  backoff (six reads over ~7.75 s), pinned by the generated `readback.json`
  vectors. If one never appears, the call raises the new `OUTCOME_UNKNOWN` error
  code carrying the committed umid: the transaction committed and must not be
  resent.

- **`confirm_transfer` on a held on-ledger transfer.** The confirm named no recipient, so
  the contract had nobody to credit and the confirm failed in commit (engine
  1301). It now names the proposal's stored recipient stream on `$o.to` as
  `{"$stream": id}`, exactly as `@varnir/chain-client` does. The contract
  checks it and restores the wallet and address from the proposal. Pinned by
  the `confirmTransfer.heldTransfer` request vector. `TransferProposal` gains `entry` and `recipient`.
- A transfer proposal raised before the ledger stored a recipient is refused
  with `VALIDATION` ("proposal predates recipient storage; void and
  resubmit") before anything is sent.
- The confirm now sends the reference's shape: `$entry` `"sign"` with the
  stored terms restated on `$i.owner`. It used to send `$entry` `"confirm"`
  with only `$stream`, which the contract accepted but no vector pinned.
- Needs the matching Varnir.CryptoTransfer deploy.
