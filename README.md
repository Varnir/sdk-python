<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/readme-header-dark.png">
  <img alt="Varnir" src="assets/readme-header-light.png">
</picture>

# `varnir` — the Varnir SDK for Python

Identities, wallets, balances, payments and policy-scoped keys on Varnir.

This package is the Python sibling of [`@varnir/chain-client`][ts], and of the
[.NET][net], [Kotlin/JVM][jvm], [Go][go], [PHP][php], [Rust][rust], [Dart][dart]
and [Swift][swift] ports. All nine implement the same written specification —
[the SDK core contract][core] — so an amount, a network code or an error code
means the same thing in every language. Where any two disagree, one of them is
wrong, and the golden vectors in `tests/vectors/` are there to make that a
failing test rather than a rejected payment.

## Why it exists

A business that builds Varnir payments and settlement into its own product does
it through an SDK: send across chains (settling on the ledger when the
recipient is on Varnir, over the chain when not), raise invoices, and verify
webhook deliveries, with every transaction signed by a key that stays in the
caller's own process. That integration is how customers on the paid plans
(Hobbyist, Trader) use Varnir, and what it moves is metered in plan credits
([credits](https://docs.varnir.site/commercial/credits)). This
port exists so a Python backend can do it natively, held to the same bytes as
the TypeScript reference by the shared golden vectors.

## It does not reimplement cryptography

Canonical JSON, transaction building and **all signing** — post-quantum and
classical secp256k1 — come from [Activeledger's own Python SDK][alpy], exactly
as `@varnir/chain-client` depends on `@activeledger/sdk-node`. There is
deliberately no `canonical.py`, no `pq.py` and no native code in this package.

That is not tidiness. Signatures are over the *exact bytes* of a serialised
transaction, so a second implementation of byte-exact signing is a second thing
that can disagree — and a disagreement there is a payment the ledger rejects
for reasons that say nothing about serialisation.

The classical half was ours until upstream shipped secp256k1 with RFC 6979 and
low-S normalisation in v1.1.0. It now delegates, and the golden vectors are
what gated that swap. Deriving a public key from a private one is all that
remains on `ecdsa` here: upstream's `from_keys` takes both halves and offers no
derivation.

## Install

Python 3.9 or later. `varnir` is not on PyPI yet, so install it from a
checkout of this repository:

```bash
pip install -e .
```

Activeledger's SDK is on PyPI as `activeledger` (1.6.0 and later), so `pip`
fetches it from there.

Post-quantum identities (Falcon-512, ML-DSA-65) need one extra:

```bash
pip install -e '.[pq]'
```

PQ is opt-in for the reason Activeledger made it opt-in upstream: `liboqs-python`
does not bundle liboqs and builds it from source on first import, needing git,
CMake, a C compiler and OpenSSL headers. Requiring all four to `pip install` a
client SDK is close to unusable. **Classical (secp256k1) identities work
without the extra.**

## Use it

```python
from varnir import VarnirClient, to_raw_amount

# The identity id is DERIVED from the public key, not looked up - so this
# works before the identity has ever been onboarded, and needs no network call.
client = VarnirClient.for_public_key("0x02a1633cafcc01eb...")

for balance in client.get_balances():
    # `raw` is always exact - it is what the ledger stores, in smallest units.
    # `amount` is a convenience rendering, and is None when the token's
    # decimals are unknown rather than being guessed at.
    print(f"{balance.network} {balance.token}: {balance.raw} raw", balance.amount)

# Keys, with their scopes, spend policy and expiry.
for key in client.list_ledger_keys():
    state = "expired" if key.is_expired else "live"
    print(key.label, key.stake, state, list(key.scopes))
```

To move money the client needs the private key. `VarnirClient.onboard` puts
the key on the ledger if it is not there yet (idempotent) and returns a client
that signs with it; `VarnirClient(identity=..., private_key=...)` acts for an
identity that already exists.

```python
client = VarnirClient.onboard(private_key)          # network="testnet" by default

result = client.send(chain="niles", to="TSC9KBw...", amount="1.5", speed="instant")
if result.settled:
    print("sent", result.umid, result.settled_on)   # 'l1' or 'ledger'
else:
    # Over the key's co-sign threshold: a proposal, and NO money has moved.
    print("held for approval", result.proposal)
```

Amounts are strings, end to end:

```python
to_raw_amount("1.5", 6)    # '1500000'
to_raw_amount("1.5", 18)   # '1500000000000000000'
to_raw_amount("0.1", 0)    # ValueError: rounds to zero
```

There is no float anywhere in the money path, and a float argument is refused
rather than coerced. A float cannot hold 18 decimal places; at wei scale the
rounding error is whole tokens.

## The repeat-payment guard: `ref` and `repeat`

`send` and `transfer_on_ledger` both take an optional keyword-only `ref` and
`repeat`. The contract refuses an identical payment (same sender, asset, raw
amount, recipient and `ref`) sent again within 10 minutes:

```python
try:
    client.send(chain="niles", to=other, amount="1.5", ref="invoice-42")
except VarnirError as err:
    if err.code == VarnirErrorCode.REPEAT_PAYMENT:
        print(f"already sent as {err.prior_umid} at {err.prior_at}")
```

* `ref` distinguishes an otherwise-identical payment — two sends that differ
  only in `ref` are not a repeat. Any key may set it. Outside 1-256
  characters it raises `VarnirErrorCode.VALIDATION` **before any request is
  made** — no network call, no signature.
* `repeat=True` deliberately resends an identical payment made in the last 10
  minutes. Only the stake-100 **owner** key may set it; any other key gets
  `VarnirErrorCode.NOT_OWNER` (`"Repeat override needs the owner key"`).
* On the wire, `ref` then `repeat` are appended to `$i.owner` after every
  other field, and `repeat` is written only when `True` — a caller that sets
  neither signs exactly the same bytes as before.

## Committed but not confirmed: `OUTCOME_UNKNOWN`

`send` can raise after the transaction already committed: if the stream it
created can't be read back in time (read-after-write lag, more likely under
Activeledger v5's P2P commit), the SDK doesn't know whether it moved money or
is held for co-sign. **Never resend** on this error — confirm first:

```python
try:
    client.send(chain="niles", to=other, amount="1.5", ref="invoice-42")
except VarnirError as err:
    if err.code == VarnirErrorCode.OUTCOME_UNKNOWN:
        print(f"commit unknown: {err.committed_umid}")
        # err.message names the created stream to check with get_transfer_proposal,
        # or look err.committed_umid up in the transaction history.
```

See [the error taxonomy](https://docs.varnir.site/sdk/core-contract#6-error-taxonomy).

## When to call again: `retryable`

`retryable` on an error means the same call may be made again without checking
anything. It is true on `NODE_UNREACHABLE` from a read, or before anything was
sent. It is false when a write was submitted and nobody answered: a node may
have committed it, and calling again signs a new transaction, which can pay
twice. Check your balance or the ledger first. Three writes stay `true`,
because repeating them is safe: `onboard`, `leave_tenant`, and
`create_invoice` with a retry token (`fixed_expire_at`). An error raised after the
call claimed a wallet is never retryable and names it in `wallet_id`: use that
wallet, do not claim another.

## Payout speed on `send`: `speed`

An L1 withdrawal can say how quickly it should go out. `speed` is one of
`PAYOUT_SPEEDS` — `"economy"` (within 24 hours, the default), `"standard"`
(within an hour) or `"instant"` (straight away, on its own); `PayoutSpeed`
names them:

```python
from varnir import PayoutSpeed

result = client.send(chain="niles", to="TSC9KBw...", amount="1.5", speed=PayoutSpeed.INSTANT)
result.speed           # 'instant' - 'economy' when omitted; None unless it went out on L1
result.speed_recorded  # True/False when you passed speed; None when you did not
```

* **Not acted on yet.** Every withdrawal still goes out immediately and is
  charged at the Standard rate; the choice is recorded for when batching
  ships.
* It is **never signed into the `$tx`** — not the umid, not the repeat-payment
  fingerprint. An explicit speed is recorded afterwards by a separate, signed,
  best-effort `POST /api/withdrawals/speed` (retried once on a 503 or network
  error). That request never raises: `speed_recorded is False` means only the
  preference was not stored — the money already moved, so do not send again.
  It is signed with the client's own `private_key`, never a `use_api_key` key,
  because the route accepts only the identity's onboarding key.
* An omitted speed sends nothing extra. A ledger settlement and a held
  proposal carry no speed and record nothing.
* An unknown value raises `VarnirErrorCode.VALIDATION` **before anything is
  sent**.

## Invoices on the ledger

`create_invoice` makes the invoice on the ledger (`Varnir.Invoices`), signed
with your own owner key and sent to the ledger nodes by the SDK. The scanner
holds no key and creates nothing: it keeps a display copy (name, description,
reference, webhook URL), sends webhooks and serves the pay page. The ledger
holds only the wallet, `network`, `token`, `amount` and the expiry, and the
ledger alone decides which payment pays it.

```python
invoice = client.create_invoice(
    chain="niles",
    name="Order 1042",
    amount="25",                 # a human decimal, scaled at the token's decimals
    currency="USDT",             # "native", a token address, or its symbol
    reference="order-1042",
    callback_url="https://shop.example/hook",   # webhooks: see below
)
print(invoice.url)               # the pay page
print(invoice.address, invoice.amount)           # what the payer pays, and where
```

A token may be named by its symbol or its contract address. On a Tron network the address may also be in Tron's base58 form (`T...`): it is decoded (base58check, version byte `0x41`) to the hex form the token registry uses, and a bad checksum is refused. On any other chain a `T...` address is refused with `VALIDATION` before anything is signed.

* **One wallet, reused.** An invoice is paid to one wallet in one asset. The
  SDK reuses a wallet you already own on `chain` (the first that is not full),
  so one address carries invoice after invoice. It claims a wallet only when
  you have none or all are full; `new_wallet=True` always claims a fresh
  address (counts towards your plan's wallet allowance). `wallet_id=` names a
  wallet yourself.
* **Same amount twice.** The ledger refuses a second open invoice for the same
  amount and asset on a wallet. By default the SDK declines it (never adjusted)
  and raises, with the next free amount on `error.next_free_amount`.
  `on_amount_taken="next_free"` opts in to using that amount: it sets
  `invoice.amount_adjusted`, and **the payer must pay `invoice.amount`**, which
  differs from what you asked.
* **Expiry.** `expires_in` (seconds) or `expires_at` (ms); at most 30 days.
  A wallet holds at most 20 open invoices by default, and 30 days is the
  default longest expiry (the contract owner may set 1 to 50 and up to 90 days).
* **Retrying after a lost reply.** `fixed_expire_at` (ms, a few minutes ahead,
  at most 30 minutes) is the retry token and it is the invoice's expiry
  (`expires_at` is refused with it). Pass it from the start on any call that may
  need a retry, and make it **unique per logical request** (add random
  milliseconds; a bare timestamp is not enough). If a call fails with
  `NODE_UNREACHABLE` or `OUTCOME_UNKNOWN` the invoice may exist. A call WITH a token
  that fails this way is safe to repeat: call again with
  the same arguments and mode (the same `chain` or `wallet_id`; `new_wallet=True`
  is refused with a token) and the same `fixed_expire_at`: the SDK scans all open
  entries of your candidate wallets for your own invoice with that expiry and
  returns it (registered again, last write wins) instead of creating another. A
  hit at an amount that cannot be this request's (lower, or any other in
  `refuse` mode) is another request that reused the token: `VALIDATION`. A
  different `wallet_id`, `expires_in`, mode or amount is a new request. A call
  with a token never claims a wallet: with none usable it raises `VALIDATION`
  ("claim one with `create_wallet()` and pass `wallet_id`"; a failure after a
  claim carries `error.wallet_id`). The pay-to address and the amount recompute are read from the ledger nodes, as strong as `node_read_quorum` (default: one node; set 2 or more for agreement on the address; the SDK requires at least 2 unless the configured `invoices` contract is the testnet's id or the client has `allow_single_node_invoice_reads=True`, and refuses with `VALIDATION` up front when fewer ledger nodes are configured) and never through the gateway fallback. The token registry (a token's address and decimals, signed into the invoice) is read the same way, never from a gateway: unreadable is a retryable `NODE_UNREACHABLE` with nothing signed; a disabled token, an ambiguous symbol or one without valid decimals is `VALIDATION`. If no open
  invoice is found but the ledger refuses the rebuilt create as
  `Transaction Exists` (the identical bytes were committed before), the SDK
  reads the invoice those bytes made by the entry's umid (both build rules):
  yours and open is returned and registered; yours and since paid, cancelled or
  expired is `ALREADY_SETTLED` with `error.invoice_id` (a new invoice needs a new
  token); anything else is `OUTCOME_UNKNOWN`. A retry with the same token makes no second invoice when the rebuilt create is identical (same token, wallet and amount; classical keys at any build, every key at Activeledger build 51103 or more); below 51103 with a post-quantum key, or when the retry picks another wallet or amount, a second invoice is possible. Without a token a `Transaction Exists` is
  `OUTCOME_UNKNOWN`, never `CONTRACT_REJECTED`. *Not yet proven live.* **Known limit:** a node that
  timed out can still commit the first transaction until 25 minutes after the token.
  The fully safe recipe is to wait until `fixed_expire_at` has passed by
  25 minutes (a node's contract run timeout plus 5 minutes, plus a minute for
  clock skew), then call with the same token. A token in the past runs the
  lookup only (nothing is signed) and returns the invoice found; a miss is
  `OUTCOME_UNKNOWN` naming the time to wait until, and only after that time
  `NOT_FOUND`, which only means no OPEN invoice exists under the token (it may have been created and since paid, cancelled or expired). Recipe: wait until the token has passed + 25 min + 60 s, then check `list_invoices()`, then create again with a new token only if no invoice for that order exists. Without a token there is no lookup: a refusal that follows a node
  that timed out, and every node failing on the submit, are `OUTCOME_UNKNOWN`, never a
  retryable `NODE_UNREACHABLE` (check `list_invoices()` and the wallet's open
  entries; do not retry blindly, and in `next_free` mode a blind retry makes a
  duplicate at the next amount; pass `fixed_expire_at` from the start if you may
  retry). A token already in the past with a short `expires_in` runs the lookup
  only too, not a `VALIDATION` ("expiry must be after now").
* **Display copy.** If the scanner refuses it (a reference already in use) the
  invoice still exists and is payable: you get it back with
  `invoice.registered is False` and `invoice.registration_error`; fix it and
  call `register_invoice(invoice.id, name=..., reference=...)`. Never create it
  again.
* **Cancel.** `cancel_invoice(invoice.id)` builds, signs and sends the ledger
  `cancel`; the amount is free again at once.
* **Pay.** `pay_invoice(invoice_id)` pays an open hub or tenancy invoice from your
  ledger balance (`Varnir.CryptoTransfer` `payinvoice`, one transaction, no L1
  transfer); it refuses before signing what cannot be paid. A tenancy member
  always pays tagged: automatically for the invoice's own tenancy, otherwise pass
  `tenant={"id": ...}`. The ledger switch is off, so it is not yet proven live.
* **Keys.** Only your own owner key (stake 100) may create or cancel an
  invoice on the ledger; a scoped `offledger` key with `invoices:create` cannot.
* **Tenancy members** (identities that joined a tenant). When the tenancy is
  in membership signing and its current invoice fee rule has
  `memberSigned: true`, `create_invoice` makes a member-signed tenancy invoice:
  it carries the fee terms that apply now (`invoice.tenant`: id, `shard_id`,
  `fees`), names your shard as `$o.tenant` with `$r.tenant`, is signed by you
  alone with `$expire` within the hour, and enters at the tenancy's node; the
  ledger checks the terms and the membership again. A wallet carrying your own
  tenancy's deposit fee can take it (another tenancy's cannot). Any other
  tenancy is `VALIDATION` (it does not allow member-signed invoices; every
  invoice is member-signed, there is no gateway path); a revoked membership is
  `TENANT_NOT_MEMBER` (there is no membership lease); an asset the tenancy does
  not invoice is `VALIDATION`; all before anything is signed. Without a token
  the tenancy is read before any wallet is claimed; with one, only after the
  retry lookup missed (so a retry finds its first invoice whatever the
  tenancy's rule says now). *Not yet proven live.*
* **Deposit minimum.** An invoice is paid by one deposit of the exact amount,
  and a deposit below its asset's minimum is never credited, so an amount
  below it is `VALIDATION` before a wallet is listed or claimed and before anything is signed (a named wallet id and the token registry are read first): "The
  minimum payment on Tron Nile is 0.1 TRX. ...". The published defaults only
  (`varnir.deposit_minimum`): each native coin's figure (a testnet's own row on
  a testnet network), dollar stablecoins (USDT, Tether, USDC, VUSDC by symbol)
  one whole unit; any other token and Bitcoin are not gated. *Not yet proven
  live.*
* **"Nothing was signed"** appears in an error only when it is true: after a
  create this call signed was refused, the error says "Every create this call
  signed was refused, so nothing was committed." instead.
* `list_invoices`, `get_invoice` and the webhook helpers are unchanged.

### The scanner-only fallback

`create_scanner_invoice(wallet_ids=[...] | new_wallets=CreateInvoiceNewWallets(...), ...)`
is the old `POST /api/invoices` path (a row in the scanner's database, nothing
on the ledger). Use it only where the scanner has not switched invoices onto
the ledger: a config with no `invoices` contract makes `create_invoice` raise `VALIDATION` and name it. A scanner that has
switched (testnet, from 2026-11-26) answers it `INVOICE_ON_LEDGER`. It is
explicit rather than an automatic fallback so a deployment never drifts back to
scanner-decided payments unnoticed.

## Sending as a tenant member: `tenant`

An identity that joined a tenant (or sub-tenant) in its `membership` signing
mode can tag a ledger transfer for it, with no tenant gateway:

```python
result = client.transfer_on_ledger(
    chain="sep", amount="1.5", to_identity=recipient,
    tenant={"id": tenant_master_id},          # 64 lowercase hex
)
print(result.tenant.shard_id, result.tenant.quote)   # fee and total, raw units
```

The SDK reads the tenant master (and a sub-tenant's parent) and your own
membership record straight from the public ledger nodes (`POST /a/stream`),
builds the transfer exactly as the tenant gateway's `/v1/prepare` would, signs
it with your key alone, and sends it through the tenant family's entry node
(rendezvous hashing over the *positions* in `ledger_nodes`, so list the nodes
in the gateways' order). The tenant fee is charged on top of the amount, in the
same asset.

A node read goes to ONE node by default (`node_read_quorum=1`): the first in
`ledger_nodes` order, then the next only for ids it gave no usable answer for;
"not found" is an answer. `node_read_quorum=2` or more is strict mode: every
node is asked and that many must return the same state, the largest group
beating every other.
`node_read_gateway_fallback` (default `False`) lets an unreadable stream be read
through the gateways instead; with the default no gateway is contacted on this
path.

Refused before anything is signed: `TENANT_NOT_MEMBER` (no record, or a
revoked one; no membership lease), `TENANT_NEEDS_GATEWAY` (a `live` tenant),
`TENANT_READ_FAILED` (the nodes did not agree: retry, it is not a membership
verdict), `NOT_FOUND`, `CONTRACT_REJECTED` (suspended) and `VALIDATION`.

`leave_tenant(tenant_id=None)` clears your membership record (signed by your
owner key alone; needs `contracts["tenants"]`, which the testnet config does not
carry: `network_config(contracts={"tenants": "<64 hex>"})`). A ledger answer
that you hold no membership record is `{"umid": None, "alreadyLeft": True}`, not
an error.

Every debit (`send`, `transfer_on_ledger` including a tagged one with its fee,
`create_order`, `build_swap`) runs the advisory reserved/available guard: it
refuses with `INSUFFICIENT_BALANCE` only when it can prove the amount would
strand one of your own open resting orders, and proceeds (logged) when the book
cannot be read, unless `strict_reserved_guard=True`.

## Verifying webhooks

Deliveries carry `X-Varnir-Timestamp` (unix seconds) and
`X-Varnir-Signature: v1=<hex HMAC-SHA256>`. Check them with only the webhook
secret (`get_webhook_settings().secret`) — no client needed:

```python
from varnir import verify_webhook_request

# Flask: request.get_data()   Starlette/FastAPI: await request.body()   Django: request.body
if not verify_webhook_request(secret, raw_body, request.headers):
    abort(401)
event = json.loads(raw_body)   # parse only AFTER verifying
```

**Verify the RAW body, before parsing JSON** — a re-serialised parse will not
match. `verify_webhook_signature(secret, body, timestamp, signature)` takes the
two header values directly. Both return `False`, never raise, on a missing or
malformed header, a timestamp more than 300 s (`WEBHOOK_TOLERANCE_SECONDS`)
either side of your clock, or a mismatch; the comparison is constant-time.
The HMAC is the standard library's `hmac`.

## Two expiry rules that are opposites, on purpose

* **A ledger key with no `expire` never expires** (fails *open*). Almost every
  authority on every network predates the field, so failing closed would report
  every identity as locked out.
* **A transfer proposal with no `expiresAt` is already expired** (fails
  *closed*). An undated proposal is exactly the unbounded pre-authorisation
  that control exists to stop.

Both are correct. Do not reconcile them — copying either rule onto the other
silently disarms a security control.

## What is here

The surface follows `@varnir/chain-client`, the reference; the gaps are
listed under the table and in the CHANGELOG.

| | |
|---|---|
| Identity | derive, onboard (idempotent), read the stream, existence |
| Money | balances, `send`, `transfer_on_ledger`, held-proposal detection |
| Keys | add/remove, roles, scopes, spend policy, expiry, thresholds |
| Treasury | pending approvals, watch, confirm, void |
| Wallets | list, get, create, L1 balances |
| Commerce | invoices, webhooks, deposits, receipts, transactions |
| Exchange | orders, partial fills, market orders, matching, co-signed swaps |
| Amounts | `to_raw_amount` / `from_raw_amount` |
| Networks | aliases, ledger codes, the registry key |
| Errors | the full stable code taxonomy, with classification, including `REPEAT_PAYMENT` |
| Transport | gateway failover, and the commit-decides submission rule |

The table above is the whole reference surface, plus these (each is vector-driven
against `@varnir/chain-client`, see `tests/test_request_vectors.py`,
`tests/test_result_vectors.py` and `tests/test_helper_vectors.py`):

* **New-recipient withdrawal holds**
  ([the new-recipient hold](https://docs.varnir.site/sdk/backends#payout-speed-and-the-new-recipient-hold);
  off by default, a kill switch in `Varnir.CryptoTransfer`). `SendResult.hold`,
  `get_transfer_hold`, `speed_up_transfer`, `cancel_held_transfer`,
  `get_withdrawal_hold_setting`, `set_withdrawal_hold`, `learn_known_addresses`,
  and `wait_for_transfer`, which refuses a held payment at once
  (`WITHDRAWAL_HELD`) instead of polling for a day and raises on a refunded one.
* **Order proposals:** `place_order`, `propose_order`, `get_order_proposal`,
  `list_pending_order_approvals`, `approve_order`, `void_order_proposal`,
  `release_order_hold`.
* **Wallet check** (owner-signed, TRON): `check_wallet`, `quote_wallet_check`,
  `list_wallet_checks`, `get_wallet_check`, `share_wallet_check`,
  `revoke_wallet_check_share`, with the typed `WalletCheck*` errors and the
  TronGrid reader (`cancel=` takes a `threading.Event`).
* **Social recovery with guardian identities** (Varnir.Recovery, scheme
  `identity-v1`; guardians are Varnir identities that sign with their own
  owner keys, never emailed codes). The owner: `setup_recovery`,
  `update_recovery` (`revert=True` drops a staged change),
  `disable_recovery`, `cancel_recovery` (the veto). A guardian:
  `acknowledge_guardian`, `approve_recovery`. The
  payer of the bond: `get_recovery_bond`, `bond_recovery`,
  `release_recovery_bond`. The new key: `VarnirClient.start_recovery(payer=...)`
  (returns a `RecoverySession` whose client is the record),
  `finalize_recovery`, `expire_recovery`. Reads: `get_recovery_config`,
  `get_recovery`, `VarnirClient.recovery_ids`. Pure helpers in
  `varnir.social_recovery` (inputs, `effective_recovery_config`,
  `is_recovery_protected`, `recovery_epoch_of`, `recovery_refusal`, ...).
  Every request goes to the ledger nodes and every read needs 2 agreeing
  nodes (`allow_single_node_recovery_reads=True` only for a one-node dev
  ledger); a read that fails raises `NODE_UNREACHABLE`, never "no recovery".
* **Pure helpers:** `sign_message` / `verify_message`, `find_lookalike`,
  `payout_status`, `parse_plan_limit`, `advanced_offered_on`,
  `markets_access_message`, `membership_master_of`, `order_needs_approval`.
* `get_balances` returns the derived list (`chain`, `reserved`, `available`,
  `reserved_known`, `held`); `get_order_book` reads `/book/orders` first and
  falls back to `/orders`.

`watch_pending_approvals` blocks the calling thread (run it in a thread and flip
`should_continue` to stop it) where the reference returns a stop function; its
polling rules are the reference's.

**Post-quantum identities work**, Falcon-512 and ML-DSA-65, including key
generation. **Recovery phrases are whole for `secp256k1` and half for the
post-quantum schemes.** Varnir carries no phrase derivation of its own: every
key type goes through upstream's, whatever upstream's is for that type —
`HKDF-SHA512` with the info string `activeledger-seed-v1:<type>` for the
post-quantum schemes, and the ordinary BIP-32 master scalar
(`HMAC-SHA512("Bitcoin seed", …)`) for secp256k1. Those are two different
constructions, not one: secp phrases predate the post-quantum ones, so nothing
`activeledger-seed-v1` is involved on that path.

`derive_key_pair_from_phrase(phrase, 'secp256k1')` returns the key pair, and it
is gated on the values Activeledger's **Go** SDK derives for the standard
`abandon … about` phrase, not on this port agreeing with itself. It used to
refuse, because Varnir took the BIP-44 child at `m/44'/1'/0'/0/0` where
upstream stops at the master key; that child step has been deleted from Varnir's signing code, so the two now agree and the refusal is gone with it.

For Falcon-512 and ML-DSA-65, `derive_seed_from_phrase` returns the algorithm
seed and `derive_key_pair_from_phrase` raises. That limit is a separate one and
still real: liboqs exposes no derandomised signature keygen (`OQS_SIG_keypair`
takes no seed, and `_keypair_derand` is KEM-only), so there is nothing for the
binding to wrap. The seed is portable — hand it to the .NET, Kotlin or
TypeScript SDK and you get the identity — and the exception says so rather than
the function being absent.

It does **not** derive an identity the Varnir browser wallet created before the
switch - those used Varnir's own older scheme, and the same words give a
different key under each.

`reserved` / `available` are deliberately absent from balances: they depend on
this identity's open resting orders, and reporting `available == raw` would be
wrong for anyone holding one, so it is omitted rather than guessed.

### Where methods run

`list_transactions` is served by any gateway and does **not** need the
centralized scanner: the gateway answers from the scanner's D1 activity feed
when it can reach it, and from its own rolling ~7-day cache otherwise.
Balances, transfers, deposits and the order book are gateway answers too.
Only the scanner's API origin is a hard dependency — invoices, webhooks and
`list_wallets` are signed `X-Varnir-*` calls to it, with no gateway
fallback. The full picture is
[docs.varnir.site/sdk/backends](https://docs.varnir.site/sdk/backends).

## Bitcoin addresses

Check a Bitcoin address before paying it. Networks are `btc`, `btc-testnet4` and `btc-regtest`; anything else, an address for the other network, a bad checksum or a witness version we do not pay is refused with `VALIDATION`. Bech32 comes back lower-case. Amounts need nothing new: Bitcoin is 8 decimal places, so `"0.0001"` is `"10000"` satoshis, and `send()` returns the ledger `umid` as on every chain (core contract section 5.1). `send()` itself refuses a destination that is not valid for the requested network (EVM with its EIP-55 checksum, Tron, Bitcoin) with `VALIDATION`, before the Varnir-known lookup and before anything is signed (section 5.2). The cases are generated from the TypeScript reference.

```python
from varnir import is_valid_btc_address, normalise_btc_address, network_family

is_valid_btc_address("btc-testnet4", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")  # True
normalise_btc_address("btc-testnet4", "TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX")  # lower-case
network_family("btc-testnet4")  # "bitcoin", even while the network is disabled
```

## Build and test

Pure Python; there is no build step.

```bash
pip install -e '.[dev]'
pytest
```

The golden vectors in `tests/vectors/` are generated from the TypeScript
reference client and pin this package to the same bytes, amounts and error
codes as every other Varnir SDK.

## Related docs

- [SDK core contract][core]: the language-agnostic spec every port implements
- [Python guide](https://docs.varnir.site/sdk/python): the public guide for this SDK
- [SDK overview and backends](https://docs.varnir.site/sdk/backends)
- [`CHANGELOG.md`](CHANGELOG.md)

## Licence

Licensed under the MIT licence; see [`LICENSE`](LICENSE).

[ts]: https://www.npmjs.com/package/@varnir/chain-client
[core]: https://docs.varnir.site/sdk/core-contract
[alpy]: https://github.com/activeledger/SDK-Python
[net]: https://docs.varnir.site/sdk/dotnet
[jvm]: https://docs.varnir.site/sdk/kotlin
[go]: https://docs.varnir.site/sdk/go
[php]: https://docs.varnir.site/sdk/php
[rust]: https://docs.varnir.site/sdk/rust
[dart]: https://docs.varnir.site/sdk/dart
[swift]: https://docs.varnir.site/sdk/swift

## Tenancy members: the shard and the optional fee cap

When this identity's own membership record names a tenancy that is live, not
stopped, signs in `membership` mode and still counts it a member (the ledger's
own rule), `transfer_on_ledger` and `send` name that tenancy's one valid shard for it, so the ledger
can take the tenancy's fee in the same transaction. Anyone else (no record, a
record without the tenancy id, a revoked membership, a stopped or `live`
tenancy) sends exactly as before. A tenancy you name yourself (`tenant={"id": ...}`) works
as before.

The fee cap `max_tenant_fee` is **optional and highly recommended**: pass the fee you
showed the user, in the asset's smallest unit.

- No cap: the send processes, unless the fee is above 3% of the amount or the
  tenancy raised its fee a few minutes ago (then it is refused until a cap is
  signed).
- Fee at or below the cap: the send processes.
- Fee above the cap: the send fails. A cap below the fee the SDK quotes is
  refused before anything is signed.

While the ledger's tag-free fee switch is off, a send the SDK tagged on its own
that the ledger refuses only for that reason is sent once more untagged, as
before (never after a transport failure, when the first send may have
committed), and the client then sends untagged for a few minutes without
reading the tenancy (in memory only; a change in the membership record ends
it). A tenancy whose fee config the SDK cannot use is sent untagged too: the
ledger decides.
