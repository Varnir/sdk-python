"""Invoices on the ledger: the pure helpers (``Varnir.Invoices``).

Ported from the TypeScript SDK's ``src/invoices.ts``; the shared vectors
(``tests/vectors/invoices.json``, generated from that file) pin every answer
here, so the other language ports can be checked against the same bytes.

The ledger (``Varnir.Invoices``) is the authority. These mirror it so a client
can build the unsigned ``create`` / ``cancel``, name the invoice's id and see a
clash before anything is signed.

What the ledger holds for an invoice is exactly ``network``, ``token``,
``amount`` and ``expires`` (plus the wallet it is paid to and its creator). The
name, description, reference and webhook URL are NOT on the ledger: they are the
scanner's display copy (``POST /api/invoices`` with ``ledgerInvoiceId``).

**Key order is the contract** (see :mod:`varnir.transactions`): the order below
is the TypeScript builder's, ``$namespace`` first, ``$expire`` last.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional

from .config import contract_ref
from .invoice_tenancy import invoice_tenancy_of
from .markets_access import membership_master_of
from .order_proposals import order_needs_approval
from .tenant_tag import build_membership_transfer, tenant_member_hash
from .transactions import stamp_expiry

__all__ = [
    "INVOICE_DEFAULT_TTL_MS",
    "invoice_token",
    "invoice_index_key",
    "invoice_id_of",
    "next_free_invoice_amount",
    "open_invoices_of",
    "parse_invoice_amount_taken",
    "invoice_create_tx",
    "invoice_cancel_tx",
    "pay_invoice_tx",
    "pay_invoice_doc_problem",
    "pay_invoice_funds_problem",
    "pay_invoice_payer_tenancy",
    "pay_invoice_member_here_problem",
    "pay_invoice_approval_problem",
    "build_member_pay_invoice",
    "invoice_quote",
    "invoice_terms_for",
    "entry_umid_candidates",
    "INVOICE_DEFAULT_CEILING",
]

_DAY_MS = 24 * 60 * 60 * 1000

#: How long an invoice stays open when the caller names no expiry. The ledger
#: allows at most 30 days (``INVOICE_EXPIRY_MAX_MS``, on the CONSENSUS clock),
#: so the default leaves an hour for this machine's clock to be ahead.
INVOICE_DEFAULT_TTL_MS = 30 * _DAY_MS - 60 * 60 * 1000

_HEX = re.compile(r"(0x)?[0-9A-Fa-f]+")
_AMOUNT_TAKEN = re.compile(r"INVOICE_AMOUNT_TAKEN ([1-9][0-9]{0,29})\b")


def _canonical_network(network: str) -> str:
    """The contracts' ``canonicalNetwork``: lower case, the Tron spellings folded."""
    n = str(network).lower()
    if n == "trx-nile":
        return "niles"
    if n == "trx-shasta":
        return "shasta"
    return n


def invoice_token(token: Optional[str]) -> str:
    """A token as invoices key it: a hex address in lower case (the ``0x`` kept), anything else as given."""
    t = str(token) if token else "#native"
    return t.lower() if _HEX.fullmatch(t) else t


def invoice_index_key(network: str, token: Optional[str], amount: str) -> str:
    """``Varnir.Invoices`` indexKey: ``"<canonical network>:<token>:<amount>"``, a hex token lower case without its ``0x``."""
    t = invoice_token(token)
    if _HEX.fullmatch(t) and t.startswith("0x"):
        t = t[2:]
    return f"{_canonical_network(network)}:{t}:{amount}"


def invoice_id_of(umid: str) -> str:
    """The ledger id of the invoice a ``create`` makes: ``sha256(umid + "invoice")``, hex."""
    return hashlib.sha256((str(umid) + "invoice").encode("utf-8")).hexdigest()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_open_entry(e: Any, now: int) -> bool:
    """``Varnir.Invoices`` openIndexOf's keep rule for one index entry: unexpired, or reserved by a held ledger payment."""
    return (
        isinstance(e, dict)
        and isinstance(e.get("invoiceId"), str)
        and _is_int(e.get("expires"))
        and (e["expires"] > now or "reserved" in e)
    )


def open_invoices_of(wallet: Any, now: int) -> List[Dict[str, Any]]:
    """The wallet's open invoices as ``{key, invoiceId, expires}``, sorted by key.

    Unexpired entries, and entries a held ledger payment reserves (``reserved: <l2.hold id>``,
    ``payinvoice``) also past their expiry. A reserved entry also carries ``reserved``.
    """
    idx = wallet.get("openInvoices") if isinstance(wallet, dict) else None
    if not isinstance(idx, dict):
        return []
    out = []
    for key in sorted(idx):
        e = idx[key]
        if _is_open_entry(e, now):
            item = {"key": key, "invoiceId": e["invoiceId"], "expires": e["expires"]}
            if isinstance(e.get("reserved"), str):
                item["reserved"] = e["reserved"]
            out.append(item)
    return out


def next_free_invoice_amount(
    wallet: Any, network: str, token: Optional[str], amount: str, now: int
) -> Optional[str]:
    """``None`` when ``amount`` is free on the wallet for this asset, else the next free amount.

    The amount plus one smallest unit, then plus two, ... : the one the ledger's
    clash refusal names. Expired entries do not count, unless they are reserved by a
    held ledger payment: a reserved entry stays taken past its expiry, as
    ``Varnir.Invoices`` ``openIndexOf`` keeps it.
    """
    idx = wallet.get("openInvoices") if isinstance(wallet, dict) else None
    if not isinstance(idx, dict):
        idx = {}

    def taken(a: str) -> bool:
        return _is_open_entry(idx.get(invoice_index_key(network, token, a)), now)

    if not taken(amount):
        return None
    nxt = int(amount) + 1
    while taken(str(nxt)):
        nxt += 1
    return str(nxt)


def parse_invoice_amount_taken(message: str) -> Optional[str]:
    """The next free amount a ``INVOICE_AMOUNT_TAKEN <n>`` refusal names, else ``None``."""
    m = _AMOUNT_TAKEN.search(message or "")
    return m.group(1) if m else None


def invoice_create_tx(
    *,
    contract: str,
    creator: str,
    wallet: str,
    network: str,
    token: str,
    amount: str,
    expires: int,
    namespace: str = "varnir",
    fixed_expire_at: Optional[int] = None,
    tenant: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The unsigned ``Varnir.Invoices`` ``create``: a hub invoice, or a tenancy one.

    ``$namespace, $contract, $entry, $i{owner{$stream, invoice{network, token,
    amount, expires}}}, $o{wallet{$stream}}, $expire``. ``expires`` is the
    invoice's own expiry (ms); ``$expire`` is the transaction's (three minutes).
    ``network`` is the ledger code (``TRX-NILE``), ``amount`` raw units.

    ``tenant`` (``{id, version, shardId, fees, memberSigned}``) makes it a tenancy
    invoice: ``owner.tenant`` carries the fee terms; the creator's shard is a signed
    input ``$i.tenant`` (the tenancy's key signs it: its gateway) unless
    ``memberSigned`` is set, when it is named as an unsigned output ``$o.tenant``,
    which the ledger takes only from a tenancy whose current invoice fee rule has
    ``memberSigned: true`` and only with ``$expire`` within the next hour.
    """
    owner: Dict[str, Any] = {
        "$stream": creator,
        "invoice": {"network": network, "token": token, "amount": amount, "expires": expires},
    }
    i: Dict[str, Any] = {"owner": owner}
    o: Dict[str, Any] = {"wallet": {"$stream": wallet}}
    if tenant is not None:
        owner["tenant"] = {
            "id": tenant["id"], "version": tenant["version"], "maxFee": "0", "invoiceFee": tenant["fees"],
        }
        if tenant.get("memberSigned"):
            o["tenant"] = {"$stream": tenant["shardId"]}
        else:
            i["tenant"] = {"$stream": tenant["shardId"]}
    tx: Dict[str, Any] = {
        "$namespace": namespace,
        "$contract": contract_ref(contract),
        "$entry": "create",
        "$i": i,
        "$o": o,
    }
    return stamp_expiry(tx, fixed_expire_at)


def invoice_cancel_tx(
    *,
    contract: str,
    creator: str,
    invoice: str,
    wallet: str,
    namespace: str = "varnir",
    fixed_expire_at: Optional[int] = None,
) -> Dict[str, Any]:
    """The unsigned ``cancel``: the creator closes its open invoice and frees the amount."""
    tx: Dict[str, Any] = {
        "$namespace": namespace,
        "$contract": contract_ref(contract),
        "$entry": "cancel",
        "$i": {"owner": {"$stream": creator}},
        "$o": {"invoice": {"$stream": invoice}, "wallet": {"$stream": wallet}},
    }
    return stamp_expiry(tx, fixed_expire_at)


def pay_invoice_tx(
    *,
    contract: str,
    payer: str,
    invoice: str,
    wallet: str,
    creator: str,
    network: str,
    token: str,
    amount: str,
    namespace: str = "varnir",
    fixed_expire_at: Optional[int] = None,
    invoice_tenant: Optional[str] = None,
) -> Dict[str, Any]:
    """The unsigned ``payinvoice`` (``Varnir.CryptoTransfer``) of a payer who is no tenancy member: the
    payer's exact amount, network and token, ``ref`` = the invoice id, and the invoice, its wallet and
    its creator as outputs. A tenancy invoice also names the creator's shard, ``invoice_tenant``, last
    in ``$o``. Key order is the TypeScript builder's (shared vectors ``pay-invoice.json``,
    ``pay-invoice-tenancy.json``)."""
    tx: Dict[str, Any] = {
        "$namespace": namespace,
        "$contract": contract_ref(contract),
        "$entry": "payinvoice",
        "$i": {
            "owner": {
                "$stream": payer,
                "network": network,
                "token": token,
                "amount": amount,
                "invoiceId": invoice,
                "ref": invoice,
            }
        },
        "$o": {"invoice": {"$stream": invoice}, "wallet": {"$stream": wallet}, "to": {"$stream": creator}},
    }
    if invoice_tenant:
        tx["$o"]["invoiceTenant"] = {"$stream": invoice_tenant}
    return stamp_expiry(tx, fixed_expire_at)


def build_member_pay_invoice(
    *,
    contract: str,
    payer: str,
    invoice: str,
    wallet: str,
    creator: str,
    network: str,
    token: str,
    amount: str,
    tenant_id: str,
    master: Any,
    payer_state: Any,
    expire_at: int,
    namespace: str = "varnir",
    parent: Any = None,
    invoice_tenant: Optional[str] = None,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """The ``payinvoice`` a tenancy MEMBER signs: its tagged transfer (:func:`build_membership_transfer`)
    to the invoice's creator with ``invoiceId`` and ``ref`` on ``$i.owner``, ``$entry: payinvoice``, and
    the invoice, its wallet and (a tenancy invoice) the creator's shard as ``$o.invoiceTenant``. Returns
    ``{"tx", "shardId", "quote", "entryLabel"}``; the payer is debited the amount plus ``quote["fee"]``."""
    built = build_membership_transfer(
        crypto_transfer_id=contract,
        namespace=namespace,
        from_identity=payer,
        to_identity=creator,
        network=network,
        token=token,
        amount=amount,
        tenant_id=tenant_id,
        master=master,
        parent=parent,
        sender_state=payer_state,
        expire=expire_at,
        now=now,
        owner_extra={"invoiceId": invoice, "ref": invoice},
    )
    extra: Dict[str, Any] = {"invoice": {"$stream": invoice}, "wallet": {"$stream": wallet}}
    if invoice_tenant:
        extra["invoiceTenant"] = {"$stream": invoice_tenant}
    tx = dict(built["tx"])
    tx["$entry"] = "payinvoice"
    tx["$o"] = {**built["tx"]["$o"], **extra}
    return {**built, "tx": tx}


_HEX64_LOWER = re.compile(r"[0-9a-f]{64}")
_UNSET: Any = object()
_POSITIVE_INT = re.compile(r"[1-9][0-9]*")


def pay_invoice_doc_problem(
    invoice_id: str, payer: str, doc: Dict[str, Any], now: int, *, tenancy: bool = False
) -> Dict[str, Any]:
    """Pre-sign checks that depend only on the invoice document (vectors ``pay-invoice.json``, and with
    ``tenancy=True`` ``pay-invoice-tenancy.json``). Without ``tenancy`` a tenancy invoice (any
    ``tenantId`` but null or absent) is refused, as before.

    Returns ``{"error": {"code", "message"}}`` (the SDK error code name and text) or
    ``{"fields": {wallet, creator, network, token, amount, key, kind, tenantId, fees}}``; ``kind`` is
    ``"hub"``, ``"tenancy"`` or ``"malformed"``."""

    def refuse(code: str, message: str) -> Dict[str, Any]:
        return {"error": {"code": code, "message": message}}

    if doc.get("kind") != "varnir.invoice":
        return refuse("NOT_FOUND", f"{invoice_id} is not an invoice.")
    if doc.get("creator") == payer:
        return refuse("VALIDATION", "an invoice cannot be paid by its own creator.")
    if doc.get("state") != "open":
        return refuse("ALREADY_SETTLED", f"this invoice is {_js_text(doc.get('state'), 'state' in doc)}, not open.")
    expires = doc.get("expires")
    if isinstance(expires, bool) or not isinstance(expires, (int, float)) or expires <= now:
        return refuse("ALREADY_SETTLED", "this invoice has expired.")
    kind = "hub" if doc.get("tenantId") is None else invoice_tenancy_of(doc)
    if kind != "hub" and not tenancy:
        return refuse(
            "VALIDATION",
            "this invoice belongs to a tenancy: paying it from a balance is not supported yet, pay its address on L1. Nothing was signed.",
        )
    wallet, creator, network, token, amount = (doc.get(k) for k in ("wallet", "creator", "network", "token", "amount"))
    if not (
        isinstance(wallet, str)
        and _HEX64_LOWER.fullmatch(wallet)
        and isinstance(creator, str)
        and _HEX64_LOWER.fullmatch(creator)
    ):
        return refuse("VALIDATION", "the invoice names no wallet or creator.")
    if not (
        isinstance(network, str)
        and isinstance(token, str)
        and isinstance(amount, str)
        and _POSITIVE_INT.fullmatch(amount)
    ):
        return refuse("VALIDATION", "the invoice has no readable asset or amount.")
    return {
        "fields": {
            "wallet": wallet,
            "creator": creator,
            "network": network,
            "token": token,
            "amount": amount,
            "key": doc.get("key"),
            "kind": kind,
            "tenantId": doc["tenantId"] if kind == "tenancy" else None,
            "fees": doc["fees"] if kind == "tenancy" else None,
        }
    }


def _js_text(value: Any, present: bool = True) -> str:
    """``String(value)`` as the reference's message template renders it."""
    if value is None:
        return "null" if present else "undefined"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def pay_invoice_funds_problem(
    invoice_id: str,
    fields: Dict[str, Any],
    wallet_doc: Optional[Dict[str, Any]],
    payer_doc: Optional[Dict[str, Any]],
    payer_fee: str = "0",
) -> Optional[Dict[str, str]]:
    """The wallet-index and balance checks, after :func:`pay_invoice_doc_problem`: a refusal
    ``{"code", "message"}`` or ``None``. ``payer_fee`` is the payer's own tenancy fee ``t`` (a member
    payer's tag), taken on top of the amount: the balance must cover both."""
    entry = None
    if isinstance(wallet_doc, dict) and isinstance(wallet_doc.get("openInvoices"), dict) and isinstance(fields.get("key"), str):
        entry = wallet_doc["openInvoices"].get(fields["key"])
    if not isinstance(entry, dict) or entry.get("invoiceId") != invoice_id:
        return {"code": "ALREADY_SETTLED", "message": "the merchant's wallet no longer lists this invoice as open."}
    if "reserved" in entry:
        return {
            "code": "VALIDATION",
            "message": "a payment of this invoice is already held; it is paid or returned when that hold ends.",
        }
    layer2 = payer_doc.get("layer2") if isinstance(payer_doc, dict) else None
    by_network = layer2.get(fields["network"]) if isinstance(layer2, dict) else None
    slot = by_network.get(fields["token"]) if isinstance(by_network, dict) else None
    text = slot.get("balance") if isinstance(slot, dict) else "0"
    balance = int(text) if isinstance(text, str) and re.fullmatch(r"[0-9]+", text) else 0
    if balance < int(fields["amount"]):
        return {
            "code": "INSUFFICIENT_BALANCE",
            "message": "the balance is below the invoice amount (a payment is never split between the balance and L1). Nothing was signed.",
        }
    if balance < int(fields["amount"]) + int(payer_fee):
        return {
            "code": "INSUFFICIENT_BALANCE",
            "message": f"the balance is below the invoice amount plus this identity's tenancy fee of {payer_fee} (a payment is never split between the balance and L1). Nothing was signed.",
        }
    return None


def _live_record(payer_doc: Any, at: int) -> Optional[Dict[str, Any]]:
    """The payer's membership record (``tm``), or ``None``. No lease (2026-11-30): any record counts, as the
    ledger counts it; ``tm.expires`` is not read. ``at`` is kept for callers."""
    tm = payer_doc.get("tm") if isinstance(payer_doc, dict) else None
    return tm if isinstance(tm, dict) else None


def _safe_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and abs(value) <= 2**53 - 1


def _js_truthy(value: Any) -> bool:
    if value is None or value is False or value == "":
        return False
    return not (isinstance(value, (int, float)) and not isinstance(value, bool) and value == 0)


def _suspended_message(tenant_id: str) -> str:
    return (
        f"This identity's tenancy {tenant_id} is suspended, so a payment tagged with it is refused "
        "(revoked or suspended): leave the tenancy, or pay the invoice's address on L1. Nothing was signed."
    )


def pay_invoice_payer_tenancy(
    invoice: Dict[str, Any],
    payer: str,
    payer_doc: Optional[Dict[str, Any]],
    at: int,
    named: Optional[str] = None,
    record_master: Any = _UNSET,
) -> Dict[str, Any]:
    """Whether the payer pays as a tenancy member, from the payer's own document (decisions Q1, Q2 of
    the tenancy invoice-payment decisions): a member's payment always carries its
    tenancy's tag. ``at`` is the latest time the payment can reach the ledger: max(now, ``$expire``).

    Returns ``{"tenantId", "named"}`` (``tenantId`` None: pays untagged), ``{"lookup": <master id>}``
    (read that master with agreed reads, ``None`` when the nodes agree it is absent, and call again with
    it as ``record_master``) or ``{"error": {"code", "message"}}``. Leave ``record_master`` out on the
    first call. Rules: vectors ``pay-invoice-tenancy.json`` ``payerTenancy``."""

    def refuse(code: str, message: str) -> Dict[str, Any]:
        return {"error": {"code": code, "message": message}}

    if named is not None:
        return {"tenantId": named, "named": True}
    tm = _live_record(payer_doc, at)
    if tm is None:
        return {"tenantId": None, "named": False}
    own_id = invoice.get("tenantId")
    own = own_id if isinstance(own_id, str) and _HEX64_LOWER.fullmatch(own_id) else None
    if own and tm.get("h") == tenant_member_hash({"tenantId": own}, payer):
        return {"tenantId": own, "named": False}
    m = membership_master_of(tm)
    if not m:
        return refuse(
            "VALIDATION",
            "This identity belongs to a tenancy that its membership record does not name, and a member's payment "
            "carries its tenancy's tag: pass tenant: {id} naming that tenancy. Nothing was signed.",
        )
    if record_master is _UNSET:
        return {"lookup": m}
    if (
        record_master is None
        or not isinstance(record_master, dict)
        or record_master.get("kind") != "varnir.tenant"
        or record_master.get("tenantId") != m
    ):
        return {"tenantId": None, "named": False}
    if tm.get("h") != tenant_member_hash(record_master, payer):
        if m == own:
            return refuse(
                "VALIDATION",
                "This identity's membership record names this invoice's tenancy but does not match it (it may be out of date): "
                "join the tenancy again, or pay the invoice's address on L1. Nothing was signed.",
            )
        return refuse(
            "VALIDATION",
            f"This identity's membership record names tenancy {m} but does not match it (it may be out of date): "
            "join the tenancy again, or pay the invoice's address on L1. Nothing was signed.",
        )
    revoked_before = record_master.get("revokedBefore") if _safe_int(record_master.get("revokedBefore")) else 0
    issued = tm.get("issued")
    if not (_safe_int(issued) and issued > revoked_before):
        return {"tenantId": None, "named": False}
    if _js_truthy(record_master.get("suspended")):
        return refuse("CONTRACT_REJECTED", _suspended_message(m))
    parent = record_master.get("parentId")
    sub = f" (a sub-tenancy of {parent})" if isinstance(parent, str) else ""
    return refuse(
        "VALIDATION",
        f"This identity belongs to tenancy {m}{sub}, not the invoice's, and a member's payment carries its own "
        f"tenancy's tag: pass tenant: {{id: '{m}'}} to pay as its member. Nothing was signed.",
    )


def pay_invoice_member_here_problem(payer_doc: Optional[Dict[str, Any]], at: int) -> Optional[Dict[str, str]]:
    """The refusal for a caller that cannot name a tenancy or show a member's fee
    (``pay_invoice(as_member="refuse")``), or ``None``: a payer with a live membership record (``tm``,
    unexpired at ``at``). Read from the payer's own document only."""
    tm = _live_record(payer_doc, at)
    if tm is None:
        return None
    m = membership_master_of(tm)
    who = f"tenancy {m}" if m else "a tenancy"
    return {
        "code": "VALIDATION",
        "message": (
            f"This identity belongs to {who}; paying invoices from the balance as a "
            "tenancy member is not available here yet. Pay the invoice's address on L1. Nothing was signed."
        ),
    }


def pay_invoice_approval_problem(
    payer_doc: Optional[Dict[str, Any]],
    key: Optional[Dict[str, Any]],
    give: Dict[str, Any],
    *,
    tagged: bool,
    tenancy_invoice: bool,
    tag_free_on: bool = False,
) -> Optional[Dict[str, str]]:
    """The key and approval refusals of paying an invoice (decision Q4), or ``None``: a payment that
    names a tenancy (a tenancy invoice, or a member payer's tag) is never raised for a co-signer's or
    the treasury's approval, so it is refused before signing when it would be. ``key`` is
    ``{"stake", "hash", "policy"}`` (``None``: not among the identity's keys, the retryable
    ``NODE_UNREACHABLE``). Its policy is read from ``payer_doc["restrictions"][hash]["policy"]``, else
    ``key["policy"]``. A key with a policy cannot send a tagged payment at all.

    ``tag_free_on`` (M-B, the held-fee decision for policy members): with tag-free tenancy fees
    on, the ledger takes a member's TAGGED payment from a key with a spending policy (the policy measures amount plus
    fee) and raises one that needs approval with the payer's tenancy fee held in escrow on the proposal, so neither is
    refused here. Off (the default, and whenever the switch could not be read), both are refused as before. An untagged
    payment of a tenancy invoice is refused either way."""
    if not tagged and not tenancy_invoice:
        return None
    if key is None:
        return {
            "code": "NODE_UNREACHABLE",
            "message": "this client's key was not found among the identity's ledger keys, so whether the payment needs "
            "approval is unknown. Nothing was signed. Try again.",
        }
    restrictions = payer_doc.get("restrictions") if isinstance(payer_doc, dict) else None
    restrictions = restrictions if isinstance(restrictions, dict) else {}
    key_hash = key.get("hash")
    entry = restrictions.get(key_hash) if isinstance(key_hash, str) else None
    entry = entry if isinstance(entry, dict) else None
    # JS truthiness, as the reference reads it: an empty policy object is still a policy.
    entry_policy = entry.get("policy") if entry else None
    policy = entry_policy if _js_truthy(entry_policy) else (key.get("policy") if _js_truthy(key.get("policy")) else None)
    held = tagged and tag_free_on is True
    if tagged and policy is not None and not held:
        return {
            "code": "VALIDATION",
            "message": "a key with a spending policy cannot send a payment tagged with its tenancy (the ledger refuses it): "
            "pay with the identity's owner key, or pay the invoice's address on L1. Nothing was signed.",
        }
    if not held and order_needs_approval(payer_doc, {"stake": key["stake"], "policy": policy}, give):
        what = "a tenancy invoice" if tenancy_invoice else "the payer's tenancy tag"
        return {
            "code": "VALIDATION",
            "message": f"this payment needs a co-signer's or the treasury's approval, and a payment that names a tenancy ({what}) "
            "cannot be raised for approval: pay with the identity's owner key, or pay the invoice's address on L1. Nothing was signed.",
        }
    return None


#: Varnir.Invoices' default ceilings when Varnir has set none: 1.2% service, 1% deposit, no asset caps.
INVOICE_DEFAULT_CEILING: Dict[str, Any] = {"service": {"bps": 120, "assets": {}}, "deposit": {"bps": 100, "assets": {}}}

_DIGITS = re.compile(r"[0-9]{1,30}")


def _digits(value: Any) -> bool:
    """The reference's ``DIGITS.test(v)``: a string (or a whole number, as JS coerces it) of 1 to 30 digits."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return False
    return _DIGITS.fullmatch(str(value)) is not None


_MALFORMED = "the tenancy's invoice fee is malformed"


def _clamp(part: Any, cap: Any, asset_key: str) -> Optional[Dict[str, Any]]:
    if (
        not isinstance(part, dict)
        or not _is_int(part.get("bps"))
        or not 0 <= part["bps"] <= 300
        or not isinstance(part.get("assets"), dict)
    ):
        raise ValueError(_MALFORMED)
    row = part["assets"].get(asset_key)
    if row is None:
        return None
    if (
        not isinstance(row, dict)
        or not _digits(row.get("min"))
        or not _digits(row.get("flat"))
    ):
        raise ValueError(_MALFORMED)
    c = cap["assets"].get(asset_key) if isinstance(cap, dict) and isinstance(cap.get("assets"), dict) else None

    def cap_of(field: str) -> int:
        v = c.get(field) if isinstance(c, dict) else None
        return int(str(v)) if _digits(v) else 0

    cap_bps = cap["bps"] if isinstance(cap, dict) and _is_int(cap.get("bps")) else 0
    return {
        "bps": min(part["bps"], cap_bps),
        "min": str(min(int(str(row["min"])), cap_of("min"))),
        "flat": str(min(int(str(row["flat"])), cap_of("flat"))),
    }


def invoice_terms_for(master: Any, version: int, network: str, token: Optional[str]) -> Dict[str, Any]:
    """The fees a tenancy invoice snapshots now (``Varnir.Invoices`` tenancyTerms), as ``{service, deposit}``.

    The tenancy's ``invoiceFee`` at fee config ``version`` (the master's current or
    previous config) for ``network:token`` (the wallet's ledger network code),
    clamped to Varnir's ``invoiceFeeCeiling``. Raises ``ValueError`` with the
    ledger's reason when the tenancy has no invoice fee, does not invoice this
    asset, or would charge a service fee minimum of 0.
    """
    if not isinstance(master, dict):
        raise ValueError("the tenancy could not be read")
    fc = None
    for key in ("feeConfig", "previousFeeConfig"):
        cfg = master.get(key)
        if isinstance(cfg, dict) and cfg.get("version") == version and not isinstance(cfg.get("version"), bool):
            fc = cfg
            break
    rule = fc.get("invoiceFee") if fc is not None else None
    if not isinstance(rule, dict) or not isinstance(rule.get("service"), dict):
        raise ValueError("this tenancy has set no invoice fee: its members cannot create invoices until it does")
    ceiling = master.get("invoiceFeeCeiling")
    if ceiling is None:
        ceiling = INVOICE_DEFAULT_CEILING
    asset_key = f"{network}:{invoice_token(token)}"
    service = _clamp(rule["service"], ceiling.get("service") if isinstance(ceiling, dict) else None, asset_key)
    if service is None:
        raise ValueError(f"this tenancy does not invoice {asset_key}")
    if service["min"] == "0":
        raise ValueError(
            f"Varnir's ceiling for this tenancy allows no service fee minimum on {asset_key}: "
            "no invoice in it until Varnir lists it"
        )
    deposit = None
    if rule.get("deposit") is not None:
        deposit = _clamp(rule["deposit"], ceiling.get("deposit") if isinstance(ceiling, dict) else None, asset_key)
    if deposit is not None and deposit["bps"] == 0 and deposit["min"] == "0" and deposit["flat"] == "0":
        deposit = None
    return {"service": service, "deposit": deposit}


def entry_umid_candidates(entry: Dict[str, Any]) -> List[str]:
    """The umids a signed entry ``{"$tx", "$sigs"}`` can have on the ledger (Activeledger TransactionId.of).

    At network build 51103 or more ``sha256`` of the serialised ``$tx`` alone, below
    it ``sha256`` of the whole entry as sent (``$sigs`` included). Both are tried:
    the client does not know the nodes' build. Serialised exactly as
    ``VarnirClient._submit`` sends it (canonical JSON, the entry's own key order).
    """
    from activeledger import canonical_json

    return [_sha256_hex(canonical_json(entry["$tx"])), _sha256_hex(canonical_json(entry))]


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fee_of(terms: Any, a: int) -> int:
    if (
        not isinstance(terms, dict)
        or not _is_int(terms.get("bps"))
        or not _digits(terms.get("min"))
        or not _digits(terms.get("flat"))
    ):
        return 0
    base = a * terms["bps"] // 10000
    if base < int(str(terms["min"])):
        base = int(str(terms["min"]))
    return base + int(str(terms["flat"]))


def invoice_quote(fees: Optional[Dict[str, Any]], gross: str) -> Dict[str, str]:
    """What a payment of ``gross`` (raw units) pays (``Varnir.Deposit`` tiFeesOf on the snapshot): each fee
    is bps of the gross rounded down, at least its minimum, plus its flat part; together at most half
    the gross, the service fee first. A hub invoice (``fees`` None) takes nothing. Returns ``{gross,
    serviceFee, depositFee, merchantReceives}``. The ledger also clamps to the tenancy's current rule and
    Varnir's current ceiling at the payment, so the payment can only cost less than this."""
    if not isinstance(gross, str) or not re.fullmatch(r"[0-9]{1,40}", gross):
        raise ValueError("gross must be a whole-number string")
    a = int(gross)
    half = a // 2
    service = min(_fee_of(fees.get("service"), a), half) if fees else 0
    deposit = min(_fee_of(fees.get("deposit"), a), half - service) if fees else 0
    return {
        "gross": gross,
        "serviceFee": str(service),
        "depositFee": str(deposit),
        "merchantReceives": str(a - service - deposit),
    }
