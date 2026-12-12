"""Plan-limit refusals, and where Advanced (MPC) wallets are offered.

Ported from ``@varnir/plan-limits`` (``parsePlanLimit`` and the
``planLimitMessage`` it calls) and ``advanced-wallets.ts``. The wording is
neutral on purpose: it names the limit and the count, never a price, a plan to
buy or a link.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from .networks import network_family

__all__ = ["plan_limit_message", "parse_plan_limit", "advanced_offered_on", "advanced_supported_on"]

_PLAN_NAMES = {
    "free": "Free",
    "lite": "Lite",
    "hobbyist": "Hobbyist",
    "trader": "Trader",
    "enterprise": "Enterprise",
}

_LIMIT_NAMES = ("standardWallets", "advancedWallets", "pendingInvoices", "openOrders", "csvExport")

#: Whether Advanced (MPC-TSS) wallets exist at all in each environment.
_MPC_ENABLED = {"testnet": True, "production": False}

#: Which chain families have Advanced (MPC) wallets at all.
_ADVANCED_FAMILIES = {"evm": True, "tron": True, "solana": False, "bitcoin": True}


def _plural(n: Any, one: str, many: str) -> str:
    return f"{_js_number(n)} {one if n == 1 else many}"


def _js_number(n: Any) -> str:
    """A number the way JavaScript prints it (``2`` not ``2.0``)."""
    if isinstance(n, float) and n.is_integer():
        return str(int(n))
    return str(n)


def plan_limit_message(refusal: Dict[str, Any]) -> str:
    """The plain sentence for a refusal's facts (``limit``, ``planName``,
    ``count``, ``cap`` and optionally ``network``, ``over``, ``stale``)."""
    if refusal.get("stale"):
        return (
            "This account's plan couldn't be checked just now, so the Free plan's "
            "limits were applied. Try again shortly."
        )
    plan = f"The {refusal['planName']} plan"
    network = refusal.get("network")
    where = f" on {network.upper()}" if network else ""
    limit, cap, count = refusal["limit"], refusal["cap"], _js_number(refusal["count"])
    if refusal.get("over") and limit in ("standardWallets", "advancedWallets"):
        kind = "Standard" if limit == "standardWallets" else "Advanced"
        return (
            f"{plan} allows {_plural(cap, f'{kind} wallet', f'{kind} wallets')}{where}, and this "
            f"account has {count}. New wallets, invoices and orders are paused while it has more "
            "than that. Deposits and withdrawals keep working."
        )
    if limit == "pendingInvoices":
        return (
            f"{plan} allows {_plural(cap, 'pending invoice', 'pending invoices')}, and this account "
            f"has {count}. An invoice stops counting once it is paid, cancelled or expired."
        )
    if limit == "openOrders":
        return (
            f"{plan} allows {_plural(cap, 'open order', 'open orders')} on the book, and this "
            f"account has {count}. Cancel one, or wait for one to fill or expire."
        )
    if limit == "standardWallets":
        return (
            f"{plan} allows {_plural(cap, 'Standard wallet', 'Standard wallets')}{where}, and this "
            f"account has {count}."
        )
    if limit == "advancedWallets":
        if cap == 0:
            return f"Advanced (MPC-TSS) wallets are not included in the {refusal['planName']} plan."
        return (
            f"{plan} allows {_plural(cap, 'Advanced wallet', 'Advanced wallets')}{where}, and this "
            f"account has {count}."
        )
    return f"CSV export is not included in the {refusal['planName']} plan."


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def parse_plan_limit(body: Any) -> Optional[Dict[str, Any]]:
    """A ``plan_limit`` refusal out of any parsed response body, or ``None``.

    The returned dict has ``code``, ``limit``, ``planId``, ``planName``,
    ``count``, ``cap``, ``error`` and, when present, ``network``, ``stale`` and
    ``over``. ``error`` is rebuilt locally rather than trusting the server's
    words, so a client always shows the same neutral sentence.
    """
    if not isinstance(body, dict) or body.get("code") != "plan_limit":
        return None
    limit = body.get("limit")
    if not isinstance(limit, str) or limit not in _LIMIT_NAMES:
        return None
    plan_id = body.get("planId")
    if not isinstance(plan_id, str) or not plan_id:
        return None
    if not _is_number(body.get("count")) or not _is_number(body.get("cap")):
        return None
    plan_name = body.get("planName")
    facts: Dict[str, Any] = {
        "code": "plan_limit",
        "limit": limit,
        "planId": plan_id,
        "planName": (
            plan_name[:60]
            if isinstance(plan_name, str) and plan_name
            else _PLAN_NAMES.get(plan_id, "current")
        ),
        "count": body["count"],
        "cap": body["cap"],
    }
    if isinstance(body.get("network"), str) and body["network"]:
        facts["network"] = body["network"]
    if body.get("stale") is True:
        facts["stale"] = True
    if body.get("over") is True:
        facts["over"] = True
    return {**facts, "error": plan_limit_message(facts)}


def advanced_supported_on(network_code: str) -> bool:
    """Whether the network's chain has Advanced wallets at all, in any
    environment (false for Solana)."""
    family = network_family(network_code)
    return bool(family) and _ADVANCED_FAMILIES.get(family) is True


def advanced_offered_on(network_code: str, environment: str) -> bool:
    """Whether Advanced (MPC) wallets are offered on ``network_code`` in
    ``environment`` (``"testnet"`` or ``"production"``): the environment's
    switch and the family's entry. A network the registry doesn't know is
    refused."""
    return _MPC_ENABLED.get(environment, False) and advanced_supported_on(network_code)
