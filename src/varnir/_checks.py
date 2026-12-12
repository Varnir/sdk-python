"""The client's wallet-check methods (see :mod:`varnir.wallet_check` for the flow).

Checks are owner-only (spec 11): the credit hold is a Varnir.Plans owner entry,
so both it and every check request are signed with the identity's own onboarding
key, never an attached scoped key (:meth:`use_api_key` does not apply here).
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Dict, Optional

from ._api import KeyPairHex, api_key_auth_headers
from .config import contract_ref
from .errors import VarnirError, VarnirErrorCode
from .signing import public_key_for_private_key
from .transactions import stamp_expiry
from .wallet_check import (
    WalletCheckContext,
    WalletCheckNotEnabledError,
    WalletCheckPage,
    WalletCheckQuote,
    WalletCheckResult,
    WalletCheckShare,
    get_wallet_check,
    list_wallet_checks,
    plans_configured,
    quote_wallet_check,
    revoke_wallet_check_share,
    run_wallet_check,
    share_wallet_check,
)

__all__ = ["WalletCheckMixin"]


class WalletCheckMixin:
    """Check a TRON wallet before you pay it."""

    #: Seconds checkWallet waits between "hold placed" and "the backend sees it"
    #: retries (times the attempt number + 1). A class attribute only so tests
    #: can shorten it; not public API.
    _wallet_check_retry_delay: float = 1.5

    def _wallet_check_context(self, method: str) -> WalletCheckContext:
        private_key = self._require_key(method)
        key_pair = KeyPairHex(private_key, public_key_for_private_key(private_key))
        contracts = self.config.contracts

        def sign(route_tag: str, body_text: str) -> Dict[str, str]:
            return api_key_auth_headers(route_tag, body_text, key_pair)

        def submit_hold(owner: Dict[str, Any]) -> str:
            tx = {
                "$contract": contract_ref(contracts["plans"]),
                "$namespace": self.config.namespace,
                "$entry": "holdService",
                # Exactly what Varnir.Plans runHoldService reads off `$i.owner`.
                "$i": {"owner": {"$stream": self.identity, **owner}},
                "$o": {},
                "$r": {"config": contracts["plansConfig"]},
            }
            stamp_expiry(tx)
            response = self._submit(tx, sig_key=self.identity)
            umid = response.get("$umid")
            if not umid:
                raise VarnirError(
                    VarnirErrorCode.OUTCOME_UNKNOWN,
                    "The ledger accepted the credit hold but returned no transaction id.",
                )
            return umid

        return WalletCheckContext(
            identity=self.identity,
            api_base_url=self.config.api_base_url,
            sign=sign,
            submit_hold=submit_hold,
            retry_delay=type(self)._wallet_check_retry_delay,
        )

    def _require_plans(self) -> None:
        """Refuses before anything is sent when this network has no Plans ids to
        sign a hold against."""
        contracts = self.config.contracts
        if not plans_configured(contracts.get("plans"), contracts.get("plansConfig")):
            raise WalletCheckNotEnabledError(
                "Wallet checks are not set up for this network: contracts['plans'] and "
                "['plansConfig'] (Varnir.Plans and its config stream) are needed."
            )

    def check_wallet(
        self,
        address: str,
        *,
        chain: Optional[str] = None,
        depth: Optional[str] = None,
        premium: Optional[bool] = None,
        refresh: Optional[bool] = None,
        max_price: Optional[int] = None,
        ref: Optional[str] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], None]] = None,
        cancel: Optional[threading.Event] = None,
        fetch: Optional[Callable[..., Any]] = None,
        fetch_options: Optional[Dict[str, Any]] = None,
    ) -> WalletCheckResult:
        """Checks a TRON wallet before you pay it: reads its recent history from
        this host (TronGrid, keyless, paced; the scanner's signed proxy when
        TronGrid rate-limits), pays for the check with a Varnir.Plans credit hold
        signed by this identity's own key, and returns the report the backend
        writes, with its Safety Score.

        ``address`` is a TRON base58check address; ``chain`` is ``"tron"``
        (default) or ``"tron-nile"``; ``depth`` ``"basic"`` (default, 30 days) or
        ``"deep"`` (90 days, a paid plan); ``max_price`` the most credits this
        check may cost (``PriceTooHighError`` before the chain is read, and again
        before the hold). ``cancel`` is a :class:`threading.Event`; setting it
        raises :class:`CheckCancelledError` (carrying ``ref`` once quoted).

        **Idempotent by ``ref``.** Every error after the quote carries
        ``err.ref``; ``check_wallet(address, ref=err.ref)`` resumes that same check
        and never charges twice.

        Errors (all :class:`VarnirError`; each has a ``retry`` field):
        ``WalletCheckNotEnabledError``, ``InsufficientCreditsError``,
        ``QuoteExpiredError``, ``HoldRejectedError``, ``PriceTooHighError``,
        ``UploadRejectedError``, ``RateLimitedError``, ``ChargePendingError``
        (carries ``id`` and ``result``), ``WalletCheckUnavailableError``;
        ``VALIDATION`` for bad options, before anything is sent.

        The Safety Score is an internal indicator, not a regulated risk rating or
        financial advice; show ``result.disclaimer`` with it.
        """
        if cancel is not None and cancel.is_set():
            from .wallet_check_fetch import CheckCancelledError

            raise CheckCancelledError()
        self._require_plans()
        return run_wallet_check(
            self._wallet_check_context("check_wallet"),
            address,
            chain=chain,
            depth=depth,
            premium=premium,
            refresh=refresh,
            max_price=max_price,
            ref=ref,
            on_progress=on_progress,
            cancel=cancel,
            fetch=fetch,
            fetch_options=fetch_options,
        )

    def quote_wallet_check(
        self,
        *,
        depth: Optional[str] = None,
        size: Optional[str] = None,
        multisig: Optional[bool] = None,
        premium: Optional[bool] = None,
    ) -> WalletCheckQuote:
        """The price of a check and its ref, without reading the chain or holding
        anything. Owner-signed, so it says whether the check would be free."""
        return quote_wallet_check(
            self._wallet_check_context("quote_wallet_check"),
            depth=depth,
            size=size,
            multisig=multisig,
            premium=premium,
        )

    def list_wallet_checks(
        self, *, limit: Optional[int] = None, cursor: Optional[str] = None
    ) -> WalletCheckPage:
        """"My checks", newest first, without report bodies. Page with
        ``next_cursor``."""
        return list_wallet_checks(
            self._wallet_check_context("list_wallet_checks"), limit=limit, cursor=cursor
        )

    def get_wallet_check(self, check_id: str) -> Optional[WalletCheckResult]:
        """One of this identity's checks with its report, or ``None`` when there
        is none (another identity's check is ``None`` too)."""
        return get_wallet_check(self._wallet_check_context("get_wallet_check"), check_id)

    def share_wallet_check(self, check_id: str) -> WalletCheckShare:
        """Turns a check's share link on (a new link replaces the old). The token
        is returned once. Only verified, complete reports can be shared."""
        return share_wallet_check(self._wallet_check_context("share_wallet_check"), check_id)

    def revoke_wallet_check_share(self, check_id: str) -> None:
        """Turns a check's share link off."""
        revoke_wallet_check_share(
            self._wallet_check_context("revoke_wallet_check_share"), check_id
        )
