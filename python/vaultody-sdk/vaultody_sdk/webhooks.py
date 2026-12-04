"""Webhook deliveries: check the signature on the raw body, then read the event.

    event = vaultody_sdk.webhooks.verify(raw_body, request.headers, [new_secret, old_secret])
    # the Vaultody signature only: no secret, but your webhook ids
    event = vaultody_sdk.webhooks.verify(raw_body, request.headers, mode="vaultody", expected_webhook_ids=[webhook_id])

Vaultody signs each delivery in two ways (vaultody_verify.webhook says how): X-Signature, an HMAC with the webhook's
signing secret (test-vectors/webhook-v1.json), and the Vaultody signature, the X-Vaultody-* headers, which needs no
secret: a key certified through the same root as API responses signs the time of the attempt, the webhook id, the
idempotency key and a hash of the body (test-vectors/webhook-signing-v1.json). The Vaultody signature does not name
the receiver, so a genuine delivery to another customer's webhook, sent on to your endpoint within the tolerance,
verifies too: what ties a delivery to you is X-Signature with your secret, or the webhook id checked against your own.
``mode`` says which one counts:

- ``"either"`` (the default; it needs the secrets): X-Signature must verify. When the delivery carries any of the
  Vaultody signature's headers, that signature is checked first: if it verifies too, the delivery is accepted as
  ``"vaultody"``; if it fails, as ``"hmac"``, with ``vaultody_signature_error`` and one warning on the
  ``vaultody_sdk`` logger saying why (if X-Signature fails too, the Vaultody failure is raised). This accepts nothing
  the secret alone would not, while a clock that is off or an ended certificate does not make you miss deliveries;
- ``"vaultody"``: the Vaultody signature only, for a receiver without the secret; it needs ``expected_webhook_ids``;
- ``"hmac"``: X-Signature only.

The signature is checked before the body is parsed. X-Signature is checked against each secret given (several cover a
rotation), in constant time. Only raw bytes are taken: a body already parsed as JSON and serialised again is not what
was signed.

Neither signature proves that a delivery is new: Vaultody retries a delivery that failed and may deliver the same event
more than once. The Vaultody signature refuses a delivery signed more than ``tolerance_seconds`` (5 minutes) ago, so
keep the ``(webhook_id, idempotency_key)`` of each delivery you acted on for that long and skip a repeat; record it
only after acting, so a delivery that failed is still taken when it comes again. Before acting on an event, also check
whether you already acted on it, keyed on what the event is about, as the Webhook Notifications page of the docs says:
for outgoing transaction events ``item["requestId"]`` and ``event``; for incoming ones ``item["transactionId"]``,
``item["address"]``, ``event`` and ``item["currentConfirmations"]`` (an internal transfer has no ``transactionId``:
use ``parentTransactionId`` and ``operationId`` in its place). The SDK stores nothing.
"""

import json
import logging
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

from vaultody_verify import WebhookSignatureError as _VerifyWebhookSignatureError
from vaultody_verify import verify_webhook_delivery
from vaultody_verify.webhook import DEFAULT_TOLERANCE_SECONDS

from .errors import WebhookPayloadError, WebhookSignatureError

_LOG = logging.getLogger("vaultody_sdk")

OUTGOING_EVENTS = frozenset((
    "TRANSACTION_REQUEST",
    "TRANSACTION_APPROVED",
    "TRANSACTION_REJECTED",
    "TRANSACTION_BROADCASTED",
    "OUTGOING_MINED",
    "OUTGOING_MINED_WITH_ERRORS",
    "OUTGOING_FAILED",
))
INCOMING_EVENTS = frozenset((
    "INCOMING_MINED_TX",
    "INCOMING_CONFIRMED_COIN_TX",
    "INCOMING_CONFIRMED_TOKEN_TX",
    "INCOMING_CONFIRMED_INTERNAL_TX",
))
#: A deposit already reported was removed from the chain by a reorganisation (opt-in; final for that deposit).
REVERTED_EVENT = "INCOMING_TX_REVERTED"


@dataclass(frozen=True)
class WebhookEvent:
    """One verified delivery.

    ``event`` is ``data.event``; ``item`` is ``data.item`` as sent (unknown fields kept, amounts as
    strings); ``vault_id`` is the payload's ``walletId``. ``scheme`` is the signature that passed:
    ``"vaultody"`` (then ``timestamp`` is when this attempt was signed) or ``"hmac"`` (then
    ``vaultody_signature_error`` says why the Vaultody signature failed when mode ``"either"`` accepted
    X-Signature instead). ``secret_index`` says which configured secret matched, whenever X-Signature was
    checked. ``raw`` is the whole parsed payload.
    """

    event: str
    item: Mapping[str, Any]
    vault_id: Optional[str]
    webhook_id: Optional[str]
    idempotency_key: Optional[str]
    api_version: Optional[str]
    secret_index: Optional[int]
    raw: Mapping[str, Any] = field(repr=False)
    scheme: str = "hmac"
    timestamp: Optional[int] = None
    vaultody_signature_error: Optional[WebhookSignatureError] = None

    @property
    def known(self) -> bool:
        return True


class OutgoingTransactionEvent(WebhookEvent):
    """A transaction request of yours moved on: TRANSACTION_REQUEST ... OUTGOING_FAILED."""


class IncomingTransactionEvent(WebhookEvent):
    """A deposit to one of your addresses: INCOMING_MINED_TX and the INCOMING_CONFIRMED_* events."""


class IncomingTransactionRevertedEvent(WebhookEvent):
    """INCOMING_TX_REVERTED: a deposit reported earlier is no longer on the chain (a reorganisation).

    ``inclusion`` is the item's block inclusion details, when the payload carries them.
    """

    @property
    def inclusion(self) -> Optional[Mapping[str, Any]]:
        value = self.item.get("inclusion")
        return value if isinstance(value, Mapping) else None


class UnknownWebhookEvent(WebhookEvent):
    """An event this SDK version does not know yet: verified all the same, returned as is."""

    @property
    def known(self) -> bool:
        return False


def _class_of(event):
    if event in OUTGOING_EVENTS:
        return OutgoingTransactionEvent
    if event in INCOMING_EVENTS:
        return IncomingTransactionEvent
    if event == REVERTED_EVENT:
        return IncomingTransactionRevertedEvent
    return UnknownWebhookEvent


def _text(value):
    return value if isinstance(value, str) else None


def verify(
    raw_body: Union[bytes, bytearray, memoryview, str],
    headers: Mapping[str, Any],
    secrets: Union[str, Sequence[str], None] = None,
    *,
    mode: Optional[str] = None,
    roots: Optional[Iterable[Any]] = None,
    now: Optional[float] = None,
    tolerance_seconds: float = DEFAULT_TOLERANCE_SECONDS,
    expected_webhook_ids: Union[str, Sequence[str], None] = None,
) -> WebhookEvent:
    """Verifies one delivery and returns its event.

    :param raw_body: the request body exactly as received, bytes (str is taken as UTF-8)
    :param headers: the request headers, any mapping; names are matched case-insensitively
    :param secrets: the webhook's signing secret for X-Signature, or a list of them during a rotation; required unless
        ``mode="vaultody"``
    :param mode: ``"either"`` (the default), ``"vaultody"`` or ``"hmac"``
    :param roots: the root keys to trust instead of the embedded ones (test environments), as ``roots=`` of the client
    :param now: the current time in Unix seconds, for tests; defaults to the system clock
    :param tolerance_seconds: how far the delivery's signing time may be from the local clock (300)
    :param expected_webhook_ids: the ids of your webhooks: a delivery for another one is refused (``wrong_webhook``);
        required with ``mode="vaultody"``
    :returns: a WebhookEvent subclass: OutgoingTransactionEvent, IncomingTransactionEvent,
        IncomingTransactionRevertedEvent or UnknownWebhookEvent
    :raises WebhookSignatureError: the delivery fails its check (``reason``; ``scheme`` says which signature was
        judged; in mode ``"either"`` the Vaultody signature's failure when X-Signature fails too); the body was not
        parsed
    :raises WebhookPayloadError: the signature checked out but the body is not a Vaultody event
    :raises vaultody_verify.ConfigurationError: no usable secret where the mode needs one, no usable
        ``expected_webhook_ids`` with ``mode="vaultody"``, a malformed root, or a delivery with the Vaultody signature
        and no root to check it
    """
    try:
        verification = verify_webhook_delivery(
            raw_body, headers, mode=mode, secrets=secrets, roots=roots, now=now, tolerance_seconds=tolerance_seconds,
            expected_webhook_ids=expected_webhook_ids,
        )
    except _VerifyWebhookSignatureError as error:
        raise WebhookSignatureError(error.reason, error.scheme, error.detail) from None
    body = raw_body.encode("utf-8") if isinstance(raw_body, str) else bytes(raw_body)
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise WebhookPayloadError("the delivery is not JSON") from None
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict) or not isinstance(data.get("event"), str) or not data["event"]:
        raise WebhookPayloadError("the delivery has no data.event")
    item = data.get("item")
    if item is None:
        item = {}
    if not isinstance(item, dict):
        raise WebhookPayloadError("the delivery's data.item is not an object")
    vaultody_signature_error = None
    failure = verification.vaultody_signature_error
    if failure is not None:
        vaultody_signature_error = WebhookSignatureError(failure.reason, failure.scheme, failure.detail)
        _LOG.warning(
            'Vaultody webhook delivery %s/%s accepted by X-Signature: its Vaultody signature failed (%s: %s). '
            'Mode "vaultody" refuses such deliveries.',
            _text(payload.get("webhookId")) or "?", _text(payload.get("idempotencyKey")) or "?", failure.reason, failure.detail,
        )
    return _class_of(data["event"])(
        event=data["event"],
        item=MappingProxyType(item),
        vault_id=_text(payload.get("walletId")),
        webhook_id=_text(payload.get("webhookId")),
        idempotency_key=_text(payload.get("idempotencyKey")),
        api_version=_text(payload.get("apiVersion")),
        secret_index=verification.secret_index,
        raw=MappingProxyType(payload),
        scheme=verification.scheme,
        timestamp=verification.timestamp,
        vaultody_signature_error=vaultody_signature_error,
    )


class Webhooks:
    """``client.webhooks``: the same ``verify``, with the client's ``roots`` unless a call gives its own. It needs no
    network, so it is the same on both clients."""

    def __init__(self, roots: Optional[Iterable[Any]] = None) -> None:
        self._roots = None if roots is None else tuple(roots)

    def verify(
        self,
        raw_body: Union[bytes, bytearray, memoryview, str],
        headers: Mapping[str, Any],
        secrets: Union[str, Sequence[str], None] = None,
        *,
        mode: Optional[str] = None,
        roots: Optional[Iterable[Any]] = None,
        now: Optional[float] = None,
        tolerance_seconds: float = DEFAULT_TOLERANCE_SECONDS,
        expected_webhook_ids: Union[str, Sequence[str], None] = None,
    ) -> WebhookEvent:
        """``vaultody_sdk.webhooks.verify``, checking the Vaultody signature against this client's roots."""
        return verify(
            raw_body, headers, secrets, mode=mode, roots=self._roots if roots is None else roots, now=now,
            tolerance_seconds=tolerance_seconds, expected_webhook_ids=expected_webhook_ids,
        )

    def __repr__(self):
        return "Webhooks()"


__all__ = [
    "INCOMING_EVENTS",
    "OUTGOING_EVENTS",
    "REVERTED_EVENT",
    "IncomingTransactionEvent",
    "IncomingTransactionRevertedEvent",
    "OutgoingTransactionEvent",
    "UnknownWebhookEvent",
    "WebhookEvent",
    "WebhookSignatureError",
    "Webhooks",
    "verify",
]
