"""Checks that a webhook delivery came from Vaultody. Each delivery can carry two signatures:

- X-Signature (``hmac``, test-vectors/webhook-v1.json): the lowercase hex HMAC-SHA256, keyed with the webhook's
  signing secret (UTF-8), over the raw body bytes. The receiver holds the same secret as Vaultody, and the signature
  has no timestamp, so it does not show when a delivery was sent.
- The Vaultody signature (``vaultody``, test-vectors/webhook-signing-v1.json): six X-Vaultody-* headers. An Ed25519
  signature over the time of this delivery attempt, the webhook id, the idempotency key and a hash of the raw body,
  by a key certified through the same root keys as API responses (no secret is needed)::

      root (pinned, P-256, in an HSM)
        -> webhook key (P-256, in an HSM; certificate tag vaultody-webhook-key-v1, valid for at most 2 years)
        -> the signer's own key (Ed25519; certificate tag vaultody-webhook-pod-key-v1, at most an hour)
        -> the delivery

  A delivery signed more than the tolerance (5 minutes by default) away from this machine's clock is refused.

The Vaultody signature does not name the receiver: a genuine delivery to one customer's webhook verifies just as well
when it is sent on to another customer's endpoint within the tolerance. What ties a delivery to its receiver is
X-Signature, made with that receiver's own secret, or the webhook id checked against the receiver's own ids. So every
mode checks one of them.

``verify_webhook_delivery`` takes a mode:

- ``either`` (the default; it needs the secrets): X-Signature must verify. A delivery that carries any X-Vaultody-*
  header is judged by the Vaultody signature first: when that verifies and X-Signature does too, the delivery is
  accepted as ``vaultody``; when it fails but X-Signature verifies, it is accepted as ``hmac`` and the result's
  ``vaultody_signature_error`` says why the Vaultody signature failed; when both fail, the Vaultody failure is raised.
  This accepts nothing the secret alone would not, while a clock that is off or an ended certificate does not make a
  receiver miss deliveries. A delivery with none of those headers is judged by X-Signature;
- ``vaultody``: the Vaultody signature only, for a receiver without the secret. It needs ``expected_webhook_ids``;
- ``hmac``: X-Signature only.

The Vaultody signature's checks run in the order of the Node helper (``@vaultody-com/verify/webhook``) and Vaultody's
signer, which decides the reason a caller sees: the six headers (``missing``, or ``invalid`` when one is repeated),
the version (``unsupported_version``), the webhook key certificate (``invalid``; a root that is not trusted is
``unknown_root``), the signer's certificate (``invalid``), the time (``expired``, then ``stale``), the ids, the
signature and the body (``invalid``), and the expected webhook ids (``wrong_webhook``).

Neither signature proves that a delivery is new: Vaultody retries a delivery that failed, and may deliver the same
event more than once. Before acting on an event, check whether it was acted on already (the README says how).
"""

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass, replace
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import roots as _roots
from .errors import ConfigurationError, VaultodyVerifyError
from .response import _strict_base64, _strict_seconds

SIGNATURE_HEADER = "x-signature"
# Exactly what the signer writes: no prefix, no whitespace, lowercase (fullmatch).
_SIGNATURE_FORMAT = re.compile(r"[0-9a-f]{64}")

# The Vaultody signature's headers, in the order they are checked.
HEADER_SIGNATURE = "x-vaultody-signature"
HEADER_TIMESTAMP = "x-vaultody-timestamp"
HEADER_VERSION = "x-vaultody-signature-version"
HEADER_CERT = "x-vaultody-cert"
HEADER_WEBHOOK_ID = "x-vaultody-webhook-id"
HEADER_IDEMPOTENCY_KEY = "x-vaultody-idempotency-key"
VAULTODY_HEADERS = (
    HEADER_SIGNATURE, HEADER_TIMESTAMP, HEADER_VERSION, HEADER_CERT, HEADER_WEBHOOK_ID, HEADER_IDEMPOTENCY_KEY,
)

SIGN_VERSION = "1"
_KEY_CERT_TAG = "vaultody-webhook-key-v1"
_POD_CERT_TAG = "vaultody-webhook-pod-key-v1"
_MESSAGE_TAG = "vaultody-webhook-v1"
_CERT_LINES = 6

DEFAULT_TOLERANCE_SECONDS = 300
# The longest the webhook key's certificate may be valid: 2 years of 365 days. A fixed rule, not an option: the root
# certifies the webhook key once, and a looser value would let a certificate signed by mistake be used for decades.
MAX_KEY_CERT_LIFETIME_SECONDS = 2 * 365 * 86400
# The signer's own key is certified for at most an hour, as a gateway instance's key is for responses.
MAX_POD_CERT_LIFETIME_SECONDS = 3600

MODES = ("either", "vaultody", "hmac")

# Patterns are always used with fullmatch: Python's "$" would also accept a trailing newline.
_ROOT_ID = re.compile(r"[0-9a-f]{64}")
_CERT_TEXT = re.compile(r"[\x20-\x7e\n]+")
# The ids sit on their own lines in the signed message, so they must be printable ASCII.
_HEADER_FIELD = re.compile(r"[\x20-\x7e]+")
# A P-256 SubjectPublicKeyInfo with a named curve and an uncompressed point: this fixed 27-byte header and the 64-byte
# point. The webhook key id is a hash of these bytes, so no other layout of the same key is accepted.
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
_P256_SPKI_BYTES = len(_P256_SPKI_PREFIX) + 64
# Unix seconds stay below this for thousands of years, while milliseconds are far above it.
_LARGEST_PLAUSIBLE_SECONDS = 10 ** 11
_ECDSA_SHA256 = ec.ECDSA(hashes.SHA256())

_REASON_TEXT = {
    "missing": "a signature header is absent or empty",
    "malformed": "X-Signature must be one value of 64 lowercase hex characters",
    "mismatch": "no configured secret produces this signature over the body received",
    "invalid": "malformed signature headers or certificates, or a signature that does not verify",
    "unsupported_version": "a signature version this verifier does not know",
    "unknown_root": "the certificate chain starts at a root that is not pinned",
    "expired": "the delivery was signed outside a certificate's window, or the local clock is past it",
    "stale": "the delivery was signed more than the tolerance away from the local clock",
    "wrong_webhook": "the delivery is for a webhook that is not one of expected_webhook_ids",
}


class WebhookSignatureError(VaultodyVerifyError):
    """A delivery's signature does not check out; treat its body as untrusted.

    ``reason`` says why (``REASONS``); ``scheme`` says which signature was judged: ``"vaultody"`` (the X-Vaultody-*
    headers) or ``"hmac"`` (X-Signature).
    """

    REASONS = tuple(_REASON_TEXT)

    def __init__(self, reason, scheme="hmac", detail=None):
        if reason not in _REASON_TEXT:
            raise ValueError("unknown webhook signature failure reason: {!r}".format(reason))
        # Every value goes to Exception so the error survives pickling (multiprocessing, task queues).
        super().__init__(reason, scheme, detail)
        self.reason = reason
        self.scheme = scheme
        self.detail = detail if detail is not None else _REASON_TEXT[reason]

    def __str__(self):
        return "{}: {}".format(self.reason, self.detail)


@dataclass(frozen=True)
class WebhookVerification:
    """A delivery whose signature checked out: ``secret_index`` is the first configured secret that matched."""

    valid: bool
    secret_index: int


@dataclass(frozen=True)
class WebhookDeliveryVerification:
    """A delivery that checked out, and which signature passed.

    ``scheme`` is ``"vaultody"`` or ``"hmac"``. ``secret_index`` (the first configured secret that matched) is set
    whenever X-Signature was checked (modes ``either`` and ``hmac``). For ``"vaultody"``: the signed ``webhook_id`` and
    ``idempotency_key``, the ``timestamp`` of this attempt, and the ``root_id``, ``webhook_key_id`` and ``pod_key_id``
    of the certificate chain. ``vaultody_signature_error`` when mode ``either`` accepted X-Signature after the Vaultody
    signature failed: the WebhookSignatureError it failed with.
    """

    valid: bool
    scheme: str
    secret_index: Optional[int] = None
    webhook_id: Optional[str] = None
    idempotency_key: Optional[str] = None
    timestamp: Optional[int] = None
    root_id: Optional[str] = None
    webhook_key_id: Optional[str] = None
    pod_key_id: Optional[str] = None
    vaultody_signature_error: Optional[WebhookSignatureError] = None


def _fail(reason, detail, scheme="vaultody"):
    return WebhookSignatureError(reason, scheme, detail)


def _header_values(headers, name):
    """Every value of one header, its name matched case-insensitively; a list or tuple value counts as several."""
    values = []
    for key, value in headers.items():
        if not (isinstance(key, str) and key.isascii() and key.lower() == name) or value is None:
            continue
        values.extend(value if isinstance(value, (list, tuple)) else [value])
    return values


def _require_headers(headers):
    if headers is None or not hasattr(headers, "items"):
        raise TypeError("headers must be the request headers, a dict or any Mapping")


def _as_body(raw_body):
    if isinstance(raw_body, str):
        return raw_body.encode("utf-8")
    if isinstance(raw_body, (bytes, bytearray, memoryview)):
        return bytes(raw_body)
    raise TypeError("raw_body must be the raw body bytes (or str); verify the delivery before parsing it as JSON")


def _read_secrets(secrets):
    candidates = [secrets] if isinstance(secrets, str) else secrets
    if not isinstance(candidates, (list, tuple)) or not candidates or not all(
        isinstance(secret, str) and secret for secret in candidates
    ):
        raise ConfigurationError(
            "the webhook signing secret must be a non-empty string, or a non-empty list of them during a rotation"
        )
    return list(candidates)


def _check_hmac(body, headers, secrets):
    """X-Signature against each secret; the index of the first that matches."""
    values = _header_values(headers, SIGNATURE_HEADER)
    if not values or all(value == "" for value in values):
        raise _fail("missing", "the delivery has no X-Signature header, or an empty one", "hmac")
    if len(values) > 1 or not isinstance(values[0], str) or not _SIGNATURE_FORMAT.fullmatch(values[0]):
        raise _fail("malformed", _REASON_TEXT["malformed"], "hmac")
    received = bytes.fromhex(values[0])

    # Every secret is tried, so the time taken does not tell which one matched.
    secret_index = -1
    for index, secret in enumerate(secrets):
        expected = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).digest()
        if hmac.compare_digest(expected, received) and secret_index == -1:
            secret_index = index
    if secret_index == -1:
        raise _fail("mismatch", _REASON_TEXT["mismatch"], "hmac")
    return secret_index


def verify_webhook_signature(raw_body, headers, secrets):
    """Verifies X-Signature on one webhook delivery before its body is parsed (``verify_webhook_delivery``'s ``hmac``).

    :param raw_body: the body exactly as received, ``bytes`` (``str`` is taken as UTF-8); never parsed JSON
    :param headers: the request headers, a dict or any Mapping; X-Signature is matched case-insensitively
    :param secrets: the signing secret, or the secrets accepted during a rotation, in order
    :returns: WebhookVerification(valid=True, secret_index=...)
    :raises WebhookSignatureError: the signature is missing, malformed or matches no secret
    :raises ConfigurationError: no usable secret is configured
    :raises TypeError: a body that is not bytes or str
    """
    candidates = _read_secrets(secrets)
    body = _as_body(raw_body)
    _require_headers(headers)
    return WebhookVerification(valid=True, secret_index=_check_hmac(body, headers, candidates))


def _reject_constant(name):
    # NaN and Infinity are not JSON; Python's parser accepts them, the other helpers' parsers do not.
    raise ValueError("not JSON: {}".format(name))


def _body_object(body):
    """The body as a JSON object, or None when it is not UTF-8 JSON with an object at the top."""
    try:
        value = json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _carries_vaultody_signature(headers):
    return any(value != "" for name in VAULTODY_HEADERS for value in _header_values(headers, name))


def _ecdsa_verifies(public_key, signature, data):
    try:
        public_key.verify(signature, data, _ECDSA_SHA256)
    except Exception:  # InvalidSignature, or a signature too malformed to parse: either way not genuine
        return False
    return True


def _check_vaultody_signature(body, headers, parsed_roots, now, tolerance_seconds, expected_webhook_ids):
    """The Vaultody signature, in the order of the module docstring."""
    # 1. The six headers, then the version.
    raw = {}
    for name in VAULTODY_HEADERS:
        values = _header_values(headers, name)
        if not values or values[0] == "":
            raise _fail("missing", "{} is absent or empty".format(name))
        if len(values) > 1 or not isinstance(values[0], str):
            raise _fail("invalid", "{} appears more than once or is not text".format(name))
        raw[name] = values[0]
    if raw[HEADER_VERSION] != SIGN_VERSION:
        raise _fail("unsupported_version", "{} is not {!r}".format(HEADER_VERSION, SIGN_VERSION))

    # 2. The webhook key, certified by a root. Only the tag and the rootId are read before the root's signature is
    # checked.
    parts = raw[HEADER_CERT].split(".")
    if len(parts) != 4:
        raise _fail("invalid", "{} is not four base64 parts joined by '.'".format(HEADER_CERT))
    key_cert, root_signature, pod_cert, key_signature = (_strict_base64(part) for part in parts)
    if key_cert is None or root_signature is None or pod_cert is None or key_signature is None:
        raise _fail("invalid", "{} is not canonical base64".format(HEADER_CERT))
    if not key_cert.isascii() or not pod_cert.isascii():
        raise _fail("invalid", "a certificate is not ASCII")
    key_text = key_cert.decode("ascii")
    key_lines = key_text.split("\n")
    if len(key_lines) < 2 or key_lines[0] != _KEY_CERT_TAG or not _ROOT_ID.fullmatch(key_lines[1]):
        raise _fail("invalid", "the first certificate does not start with the tag {} and a root id".format(_KEY_CERT_TAG))

    # The roots are looked up only now that the delivery carries the signature: with none configured it fails closed
    # here, while a delivery judged by X-Signature never needed them.
    pinned = _roots.require_roots(parsed_roots)
    root = next((candidate for candidate in pinned if candidate.root_id == key_lines[1]), None)
    if root is None:
        raise _fail("unknown_root", "the webhook key certificate names root {}, which is not pinned".format(key_lines[1]))
    if not _ecdsa_verifies(root.public_key, root_signature, key_cert):
        raise _fail("invalid", "the root signature on the webhook key certificate does not verify")

    if len(key_lines) != _CERT_LINES or not _CERT_TEXT.fullmatch(key_text):
        raise _fail("invalid", "the webhook key certificate is not exactly six printable ASCII lines")
    key_spki = _strict_base64(key_lines[2])
    if key_spki is None or len(key_spki) != _P256_SPKI_BYTES or not key_spki.startswith(_P256_SPKI_PREFIX):
        raise _fail("invalid", "the webhook key is not canonical base64 of a P-256 SPKI (named curve, uncompressed point)")
    try:
        webhook_key = serialization.load_der_public_key(key_spki)
    except Exception:
        raise _fail("invalid", "the webhook key is not a usable P-256 key") from None
    if not isinstance(webhook_key, ec.EllipticCurvePublicKey):
        raise _fail("invalid", "the webhook key is not a P-256 key")
    webhook_key_id = key_lines[3]
    if webhook_key_id != hashlib.sha256(key_spki).hexdigest():
        raise _fail("invalid", "the webhook key id does not match its key")
    key_not_before = _strict_seconds(key_lines[4])
    key_not_after = _strict_seconds(key_lines[5])
    if key_not_before is None or key_not_after is None:
        raise _fail("invalid", "the webhook key certificate times are not canonical decimal seconds")
    if key_not_after - key_not_before > MAX_KEY_CERT_LIFETIME_SECONDS:
        raise _fail("invalid", "the webhook key certificate is valid for more than {} seconds".format(MAX_KEY_CERT_LIFETIME_SECONDS))

    # 3. The signer's key, certified by the webhook key.
    pod_text = pod_cert.decode("ascii")
    pod_lines = pod_text.split("\n")
    if len(pod_lines) < 2 or pod_lines[0] != _POD_CERT_TAG or pod_lines[1] != webhook_key_id:
        raise _fail("invalid", "the second certificate does not start with the tag {} and the webhook key id".format(_POD_CERT_TAG))
    if not _ecdsa_verifies(webhook_key, key_signature, pod_cert):
        raise _fail("invalid", "the webhook key signature on the signer certificate does not verify")
    if len(pod_lines) != _CERT_LINES or not _CERT_TEXT.fullmatch(pod_text):
        raise _fail("invalid", "the signer certificate is not exactly six printable ASCII lines")
    pod_public_key = _strict_base64(pod_lines[2])
    if pod_public_key is None or len(pod_public_key) != 32:
        raise _fail("invalid", "the signer key is not canonical base64 of 32 bytes")
    pod_key_id = pod_lines[3]
    if pod_key_id != hashlib.sha256(pod_public_key).hexdigest()[:32]:
        raise _fail("invalid", "the signer key id does not match its key")
    pod_not_before = _strict_seconds(pod_lines[4])
    pod_not_after = _strict_seconds(pod_lines[5])
    if pod_not_before is None or pod_not_after is None:
        raise _fail("invalid", "the signer certificate times are not canonical decimal seconds")
    if pod_not_after - pod_not_before > MAX_POD_CERT_LIFETIME_SECONDS:
        raise _fail("invalid", "the signer certificate is valid for more than {} seconds".format(MAX_POD_CERT_LIFETIME_SECONDS))

    # 4. Time. The attempt must be signed inside both windows, an ended certificate can't be used past the tolerance,
    # and the attempt must be recent: a delivery captured and sent again later is stale.
    timestamp = _strict_seconds(raw[HEADER_TIMESTAMP])
    if timestamp is None:
        raise _fail("invalid", "{} is not canonical decimal seconds".format(HEADER_TIMESTAMP))
    if not (key_not_before <= timestamp <= key_not_after and pod_not_before <= timestamp <= pod_not_after):
        raise _fail("expired", "the delivery was signed at {}, outside a certificate window".format(timestamp))
    if now > min(key_not_after, pod_not_after) + tolerance_seconds:
        raise _fail("expired", "a certificate ended at {}; the local clock reads {}".format(min(key_not_after, pod_not_after), now))
    if abs(now - timestamp) > tolerance_seconds:
        raise _fail("stale", "the delivery was signed at {}, more than {} seconds from the local clock ({})".format(timestamp, tolerance_seconds, now))

    # 5. The signature over this delivery.
    webhook_id = raw[HEADER_WEBHOOK_ID]
    idempotency_key = raw[HEADER_IDEMPOTENCY_KEY]
    if not _HEADER_FIELD.fullmatch(webhook_id) or not _HEADER_FIELD.fullmatch(idempotency_key):
        raise _fail("invalid", "{} and {} must be printable ASCII".format(HEADER_WEBHOOK_ID, HEADER_IDEMPOTENCY_KEY))
    signature = _strict_base64(raw[HEADER_SIGNATURE])
    if signature is None or len(signature) != 64:
        raise _fail("invalid", "{} is not canonical base64 of 64 bytes".format(HEADER_SIGNATURE))
    try:
        pod_key = Ed25519PublicKey.from_public_bytes(pod_public_key)
    except Exception:
        raise _fail("invalid", "the signer key is not a usable Ed25519 key") from None
    message = "\n".join((_MESSAGE_TAG, raw[HEADER_TIMESTAMP], webhook_id, idempotency_key, hashlib.sha256(body).hexdigest()))
    try:
        pod_key.verify(signature, message.encode("ascii"))
    except InvalidSignature:
        raise _fail("invalid", "the signature does not match this body and these headers") from None

    # 6. The body names the same webhook and delivery as the signed headers.
    payload = _body_object(body)
    if payload is None or payload.get("webhookId") != webhook_id or payload.get("idempotencyKey") != idempotency_key:
        raise _fail("invalid", "the body is not a JSON object with the webhookId and idempotencyKey of the signed headers")
    if expected_webhook_ids is not None and webhook_id not in expected_webhook_ids:
        raise _fail("wrong_webhook", "the delivery is for webhook {}, which is not one of expected_webhook_ids".format(webhook_id))

    return WebhookDeliveryVerification(
        valid=True, scheme="vaultody", webhook_id=webhook_id, idempotency_key=idempotency_key, timestamp=timestamp,
        root_id=root.root_id, webhook_key_id=webhook_key_id, pod_key_id=pod_key_id,
    )


def _read_expected_webhook_ids(ids, mode):
    if ids is None:
        if mode == "vaultody":
            raise ConfigurationError(
                'mode "vaultody" needs expected_webhook_ids, the ids of your webhooks: the Vaultody signature does not '
                "name the receiver, so without them a genuine delivery for another webhook passes"
            )
        return None
    # Read as the secrets are: these ids are what ties a delivery to this receiver, so an empty list is a setup error.
    candidates = (ids,) if isinstance(ids, str) else ids
    if not isinstance(candidates, (list, tuple, set, frozenset)) or not candidates or not all(
        isinstance(webhook_id, str) and webhook_id for webhook_id in candidates
    ):
        raise ConfigurationError("expected_webhook_ids must be a webhook id, or a non-empty list of them")
    return tuple(candidates)


def verify_webhook_delivery(
    raw_body,
    headers,
    *,
    mode=None,
    secrets=None,
    roots=None,
    now=None,
    tolerance_seconds=DEFAULT_TOLERANCE_SECONDS,
    expected_webhook_ids=None,
):
    """Verifies one webhook delivery before its body is parsed, by the Vaultody signature, X-Signature, or either.

    :param raw_body: the body exactly as received, ``bytes`` (``str`` is taken as UTF-8); never parsed JSON
    :param headers: the request headers, a dict or any Mapping; names are matched case-insensitively
    :param mode: ``"either"`` (the default), ``"vaultody"`` or ``"hmac"``
    :param secrets: the webhook's signing secret for X-Signature, or the secrets accepted during a rotation, in order;
        required in modes ``either`` and ``hmac``
    :param roots: the roots to trust instead of the embedded ones, as ``verify_response`` takes them (the roots of API
        responses: one chain of trust)
    :param now: the current time in Unix seconds, for tests; defaults to the system clock
    :param tolerance_seconds: how far the delivery's signing time may be from the local clock (300)
    :param expected_webhook_ids: the ids of this receiver's webhooks; a delivery for another one is refused
        (``wrong_webhook``); required in mode ``vaultody``
    :returns: WebhookDeliveryVerification
    :raises WebhookSignatureError: the delivery is not proven to come from Vaultody; ``.reason`` says why and
        ``.scheme`` which signature was judged (in mode ``either``, the Vaultody signature's failure when X-Signature
        does not verify either, and X-Signature's failure when only it fails)
    :raises ConfigurationError: no usable secret where the mode needs one, no usable ``expected_webhook_ids`` in mode
        ``vaultody``, a malformed root, or a delivery with the Vaultody signature and no root keys
    :raises TypeError, ValueError: an argument of the wrong type or value
    """
    has_secrets = secrets is not None
    if mode is None:
        mode = "either"
    if mode not in MODES:
        raise ValueError("mode must be one of {}".format(", ".join(MODES)))
    if mode != "vaultody" and not has_secrets:
        raise ConfigurationError(
            'mode "{}" checks X-Signature, so it needs the webhook signing secret (secrets=); without one, pass '
            'mode="vaultody" with expected_webhook_ids'.format(mode)
        )
    # Read even where the mode does not use them, so a wrong secret is reported at once.
    candidates = _read_secrets(secrets) if has_secrets else None
    # Parsed now, so a malformed root is reported at once; a root is required only once a delivery turns out to carry
    # the Vaultody signature, so a delivery judged by X-Signature needs none.
    parsed_roots = _roots.parse_roots(roots)
    if now is None:
        now = int(time.time())
    for name, value in (("now", now), ("tolerance_seconds", tolerance_seconds)):
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise TypeError("{} must be a number of seconds".format(name))
    if now > _LARGEST_PLAUSIBLE_SECONDS:
        raise ValueError("now must be Unix seconds; this looks like milliseconds")
    if tolerance_seconds < 0:
        raise ValueError("tolerance_seconds must not be negative")
    expected = _read_expected_webhook_ids(expected_webhook_ids, mode)
    body = _as_body(raw_body)
    _require_headers(headers)

    if mode == "hmac" or (mode == "either" and not _carries_vaultody_signature(headers)):
        return _hmac_result(body, headers, candidates, expected, None)

    try:
        signed = _check_vaultody_signature(body, headers, parsed_roots, now, tolerance_seconds, expected)
    except WebhookSignatureError as failure:
        if mode != "either":
            raise
        # Mode "either": the secret can sign X-Signature anyway, so a delivery it verifies is accepted, with the reason
        # the Vaultody signature failed. When X-Signature fails too, the Vaultody failure is the one raised.
        try:
            return _hmac_result(body, headers, candidates, expected, failure)
        except WebhookSignatureError:
            raise failure from None
    if mode == "either":
        # A genuine Vaultody signature may be on a delivery for another receiver, so X-Signature, made with this
        # receiver's own secret, must verify as well.
        return replace(signed, secret_index=_check_hmac(body, headers, candidates))
    return signed


def _hmac_result(body, headers, secrets, expected, vaultody_signature_error):
    """X-Signature, then expected_webhook_ids against the body, as the result of verify_webhook_delivery."""
    secret_index = _check_hmac(body, headers, secrets)
    if expected is not None:
        payload = _body_object(body)
        if payload is None or not isinstance(payload.get("webhookId"), str) or payload["webhookId"] not in expected:
            raise _fail("wrong_webhook", "the delivery body names no webhookId of expected_webhook_ids", "hmac")
    return WebhookDeliveryVerification(
        valid=True, scheme="hmac", secret_index=secret_index, vaultody_signature_error=vaultody_signature_error
    )


__all__ = [
    "DEFAULT_TOLERANCE_SECONDS",
    "MAX_KEY_CERT_LIFETIME_SECONDS",
    "MODES",
    "SIGNATURE_HEADER",
    "VAULTODY_HEADERS",
    "WebhookDeliveryVerification",
    "WebhookSignatureError",
    "WebhookVerification",
    "verify_webhook_delivery",
    "verify_webhook_signature",
]
