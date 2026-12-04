"""test-vectors/webhook-signing-v1.json: the Vaultody signature on webhook deliveries (X-Vaultody-*).

Every case must come out exactly as Vaultody's signer says: same verdict, same reason, and for a valid one the same
ids.
"""

import base64
import hashlib
import hmac
import json
import pickle

import pytest
from cryptography.hazmat.primitives import serialization

from vaultody_verify import ConfigurationError, WebhookDeliveryVerification, WebhookSignatureError, verify_webhook_delivery
from vaultody_verify.response import MAX_CERT_LIFETIME_SECONDS
from vaultody_verify.webhook import DEFAULT_TOLERANCE_SECONDS, MAX_KEY_CERT_LIFETIME_SECONDS, VAULTODY_HEADERS

from vaultody_vectors import VECTORS as RESPONSE_VECTORS
from vaultody_vectors import load

VECTORS = load("webhook-signing-v1.json")
CASES = VECTORS["cases"]
SECRET = "TEST-ONLY webhook signing secret A"


class _CaseInsensitive(dict):
    """A stand-in for a framework's header map (requests, Werkzeug): another Mapping type."""


def _root_der(name):
    return base64.b64decode(VECTORS["keys"]["roots"][name]["publicKeySpkiDerBase64"])


def _root_pem(name):
    key = serialization.load_der_public_key(_root_der(name))
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


def _case(name):
    return next(vector for vector in CASES if vector["name"] == name)


def _body(vector):
    return base64.b64decode(vector["verify"]["bodyBase64"])


def _options(vector, **extra):
    options = {
        "mode": "vaultody",
        "roots": [_root_pem(name) for name in vector["verify"]["pinnedRoots"]],
        "now": vector["verify"]["now"],
        "tolerance_seconds": VECTORS["verifier"]["toleranceSeconds"],
        "expected_webhook_ids": vector["verify"].get("expectedWebhookIds"),
    }
    options.update(extra)
    # Mode "vaultody" needs the receiver's webhook ids: a case that names none is received by the webhook it was
    # signed for.
    if options["mode"] == "vaultody" and options["expected_webhook_ids"] is None and "expected_webhook_ids" not in extra:
        options["expected_webhook_ids"] = [vector["signed"]["webhookId"]]
    return options


def _verdict(run):
    """A verification in the vectors' own shape. Only a WebhookSignatureError counts as a verdict."""
    try:
        result = run()
    except WebhookSignatureError as error:
        return {"valid": False, "reason": error.reason}
    return {
        "valid": True,
        "result": {
            "webhookId": result.webhook_id,
            "idempotencyKey": result.idempotency_key,
            "timestamp": result.timestamp,
            "rootId": result.root_id,
            "webhookKeyId": result.webhook_key_id,
            "podKeyId": result.pod_key_id,
        },
    }


def _hmac(body):
    return hmac.new(SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()


def test_format_and_limits():
    assert VECTORS["format"] == "vaultody signed webhook deliveries, wire format v1"
    assert VECTORS["verifier"]["toleranceSeconds"] == DEFAULT_TOLERANCE_SECONDS
    assert VECTORS["verifier"]["maxKeyCertificateLifetimeSeconds"] == MAX_KEY_CERT_LIFETIME_SECONDS
    assert VECTORS["verifier"]["maxPodCertificateLifetimeSeconds"] == MAX_CERT_LIFETIME_SECONDS
    categories = {vector["category"] for vector in CASES}
    assert {"valid", "tampered", "ids", "time", "chain", "certificate_form", "header"} <= categories


def test_same_test_roots_as_the_response_vectors():
    # One chain of trust: the roots that sign response certificates certify the webhook key.
    for name, root in VECTORS["keys"]["roots"].items():
        assert root["publicKeySpkiDerBase64"] == RESPONSE_VECTORS["keys"]["roots"][name]["publicKeySpkiDerBase64"]
        assert root["rootId"] == RESPONSE_VECTORS["keys"]["roots"][name]["rootId"]


@pytest.mark.parametrize("vector", CASES, ids=[vector["name"] for vector in CASES])
def test_vector(vector):
    body = _body(vector)
    headers = vector["verify"]["headers"]
    assert _verdict(lambda: verify_webhook_delivery(body, headers, **_options(vector))) == vector["expected"]
    # Another Mapping type, a str body and DER roots give the same verdict.
    der_roots = [_root_der(name) for name in vector["verify"]["pinnedRoots"]]
    again = lambda: verify_webhook_delivery(body.decode("utf-8"), _CaseInsensitive(headers), **_options(vector, roots=der_roots))  # noqa: E731
    assert _verdict(again) == vector["expected"]
    # Mode "either" requires X-Signature with the receiver's secret as well.
    options = _options(vector, mode="either", secrets=SECRET)
    without_hmac = {name: value for name, value in headers.items() if name.lower() != "x-signature"}
    if vector["expected"]["valid"]:
        # Both signatures verify: the same verdict, and the secret that matched.
        both = lambda: verify_webhook_delivery(body, dict(without_hmac, **{"X-Signature": _hmac(body)}), **options)  # noqa: E731
        assert _verdict(both) == vector["expected"]
        assert (both().scheme, both().secret_index) == ("vaultody", 0)
        # A genuine Vaultody signature alone is not enough (valid_with_other_headers carries an X-Signature of its own,
        # made with another secret).
        with pytest.raises(WebhookSignatureError) as raised:
            verify_webhook_delivery(body, without_hmac, **options)
        assert (raised.value.reason, raised.value.scheme) == ("missing", "hmac")
    else:
        # Without X-Signature the Vaultody failure is raised: only the delivery with none of its headers is judged by
        # X-Signature, which it lacks too.
        with pytest.raises(WebhookSignatureError) as raised:
            verify_webhook_delivery(body, headers, **options)
        scheme = "hmac" if vector["name"] == "missing_all" else "vaultody"
        assert (raised.value.reason, raised.value.scheme) == (vector["expected"]["reason"], scheme)


VALID = _case("valid_current_root")


def test_valid_result_names_the_chain():
    result = verify_webhook_delivery(_body(VALID), VALID["verify"]["headers"], **_options(VALID))
    expected = VALID["expected"]["result"]
    assert result == WebhookDeliveryVerification(
        valid=True, scheme="vaultody", secret_index=None, webhook_id=expected["webhookId"],
        idempotency_key=expected["idempotencyKey"], timestamp=expected["timestamp"], root_id=expected["rootId"],
        webhook_key_id=expected["webhookKeyId"], pod_key_id=expected["podKeyId"],
    )


def test_tolerance_is_an_option():
    replay = _case("replay_after_30_minutes")
    assert _verdict(lambda: verify_webhook_delivery(_body(replay), replay["verify"]["headers"], **_options(replay)))["reason"] == "stale"
    result = verify_webhook_delivery(_body(replay), replay["verify"]["headers"], **_options(replay, tolerance_seconds=1800))
    assert result.scheme == "vaultody"


def _signed(body, webhook_id=VALID["signed"]["webhookId"], idempotency_key=VALID["signed"]["idempotencyKey"]):
    """The headers Vaultody would send for this body: pod key 1 under the certificates of valid_current_root."""
    pod_key = serialization.load_pem_private_key(
        VECTORS["keys"]["podKeys"][VALID["signed"]["signingPod"]]["privateKeyPkcs8Pem"].encode("ascii"), password=None
    )
    ts = str(VALID["signed"]["ts"])
    message = "\n".join(("vaultody-webhook-v1", ts, webhook_id, idempotency_key, hashlib.sha256(body).hexdigest()))
    return {
        "X-Vaultody-Signature-Version": "1",
        "X-Vaultody-Timestamp": ts,
        "X-Vaultody-Signature": base64.b64encode(pod_key.sign(message.encode("ascii"))).decode("ascii"),
        "X-Vaultody-Cert": VALID["verify"]["headers"]["X-Vaultody-Cert"],
        "X-Vaultody-Webhook-Id": webhook_id,
        "X-Vaultody-Idempotency-Key": idempotency_key,
    }


def test_body_must_be_utf8_json_object_even_when_signed():
    payload = json.dumps({"webhookId": VALID["signed"]["webhookId"], "idempotencyKey": VALID["signed"]["idempotencyKey"]}).encode("utf-8")
    assert verify_webhook_delivery(payload, _signed(payload), **_options(VALID)).scheme == "vaultody"
    for body in (b"\xef\xbb\xbf" + payload, payload[:-1] + b"\xff}", b"[]", payload[:-1] + b',"x":NaN}'):
        assert _verdict(lambda: verify_webhook_delivery(body, _signed(body), **_options(VALID))) == {"valid": False, "reason": "invalid"}


@pytest.mark.parametrize("name", ["stale_too_old", "pod_cert_expired", "unknown_root", "version_2", "tampered_signature"])
def test_either_falls_back_to_a_valid_x_signature_and_says_why(name):
    vector = _case(name)
    body = _body(vector)
    headers = dict(vector["verify"]["headers"], **{"X-Signature": _hmac(body)})
    result = verify_webhook_delivery(body, headers, **_options(vector, mode="either", secrets=["other secret", SECRET]))
    assert (result.scheme, result.secret_index, result.timestamp) == ("hmac", 1, None)
    failure = result.vaultody_signature_error
    assert isinstance(failure, WebhookSignatureError)
    assert (failure.reason, failure.scheme) == (vector["expected"]["reason"], "vaultody") and failure.detail


def test_either_reports_the_vaultody_failure_when_x_signature_fails_too():
    stale = _case("stale_too_old")
    body = _body(stale)
    options = _options(stale, mode="either", secrets=SECRET)
    for extra in ({}, {"X-Signature": _hmac(body + b" ")}, {"X-Signature": "x"}):
        with pytest.raises(WebhookSignatureError) as raised:
            verify_webhook_delivery(body, dict(stale["verify"]["headers"], **extra), **options)
        assert (raised.value.reason, raised.value.scheme) == ("stale", "vaultody")
    # expected_webhook_ids holds for X-Signature too, so a delivery for another webhook stays refused.
    wrong = _case("wrong_webhook")
    headers = dict(wrong["verify"]["headers"], **{"X-Signature": _hmac(_body(wrong))})
    with pytest.raises(WebhookSignatureError) as raised:
        verify_webhook_delivery(_body(wrong), headers, **_options(wrong, mode="either", secrets=SECRET))
    assert (raised.value.reason, raised.value.scheme) == ("wrong_webhook", "vaultody")
    # One header left over is enough to be judged by the Vaultody signature first.
    result = verify_webhook_delivery(body, {"X-Signature": _hmac(body), "X-Vaultody-Webhook-Id": "x"}, secrets=SECRET)
    assert result.vaultody_signature_error.reason == "missing"


def test_vaultody_mode_stays_strict():
    stale = _case("stale_too_old")
    body = _body(stale)
    headers = dict(stale["verify"]["headers"], **{"X-Signature": _hmac(body)})
    for extra in ({"secrets": SECRET}, {"mode": "vaultody"}):
        with pytest.raises(WebhookSignatureError) as raised:
            verify_webhook_delivery(body, headers, **_options(stale, **extra))
        assert (raised.value.reason, raised.value.scheme) == ("stale", "vaultody")


def test_either_without_vaultody_headers_is_x_signature_and_needs_no_root():
    body = _body(VALID)
    headers = {"Content-Type": "application/json", "X-Signature": _hmac(body), "X-Vaultody-Cert": ""}
    options = {"mode": "either", "secrets": ["other secret", SECRET], "roots": {"current": "", "next": ""}}
    assert verify_webhook_delivery(body, headers, **options) == WebhookDeliveryVerification(valid=True, scheme="hmac", secret_index=1)
    with pytest.raises(WebhookSignatureError) as raised:
        verify_webhook_delivery(body + b" ", headers, **options)
    assert (raised.value.reason, raised.value.scheme) == ("mismatch", "hmac")
    with pytest.raises(WebhookSignatureError) as raised:
        verify_webhook_delivery(body, {}, **options)
    assert (raised.value.reason, raised.value.scheme) == ("missing", "hmac")
    # The default with secrets is "either"
    assert verify_webhook_delivery(body, headers, secrets=SECRET).scheme == "hmac"


def test_vaultody_mode_refuses_a_delivery_with_x_signature_only():
    body = _body(VALID)
    expected = {"expected_webhook_ids": VALID["signed"]["webhookId"]}
    for options in ({"mode": "vaultody", **expected}, {"mode": "vaultody", "secrets": SECRET, **expected}):
        with pytest.raises(WebhookSignatureError) as raised:
            verify_webhook_delivery(body, {"X-Signature": _hmac(body)}, **options)
        assert (raised.value.reason, raised.value.scheme) == ("missing", "vaultody")


# Customer A receives a genuine signed delivery for its own webhook and sends the same bytes and headers, its own
# X-Signature included, to customer B's endpoint. The Vaultody signature names no receiver, so it verifies.
_REPLAYED = dict(
    VALID["verify"]["headers"],
    **{"X-Signature": hmac.new(b"secret of customer A", _body(VALID), hashlib.sha256).hexdigest()},
)
_AT_B = {"roots": [_root_pem(name) for name in VALID["verify"]["pinnedRoots"]], "now": VALID["verify"]["now"]}


def test_cross_customer_replay_has_a_genuine_vaultody_signature():
    result = verify_webhook_delivery(
        _body(VALID), _REPLAYED, mode="vaultody", expected_webhook_ids=VALID["signed"]["webhookId"], **_AT_B
    )
    assert result.scheme == "vaultody"


@pytest.mark.parametrize("options", [{"secrets": "secret of customer B"}, {"mode": "either", "secrets": ["secret of customer B", "old secret of B"]}])
def test_cross_customer_replay_is_refused_by_the_default_mode(options):
    with pytest.raises(WebhookSignatureError) as raised:
        verify_webhook_delivery(_body(VALID), _REPLAYED, **options, **_AT_B)
    assert (raised.value.reason, raised.value.scheme) == ("mismatch", "hmac")
    # Without A's X-Signature, it is missing.
    with pytest.raises(WebhookSignatureError) as raised:
        verify_webhook_delivery(_body(VALID), VALID["verify"]["headers"], **options, **_AT_B)
    assert (raised.value.reason, raised.value.scheme) == ("missing", "hmac")


@pytest.mark.parametrize("expected", ["webhook of customer B", ["webhook of customer B", "another webhook of B"]])
def test_cross_customer_replay_is_refused_by_vaultody_mode(expected):
    with pytest.raises(WebhookSignatureError) as raised:
        verify_webhook_delivery(_body(VALID), _REPLAYED, mode="vaultody", expected_webhook_ids=expected, **_AT_B)
    assert (raised.value.reason, raised.value.scheme) == ("wrong_webhook", "vaultody")


@pytest.mark.parametrize(
    "options",
    [
        # No secret: the default mode needs one, as webhooks were checked before the Vaultody signature.
        {},
        {"mode": "either"},
        {"expected_webhook_ids": "webhook of customer B"},
        # Mode "vaultody" without the receiver's webhook ids, with or without a secret.
        *({"mode": "vaultody", "expected_webhook_ids": ids, **secrets}
          for ids in (None, [], (), "", [""], [None])
          for secrets in ({}, {"secrets": "secret of customer B"})),
    ],
)
def test_cross_customer_replay_needs_what_ties_a_delivery_to_its_receiver(options):
    with pytest.raises(ConfigurationError):
        verify_webhook_delivery(_body(VALID), _REPLAYED, **options, **_AT_B)


def test_hmac_mode_ignores_the_vaultody_headers():
    stale = _case("stale_too_old")
    body = _body(stale)
    headers = dict(stale["verify"]["headers"], **{"X-Signature": _hmac(body)})
    assert verify_webhook_delivery(body, headers, mode="hmac", secrets=SECRET).secret_index == 0


def test_expected_webhook_ids_apply_to_x_signature_too():
    body = _body(VALID)
    headers = {"X-Signature": _hmac(body)}
    assert verify_webhook_delivery(body, headers, secrets=SECRET, expected_webhook_ids=VALID["signed"]["webhookId"]).scheme == "hmac"
    with pytest.raises(WebhookSignatureError) as raised:
        verify_webhook_delivery(body, headers, secrets=SECRET, expected_webhook_ids=["another"])
    assert (raised.value.reason, raised.value.scheme) == ("wrong_webhook", "hmac")


def test_a_signed_delivery_without_roots_is_a_setup_error():
    with pytest.raises(ConfigurationError):
        verify_webhook_delivery(_body(VALID), VALID["verify"]["headers"], **_options(VALID, roots={"current": "", "next": ""}))
    with pytest.raises(ConfigurationError):
        verify_webhook_delivery(_body(VALID), VALID["verify"]["headers"], **_options(VALID, roots=["not a key"]))


@pytest.mark.parametrize(
    "options, error",
    [
        ({"mode": "strict"}, ValueError),
        ({"secrets": SECRET, "tolerance_seconds": -1}, ValueError),
        ({"secrets": SECRET, "tolerance_seconds": "300"}, TypeError),
        ({"secrets": SECRET, "now": 1794201002000}, ValueError),
        ({"secrets": SECRET, "expected_webhook_ids": []}, ConfigurationError),
        ({"mode": "either"}, ConfigurationError),
        ({"mode": "hmac"}, ConfigurationError),
        ({"mode": "vaultody", "secrets": [""]}, ConfigurationError),
    ],
)
def test_refuses_wrong_options(options, error):
    with pytest.raises(error):
        verify_webhook_delivery(_body(VALID), VALID["verify"]["headers"], **options)


def test_refuses_a_parsed_body_and_missing_headers():
    with pytest.raises(TypeError):
        verify_webhook_delivery(json.loads(_body(VALID)), VALID["verify"]["headers"], **_options(VALID))
    with pytest.raises(TypeError):
        verify_webhook_delivery(_body(VALID), None, **_options(VALID))


def test_names_the_six_headers_it_reads():
    assert sorted(VAULTODY_HEADERS) == sorted(name.lower() for name in VALID["signed"]["headers"])


def test_error_survives_pickling():
    error = pickle.loads(pickle.dumps(WebhookSignatureError("stale", "vaultody", "signed long ago")))
    assert (error.reason, error.scheme, str(error)) == ("stale", "vaultody", "stale: signed long ago")
