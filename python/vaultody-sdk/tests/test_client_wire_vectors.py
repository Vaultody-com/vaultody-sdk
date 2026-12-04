"""The remaining vector sets through both clients:

- envelope-errors-v1.json: an answer → the result, or the typed error raised by _request();
- pagination-v1.json: _paginate() makes exactly the vector's requests and yields its items;
- path-encoding-v1.json: the request line each client sends;
- transport-errors-v1.json (Python rows): an httpx failure → TransportError.sent, and for a write the
  difference between "never sent" (resent) and "may have run" (RequestOutcomeUnknownError);
- webhook-v1.json: client.webhooks.verify, X-Signature;
- webhook-signing-v1.json: client.webhooks.verify, the Vaultody signature (X-Vaultody-*), against the client's roots.
"""

import base64
import hashlib
import hmac
import json
import logging

import httpx
import pytest

import vaultody_sdk
import vaultody_verify
from vaultody_sdk import PaginationError, ParameterError, RequestOutcomeUnknownError, TransportError, WebhookPayloadError, errors
from vaultody_sdk.webhooks import IncomingTransactionRevertedEvent, OutgoingTransactionEvent, UnknownWebhookEvent
from vaultody_verify import WebhookSignatureError

from conftest import make_client, run
from mock_gateway import FakeClock, envelope_page
from sdk_vectors import ids, load

ENVELOPE = load("envelope-errors-v1.json")
PAGINATION = load("pagination-v1.json")
PATHS = load("path-encoding-v1.json")
TRANSPORT = load("transport-errors-v1.json")
WEBHOOKS = load("webhook-v1.json")
WEBHOOK_SIGNING = load("webhook-signing-v1.json")


# Every answer here is unsigned: the clients have no response-signing roots (a release candidate before the API
# signs), so they accept it. A client with roots would refuse it as missing (test_client_response_vectors.py).
UNSIGNED = {"roots": None}


def transport(handler, log):
    def recorded(request):
        log.append(request)
        return handler(request)

    return httpx.MockTransport(recorded)


# -- envelope-errors-v1.json ------------------------------------------------------------------------

_META = {"apiVersion": "api_version", "requestId": "request_id", "context": "context", "replayed": "replayed"}


@pytest.mark.parametrize("vector", ENVELOPE["cases"], ids=ids(ENVELOPE["cases"]))
def test_envelope(kind, vector):
    log = []
    answer = lambda request: httpx.Response(vector["status"], headers=vector["headers"], content=vector["body"].encode("utf-8"))  # noqa: E731
    client = make_client(kind, None, transport=transport(answer, log), **UNSIGNED)
    expected = vector["expected"]

    async def scenario(api):
        if expected["kind"] == "error":
            with pytest.raises(errors.ApiError) as raised:
                await api.request("GET", "/answer")
            return raised.value
        return await api.request("GET", "/answer")

    result = run(kind, client, scenario)
    if expected["kind"] == "error":
        assert type(result).__name__ == expected["class"]
        assert isinstance(result, getattr(vaultody_sdk, expected["class"]))
        assert (result.status, result.code, result.message) == (vector["status"], expected["code"], expected["message"])
        assert (result.request_id, result.api_version, result.replayed, result.retryable) == (
            expected["requestId"], expected["apiVersion"], expected["replayed"], expected["retryable"]
        )
        if "details" in expected:
            assert result.details == expected["details"]
        return
    actual = {"kind": "item" if isinstance(result, vaultody_sdk.Item) else "page"}
    for camel, snake in _META.items():
        actual[camel] = getattr(result.meta, snake)
    if actual["kind"] == "page":
        actual.update(paging=result.paging, limit=result.limit, count=len(result.items))
        if result.paging == "cursor":
            actual.update(hasMore=result.has_more, startingAfter=result.starting_after)
        else:
            actual.update(offset=result.offset, total=result.total)
    assert actual == expected


# -- pagination-v1.json -----------------------------------------------------------------------------


def page_answers(vector, log):
    def handler(request):
        index = len(log) - 1
        assert index < len(vector["pages"]), "an extra request"
        page = vector["pages"][index]
        query = dict(httpx.QueryParams(request.url.query))
        expected = {key: str(value) for key, value in page["request"].items() if value is not None}
        assert query == expected
        data = dict(page["response"])
        return httpx.Response(200, json={"apiVersion": "2026-03-20", "requestId": "r", "data": data})

    return handler


@pytest.mark.parametrize("vector", PAGINATION["cases"], ids=ids(PAGINATION["cases"]))
def test_paginate(kind, vector):
    log = []
    client = make_client(kind, None, transport=transport(page_answers(vector, log), log), **UNSIGNED)
    field = vector["itemField"] if vector["paging"] == "offset" else vector["cursorField"]

    async def scenario(api):
        pages = api.client._paginate(
            "GET", "/things", cursor_field=vector["cursorField"], paging=vector["paging"],
            limit=vector["limit"], max_limit=vector["maxLimit"], max_items=vector.get("maxItems"),
        )
        items, error = [], None
        try:
            if api.is_async:
                async for item in pages:
                    items.append(item.get(field))
            else:
                for item in pages:
                    items.append(item.get(field))
        except PaginationError as raised:
            error = raised.code
        return items, pages.stop, error

    items, stop, error = run(kind, client, scenario)
    assert items == vector["expected"]["items"]
    assert len(log) == len(vector["pages"])
    if "error" in vector["expected"]:
        assert error == vector["expected"]["error"]
    else:
        assert (error, stop) == (None, vector["expected"]["stop"])


# -- path-encoding-v1.json --------------------------------------------------------------------------


@pytest.mark.parametrize("vector", PATHS["cases"], ids=ids(PATHS["cases"]))
def test_request_line(kind, vector):
    log = []
    client = make_client(kind, None, transport=transport(lambda request: httpx.Response(200, json=envelope_page([])), log), **UNSIGNED)
    query = [tuple(pair) for pair in vector["query"]]

    async def scenario(api):
        if "error" in vector["expected"]:
            with pytest.raises(ParameterError) as raised:
                await api.request("GET", vector["template"], path_params=vector["pathParams"], query=query)
            return raised.value.code
        await api.request("GET", vector["template"], path_params=vector["pathParams"], query=query)

    outcome = run(kind, client, scenario)
    if "error" in vector["expected"]:
        assert outcome == vector["expected"]["error"]
        assert log == []
    else:
        assert log[0].url.raw_path.decode("ascii") == vector["expected"]["target"]


# -- transport-errors-v1.json -----------------------------------------------------------------------


def failing(name):
    def handler(request):
        raise getattr(httpx, name.partition(".")[2])("TEST failure", request=request) if name != "httpx.TransportError" else httpx.TransportError("TEST failure")

    return handler


@pytest.mark.parametrize("vector", TRANSPORT["python"], ids=ids(TRANSPORT["python"]))
def test_transport_error_on_a_read(kind, vector):
    log = []
    client = make_client(kind, None, transport=transport(failing(vector["exception"]), log), **UNSIGNED)

    async def scenario(api):
        with pytest.raises(TransportError) as raised:
            await api.request("GET", "/answer")
        return raised.value

    error = run(kind, client, scenario)
    assert error.sent == vector["expected"]["sent"]
    assert type(error.__cause__).__name__ == vector["exception"].partition(".")[2]
    assert len(log) == 5, "a read is retried up to the attempt limit"


@pytest.mark.parametrize("vector", TRANSPORT["python"], ids=ids(TRANSPORT["python"]))
def test_transport_error_on_a_write(kind, vector):
    log = []
    client = make_client(kind, None, transport=transport(failing(vector["exception"]), log), **UNSIGNED)

    async def scenario(api):
        with pytest.raises((TransportError, RequestOutcomeUnknownError)) as raised:
            await api.request("POST", "/vaults/{vaultId}/transaction-requests/single-transfer", path_params={"vaultId": "v1"}, item={"amount": "1"})
        return raised.value

    error = run(kind, client, scenario)
    if vector["expected"]["sent"] is False:
        # Never sent, so it can't have run: the same signed request again, until the attempts run out.
        assert isinstance(error, TransportError) and error.sent is False
        assert len(log) == 5
        assert len({request.headers["x-api-nonce"] for request in log}) == 1
    else:
        # It may have run, and a legacy key's duplicate may not be refused: never sent again.
        assert isinstance(error, RequestOutcomeUnknownError)
        assert len(log) == 1
        assert error.nonce == log[0].headers["x-api-nonce"]


# -- webhook-v1.json --------------------------------------------------------------------------------


@pytest.mark.parametrize("vector", WEBHOOKS["cases"], ids=ids(WEBHOOKS["cases"]))
def test_webhook(kind, vector):
    client = make_client(kind, None, clock=FakeClock())
    body = base64.b64decode(vector["bodyBase64"])
    try:
        if vector["expected"]["valid"]:
            event = client.webhooks.verify(body, vector["headers"], vector["secrets"])
            assert event.secret_index == vector["expected"]["secretIndex"]
            assert (event.scheme, event.timestamp, event.vaultody_signature_error) == ("hmac", None, None)
            payload = json.loads(body)
            assert isinstance(event, OutgoingTransactionEvent) and event.known
            assert event.event == payload["data"]["event"]
            assert dict(event.item) == payload["data"]["item"]
            assert (event.vault_id, event.webhook_id, event.idempotency_key) == (payload["walletId"], payload["webhookId"], payload["idempotencyKey"])
        else:
            with pytest.raises(WebhookSignatureError) as raised:
                client.webhooks.verify(body, vector["headers"], vector["secrets"])
            assert (raised.value.reason, raised.value.scheme) == (vector["expected"]["reason"], "hmac")
    finally:
        run(kind, client, lambda api: _noop())


# -- webhook-signing-v1.json ------------------------------------------------------------------------

_SIGNING_ROOTS = WEBHOOK_SIGNING["keys"]["roots"]


@pytest.mark.parametrize("vector", WEBHOOK_SIGNING["cases"], ids=ids(WEBHOOK_SIGNING["cases"]))
def test_webhook_signing(kind, vector):
    verify = vector["verify"]
    # The client's roots: the pinned test roots of the case, as a test environment configures them.
    roots = [base64.b64decode(_SIGNING_ROOTS[name]["publicKeySpkiDerBase64"]) for name in verify["pinnedRoots"]]
    client = make_client(kind, None, clock=FakeClock(), roots=roots)
    body = base64.b64decode(verify["bodyBase64"])
    # Mode "vaultody" needs the receiver's webhook ids: a case that names none is received by the webhook it was
    # signed for. The default, "either", takes the case's own.
    either = {"now": verify["now"], "expected_webhook_ids": verify.get("expectedWebhookIds")}
    vaultody = dict(either, mode="vaultody", expected_webhook_ids=verify.get("expectedWebhookIds") or [vector["signed"]["webhookId"]])
    without_hmac = {name: value for name, value in verify["headers"].items() if name.lower() != "x-signature"}
    try:
        if vector["expected"]["valid"]:
            event = client.webhooks.verify(body, verify["headers"], **vaultody)
            expected = vector["expected"]["result"]
            assert (event.scheme, event.timestamp, event.secret_index) == ("vaultody", expected["timestamp"], None)
            assert (event.webhook_id, event.idempotency_key) == (expected["webhookId"], expected["idempotencyKey"])
            assert event.event == json.loads(body)["data"]["event"]
            # With a secret (the default, "either") X-Signature must verify as well.
            signed = dict(without_hmac, **{"X-Signature": hmac.new(b"TEST-secret", body, hashlib.sha256).hexdigest()})
            both = client.webhooks.verify(body, signed, "TEST-secret", **either)
            assert (both.scheme, both.timestamp, both.secret_index, both.webhook_id) == ("vaultody", expected["timestamp"], 0, expected["webhookId"])
            with pytest.raises(WebhookSignatureError) as raised:
                client.webhooks.verify(body, without_hmac, "TEST-secret", **either)
            assert (raised.value.reason, raised.value.scheme) == ("missing", "hmac")
        else:
            for secrets, options in ((None, vaultody), ("TEST-secret", either)):
                with pytest.raises(WebhookSignatureError) as raised:
                    client.webhooks.verify(body, verify["headers"], secrets, **options)
                assert raised.value.reason == vector["expected"]["reason"]
            assert raised.value.scheme == ("hmac" if vector["name"] == "missing_all" else "vaultody")
    finally:
        run(kind, client, lambda api: _noop())


def test_webhook_signing_roots_and_modes():
    vector = next(case for case in WEBHOOK_SIGNING["cases"] if case["name"] == "replay_after_30_minutes")
    body = base64.b64decode(vector["verify"]["bodyBase64"])
    headers = vector["verify"]["headers"]
    now = vector["verify"]["now"]
    current = [base64.b64decode(_SIGNING_ROOTS["current"]["publicKeySpkiDerBase64"])]
    mine = {"mode": "vaultody", "expected_webhook_ids": vector["signed"]["webhookId"], "now": now}
    # The module function checks against the embedded production root, which never signed a test delivery.
    with pytest.raises(WebhookSignatureError) as raised:
        vaultody_sdk.webhooks.verify(body, headers, tolerance_seconds=1800, **mine)
    assert (raised.value.reason, raised.value.scheme) == ("unknown_root", "vaultody")
    with pytest.raises(WebhookSignatureError) as raised:
        vaultody_sdk.webhooks.verify(body, headers, roots=current, **mine)
    assert raised.value.reason == "stale"
    assert vaultody_sdk.webhooks.verify(body, headers, roots=current, tolerance_seconds=1800, **mine).scheme == "vaultody"
    # "hmac" ignores the X-Vaultody-* headers; without a secret it is a setup error
    hmac_headers = dict(headers, **{"X-Signature": hmac.new(b"TEST-secret", body, hashlib.sha256).hexdigest()})
    assert vaultody_sdk.webhooks.verify(body, hmac_headers, "TEST-secret", mode="hmac").scheme == "hmac"
    with pytest.raises(vaultody_verify.ConfigurationError):
        vaultody_sdk.webhooks.verify(body, headers, mode="hmac")


def test_webhook_signing_either_falls_back_to_x_signature(kind, caplog):
    vector = next(case for case in WEBHOOK_SIGNING["cases"] if case["name"] == "stale_too_old")
    verify = vector["verify"]
    roots = [base64.b64decode(_SIGNING_ROOTS[name]["publicKeySpkiDerBase64"]) for name in verify["pinnedRoots"]]
    client = make_client(kind, None, clock=FakeClock(), roots=roots)
    body = base64.b64decode(verify["bodyBase64"])
    signed = dict(verify["headers"], **{"X-Signature": hmac.new(b"TEST-secret", body, hashlib.sha256).hexdigest()})
    try:
        with caplog.at_level(logging.WARNING, logger="vaultody_sdk"):
            event = client.webhooks.verify(body, signed, ["other", "TEST-secret"], now=verify["now"])
        assert (event.scheme, event.secret_index, event.timestamp) == ("hmac", 1, None)
        failure = event.vaultody_signature_error
        assert isinstance(failure, vaultody_sdk.WebhookSignatureError) and (failure.reason, failure.scheme) == ("stale", "vaultody")
        warnings = [record.getMessage() for record in caplog.records if record.name == "vaultody_sdk"]
        assert len(warnings) == 1
        assert warnings[0].startswith(
            "Vaultody webhook delivery {}/{} accepted by X-Signature: its Vaultody signature failed (stale: ".format(event.webhook_id, event.idempotency_key)
        )
        caplog.clear()
        # X-Signature wrong too: the Vaultody reason. Mode "vaultody", with or without a secret: no fallback.
        mine = vector["signed"]["webhookId"]
        for secrets, mode, expected in (("another secret", None, None), (None, "vaultody", mine), ("TEST-secret", "vaultody", mine)):
            with pytest.raises(WebhookSignatureError) as raised:
                client.webhooks.verify(body, signed, secrets, mode=mode, expected_webhook_ids=expected, now=verify["now"])
            assert (raised.value.reason, raised.value.scheme) == ("stale", "vaultody")
        assert not [record for record in caplog.records if record.name == "vaultody_sdk"]
    finally:
        run(kind, client, lambda api: _noop())


def test_webhook_signing_client_without_roots(kind):
    # A client whose roots option holds no key has no root to check a signed delivery with: a setup error.
    vector = next(case for case in WEBHOOK_SIGNING["cases"] if case["name"] == "valid_current_root")
    client = make_client(kind, None, clock=FakeClock(), roots=[])
    try:
        with pytest.raises(vaultody_verify.ConfigurationError, match="root"):
            client.webhooks.verify(
                base64.b64decode(vector["verify"]["bodyBase64"]), vector["verify"]["headers"], mode="vaultody",
                expected_webhook_ids=vector["signed"]["webhookId"], now=vector["verify"]["now"],
            )
    finally:
        run(kind, client, lambda api: _noop())


def test_webhook_signing_cross_customer_replay(kind):
    # Customer A receives a genuine signed delivery for its own webhook and sends the same bytes and headers, its own
    # X-Signature included, to customer B's endpoint. The Vaultody signature names no receiver, so it verifies.
    vector = next(case for case in WEBHOOK_SIGNING["cases"] if case["name"] == "valid_current_root")
    verify = vector["verify"]
    roots = [base64.b64decode(_SIGNING_ROOTS[name]["publicKeySpkiDerBase64"]) for name in verify["pinnedRoots"]]
    client = make_client(kind, None, clock=FakeClock(), roots=roots)
    body = base64.b64decode(verify["bodyBase64"])
    replayed = dict(verify["headers"], **{"X-Signature": hmac.new(b"secret of customer A", body, hashlib.sha256).hexdigest()})
    now = verify["now"]
    try:
        # The default mode: X-Signature does not verify with B's secret.
        with pytest.raises(WebhookSignatureError) as raised:
            client.webhooks.verify(body, replayed, "secret of customer B", now=now)
        assert (raised.value.reason, raised.value.scheme) == ("mismatch", "hmac")
        # A's own receiver still takes it.
        assert client.webhooks.verify(body, replayed, "secret of customer A", now=now).scheme == "vaultody"
        # Mode "vaultody": its webhook id is not one of B's.
        with pytest.raises(WebhookSignatureError) as raised:
            client.webhooks.verify(body, replayed, mode="vaultody", expected_webhook_ids=["webhook of customer B"], now=now)
        assert (raised.value.reason, raised.value.scheme) == ("wrong_webhook", "vaultody")
        # Without what ties a delivery to its receiver, neither mode can be called: no secret in the default mode (as
        # before the Vaultody signature), no webhook ids in mode "vaultody", with or without a secret.
        for secrets, options in (
            (None, {}),
            (None, {"expected_webhook_ids": "webhook of customer B"}),
            (None, {"mode": "vaultody"}),
            (None, {"mode": "vaultody", "expected_webhook_ids": []}),
            ("secret of customer B", {"mode": "vaultody"}),
        ):
            with pytest.raises(vaultody_verify.ConfigurationError):
                client.webhooks.verify(body, replayed, secrets, now=now, **options)
        with pytest.raises(vaultody_verify.ConfigurationError):
            vaultody_sdk.webhooks.verify(body, replayed)
    finally:
        run(kind, client, lambda api: _noop())


async def _noop():
    return None


def _signed(payload, secret="TEST-secret"):
    body = json.dumps(payload).encode("utf-8")
    return body, {"X-Signature": hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()}


def test_webhook_event_types():
    body, headers = _signed({"walletId": "w", "data": {"event": "INCOMING_TX_REVERTED", "item": {"inclusion": {"blockHeight": 7}}}})
    # Without a secret it is a setup error, as before the Vaultody signature; mode "vaultody" refuses X-Signature alone.
    with pytest.raises(vaultody_verify.ConfigurationError):
        vaultody_sdk.webhooks.verify(body, headers)
    with pytest.raises(WebhookSignatureError) as raised:
        vaultody_sdk.webhooks.verify(body, headers, mode="vaultody", expected_webhook_ids="h")
    assert (raised.value.reason, raised.value.scheme) == ("missing", "vaultody")
    event = vaultody_sdk.webhooks.verify(body, headers, ["other", "TEST-secret"])
    assert isinstance(event, IncomingTransactionRevertedEvent) and event.inclusion == {"blockHeight": 7} and event.secret_index == 1
    body, headers = _signed({"data": {"event": "SOMETHING_NEW", "item": {"x": 1}}})
    event = vaultody_sdk.webhooks.verify(body, headers, "TEST-secret")
    assert isinstance(event, UnknownWebhookEvent) and not event.known and event.item["x"] == 1


def test_webhook_payload_checked_only_after_the_signature():
    body, headers = _signed({"data": {}})
    with pytest.raises(WebhookPayloadError):
        vaultody_sdk.webhooks.verify(body, headers, "TEST-secret")
    with pytest.raises(WebhookSignatureError):
        vaultody_sdk.webhooks.verify(b"not json", headers, "TEST-secret")
    with pytest.raises(TypeError):
        vaultody_sdk.webhooks.verify(json.loads(body), headers, "TEST-secret")
