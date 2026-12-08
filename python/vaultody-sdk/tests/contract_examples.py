"""The published OpenAPI document (contract/openapi.json) and the pending docs files, read for the tests.

The method tests call every operation with the docs' own examples and answer with the docs' own answers,
so what the SDK sends and returns is compared with the document, not with the SDK's own table.
"""

import copy
import json
import re
from urllib.parse import quote

from sdk_vectors import ROOT

CONTRACT = json.loads((ROOT / "contract" / "openapi.json").read_text(encoding="utf-8"))
PENDING = (ROOT / "contract" / "pending" / "api-keys" / "list-api-key-signing-keys.yaml").read_text(encoding="utf-8")
#: operationId → the text of its docs file, for every file in contract/pending/.
PENDING_DOCS = {
    re.search(r"^operationId: (\w+)$", text, re.MULTILINE).group(1): text
    for text in (path.read_text(encoding="utf-8") for path in sorted((ROOT / "contract" / "pending").glob("*/*.yaml")))
}
_SHARED_PARAMS = CONTRACT["components"]["parameters"]
_NOT_PARAMS = ("x-api-version", "context")


def _resolve(param):
    return _SHARED_PARAMS[param["$ref"].rsplit("/", 1)[1]] if "$ref" in param else param


def documented():
    """operationId → ``{"method", "path", "op"}`` for every operation of the document."""
    found = {}
    for path, item in CONTRACT["paths"].items():
        for method in ("get", "post", "put", "patch", "delete"):
            if method in item:
                found[item[method]["operationId"]] = {"method": method.upper(), "path": path, "op": item[method]}
    return found


DOCUMENTED = documented()


def params_of(operation_id):
    """The path and query parameters of an operation: ``[{"name", "in", "required", "schema"}]``."""
    entry = DOCUMENTED[operation_id]["op"]
    return [
        param for param in map(_resolve, entry.get("parameters", []))
        if param["in"] in ("path", "query") and param["name"] not in _NOT_PARAMS
    ]


def body_item_schema(operation_id):
    body = DOCUMENTED[operation_id]["op"].get("requestBody")
    if body is None:
        return None
    return body["content"]["application/json"]["schema"]["properties"]["data"]["properties"]["item"]


def request_example(operation_id):
    body = DOCUMENTED[operation_id]["op"].get("requestBody")
    return None if body is None else copy.deepcopy(body["content"]["application/json"]["example"])


def success(operation_id):
    """``(status, documented answer)`` of the operation's success."""
    responses = DOCUMENTED[operation_id]["op"]["responses"]
    status = next(code for code in responses if code.startswith("2"))
    content = responses[status]["content"]["application/json"]
    return int(status), copy.deepcopy(content["examples"]["success"]["value"])


def response_item_schema(operation_id):
    """The schema of ``data.item``, or of one of ``data.items``; and which of the two."""
    responses = DOCUMENTED[operation_id]["op"]["responses"]
    status = next(code for code in responses if code.startswith("2"))
    data = responses[status]["content"]["application/json"]["schema"]["properties"]["data"]["properties"]
    if "items" in data:
        return "items", data["items"]["items"]
    return "item", data["item"]


# Codes the client answers to by retrying on purpose; the error tests want a plain answer.
_RETRIED_CODES = ("address_derivation_conflict", "vault_accounts_creation_failed", "duplicate_api_request", "duplicate_api_request_in_progress")


def documented_error(operation_id):
    """``(status, documented error answer)``: the first documented 404, 400, 422, 409 or 403."""
    responses = DOCUMENTED[operation_id]["op"]["responses"]
    for status in ("404", "400", "422", "409", "403"):
        examples = responses.get(status, {}).get("content", {}).get("application/json", {}).get("examples", {})
        for example in examples.values():
            if example["value"].get("error", {}).get("code") not in _RETRIED_CODES:
                return int(status), copy.deepcopy(example["value"])
    raise LookupError(operation_id)


def example_call(operation_id):
    """The documented call of an operation.

    :returns: ``(params, path, query, body)``: the flat keyword arguments (every path and query parameter
        with its documented example, and the documented request item), the path they must produce, the
        query as a dict, and the documented request body (None for GET)
    """
    entry = DOCUMENTED[operation_id]
    params, query = {}, {}
    path = entry["path"]
    for param in params_of(operation_id):
        value = param["schema"]["example"]
        params[param["name"]] = value
        if param["in"] == "path":
            path = path.replace("{" + param["name"] + "}", quote(str(value), safe=""))
        else:
            query[param["name"]] = str(value).lower() if isinstance(value, bool) else str(value)
    body = request_example(operation_id)
    if body is not None:
        params.update(body["data"]["item"])
    return params, path, query, body


def pending_fields(text=PENDING):
    """The response fields of the pending listApiKeySigningKeys: name → "string" or "integer"."""
    fields = {}
    in_fields = False
    for line in text.splitlines():
        if line.startswith("fields:"):
            in_fields = True
            continue
        if in_fields and not line.startswith(" "):
            break
        match = re.match(r'\s+"(\w+)": \{.*example: (.+) \}$', line)
        if in_fields and match:
            fields[match.group(1)] = "string" if match.group(2).startswith('"') else "integer"
    return fields


# -- the pending webhook operations ----------------------------------------------------------------------

# A pending docs file has no parameter schema: the header comment of each names the request's fields, quoted here
# as scripts/coverage.mjs quotes it (PENDING_PARAMS); pending_request() checks the quote is still in the file.
# ``(name, in, required)``.
_PENDING_REQUESTS = {
    "createWebhook": (
        "# Request: body data.item: url, events, vaultIds (required), description (optional). Success: 201.",
        [("description", "body", False), ("events", "body", True), ("url", "body", True), ("vaultIds", "body", True)],
    ),
    "listWebhooks": (
        "# Request: query limit, startingAfter (both optional)",
        [("limit", "query", False), ("startingAfter", "query", False)],
    ),
    "getWebhookDetails": ("# Request: path webhookId (required).", [("webhookId", "path", True)]),
    "deleteWebhook": ("# Request: path webhookId (required), no body. Success: 200.", [("webhookId", "path", True)]),
}
WEBHOOK_OPERATIONS = tuple(sorted(_PENDING_REQUESTS))


def pending_operation(operation_id):
    """``{"method", "path", "group"}`` of a pending operation, from its docs file."""
    text = PENDING_DOCS[operation_id]
    method, path = re.search(r'^operation: "(\w+) (\S+)"$', text, re.MULTILINE).groups()
    return {"method": method, "path": path, "group": re.search(r"^group: (\S+)$", text, re.MULTILINE).group(1)}


def pending_request(operation_id):
    """``[(name, in, required)]`` of a pending webhook operation's request, sorted."""
    quote, params = _PENDING_REQUESTS[operation_id]
    assert quote in PENDING_DOCS[operation_id], "the header comment of {}'s docs file changed".format(operation_id)
    return sorted(params)


def pending_examples(operation_id):
    """The documented fields of a pending operation, request and response alike: name → its example."""
    examples = {}
    in_fields = False
    for line in PENDING_DOCS[operation_id].splitlines():
        if line.startswith("fields:"):
            in_fields = True
            continue
        if in_fields and not line.startswith(" "):
            break
        match = re.match(r'\s+"(\w+)": \{.*example: (.+) \}$', line)
        if in_fields and match:
            examples[match.group(1)] = json.loads(match.group(2))
    return examples


def pending_response_fields(operation_id):
    """The fields of a pending operation's answer item: its documented fields but the query parameters (the
    path and body fields are fields of the webhook too). name → example."""
    query = {name for name, location, _ in pending_request(operation_id) if location == "query"}
    return {name: value for name, value in pending_examples(operation_id).items() if name not in query}


def webhook_example_call(operation_id, context):
    """The documented call of a pending webhook operation, from its fields' examples, and its documented
    answer: ``(params, path, query, body, (status, answer))`` as example_call and success give them."""
    examples = pending_examples(operation_id)
    operation = pending_operation(operation_id)
    params, query, item = {}, {}, {}
    path = operation["path"]
    for name, location, _ in pending_request(operation_id):
        params[name] = examples[name]
        if location == "path":
            path = path.replace("{" + name + "}", quote(str(examples[name]), safe=""))
        elif location == "query":
            query[name] = str(examples[name])
        else:
            item[name] = examples[name]
    body = None
    if operation["method"] in ("POST", "PUT"):
        body = {"context": context, "data": {"item": item}}
    answer_item = pending_response_fields(operation_id)
    answer = {"apiVersion": "2026-03-20", "requestId": "6a29c0f1e4b0a2000731c9f1", "context": context}
    if operation_id == "listWebhooks":
        answer["data"] = {"limit": examples["limit"], "hasMore": False, "items": [answer_item]}
    else:
        answer["data"] = {"item": answer_item}
    return params, path, query, body, (201 if operation["method"] == "POST" else 200, answer)
