# Changelog

One version for every package ([`VERSION`](VERSION); Python writes a release candidate the PEP 440 way,
`0.9.0rc1` for `0.9.0-rc.1`). A release needs a `## <version>` section here: it becomes the notes of the
GitHub release ([docs/RELEASING.md](docs/RELEASING.md)).

## Unreleased

- Webhook deliveries signed by Vaultody (`X-Vaultody-*`, `test-vectors/webhook-signing-v1.json`) are verified in Node.js,
  Python and PHP, next to `X-Signature`. The signature needs no secret: a webhook key in an HSM, certified by the
  embedded response-signing root (one chain of trust, no new root), certifies a signer key that signs the time of each
  delivery attempt, the webhook id, the idempotency key and a hash of the raw body.
  - The signature does not name the receiver: a genuine delivery to one customer's webhook verifies just as well when
    it is sent on to another customer's endpoint within the tolerance. So every mode checks what ties a delivery to its
    receiver: `X-Signature` with the receiver's own secret, or the webhook id against the receiver's own ids.
  - `webhooks.verify(rawBody, headers, secrets?, options?)` takes a mode: `either` (the default; it needs the secret,
    and without one fails with `ConfigurationError` as before: `X-Signature` must verify; a delivery that carries any
    `X-Vaultody-*` header is judged by that signature first, and accepted as `vaultody` when both verify; if the
    Vaultody signature fails, the delivery is accepted as `hmac`, with `vaultodySignatureError` (Python
    `vaultody_signature_error`) and a warning through the client's logger saying why; if `X-Signature` fails too, the
    Vaultody failure is raised), `vaultody` (no secret, no fallback; `expectedWebhookIds`, Python
    `expected_webhook_ids`, is required, `ConfigurationError` without or with an empty list) and `hmac`. With the
    secret a delivery can be signed anyway, so the fallback accepts nothing the secret alone would not, while a clock
    that is off or an ended certificate does not make a receiver miss deliveries.
  - A delivery signed more than `toleranceSeconds` (Python `tolerance_seconds`, default 300) from the receiver's clock
    is refused as `stale`; `expectedWebhookIds` refuses one for another webhook (`wrong_webhook`). The new reasons are
    `invalid`, `unsupported_version`, `unknown_root`, `expired`, `stale` and `wrong_webhook`; `WebhookSignatureError`
    carries `scheme` (`vaultody` or `hmac`), and the event carries `scheme`, `timestamp` and `secretIndex` (`null`
    when `X-Signature` was not checked, in mode `vaultody`).
  - A client checks the signature against its `roots` option when given. A webhook key certificate valid for more than
    2 years, or a signer certificate valid for more than 3600 seconds, is refused (`invalid`), as is an API response
    certificate.
  - The verification packages: `verifyWebhookDelivery` (`@vaultody-com/verify`), `verify_webhook_delivery`
    (`vaultody-verify`), `Verify\Webhook::verifyDelivery` (PHP).

## 0.9.0-rc.2

The second release candidate: `0.9.0-rc.1` with upper bounds on the Python dependencies, so pip no longer takes the
httpx 1.0 development releases that broke `import vaultody_sdk`, and with vault keys read under the API's public field
name. The embedded production root and the response-signing behaviour are those of `0.9.0-rc.1`.

- Python: `vaultody-sdk` needs `httpx` below 1.0 (`httpx>=0.27,<1`), and the `requests` extra of `vaultody-verify`
  `requests` below 3. `pip install --pre vaultody-sdk`, as the `0.9.0-rc.1` instructions said, also took an httpx 1.0
  development release, and `import vaultody_sdk` failed (`module 'httpx' has no attribute 'ConnectError'`). The
  instructions now name the version instead, `pip install "vaultody-sdk>=0.9.0rc1"`, which allows a pre-release of
  the SDK only; `0.9.0-rc.1` installs and imports that way too. CI installs the wheels both ways and imports them.
- Vault keys are read from `xpubs` (`[{ algorithm, xpub }]`) in List Vaults (`GET /vaults/{networkType}`), the name
  the API publishes them under. `0.9.0-rc.1` read `mpcKeys`, so it never pins vault keys. Do not go back to
  `0.9.0-rc.1` with a pin file `0.9.0-rc.2` wrote: it sees no keys for the pinned vaults and refuses every vault list.

## 0.9.0-rc.1

The first release candidate. It embeds the production response-signing root (`0194e94f295844b04dbdfb885338fb4242095e55479a01a03caafee3e36cdd76`).
Production does not sign responses yet, so a response without a signature is accepted (`when-present`) and vault
pins are marked unverified (trust on first use). The first signed response latches its origin: from then on every
response from it must be signed and verify against that root.

- The SDKs for Node.js (`@vaultody-com/sdk`, `@vaultody-com/verify`), Python (`vaultody-sdk`, `vaultody-verify`) and
  PHP (`vaultody/sdk`), for API version `2026-03-20`, under the Apache License 2.0.
- `ConfigurationError` for a signed response with no root key to check it carries the code `no_root_keys` in
  Node.js, Python and PHP (Python said `no_roots`, PHP had no code).
- The `vaultody keys` command line ships with `@vaultody-com/sdk` (`npx @vaultody-com/sdk@next keys ...`); `keys verify` asks
  through the SDK's client.
- Pins given in configuration (`pinnedVaultKeys`, Python `pinned_vault_keys`) count as verified and are checked
  against every vault list like any pin; PHP has the option too now.
- A key added to a pinned vault, or a vault type change, stays refused until the client re-pins the vault:
  `npx @vaultody-com/sdk@next vault-keys accept --vault-id <vaultId>` shows the old and new fingerprints, and
  `--yes --expect type=…,ECDSA=…,EDDSA=…` re-pins only when the API still shows exactly those.
- A client with response-signing roots (the `roots` option, or a stable release that embeds the root) refuses an
  unsigned response from its first call; `when-present` is then ignored with a warning. Any response that carries a
  signature header, verified or not, latches its origin (the latch's `rootId` is `null` when it did not verify).
  Such a client makes one signed read before its first write to an origin that is not latched yet
  (`test-vectors/response-mode-v1.json`).
- `requireAddressPaths` (Python `require_address_paths`): on, `generateDepositAddress` refuses an address of a
  vault with MPC keys that comes without its derivation path (`path_missing`). Off until the API returns the paths.
- A response certificate valid for more than 3600 seconds is refused (`invalid`). The key-pair signed string
  carries the `x-api-key` on its second line, so a request signed for one API key is refused under another.
- PHP: a 64-byte P-256 signature from a signer is always read as IEEE P1363, also when it starts like DER.
- The one immediate retry after `address_derivation_conflict` or `vault_accounts_creation_failed` uses a new
  `x-api-nonce`; every other retry of a write keeps its nonce.
