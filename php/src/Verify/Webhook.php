<?php

declare(strict_types=1);

namespace Vaultody\Sdk\Verify;

/**
 * Checks that a webhook delivery came from Vaultody. Each delivery can carry two signatures:
 *
 *  - X-Signature (`hmac`, test-vectors/webhook-v1.json): lowercase hex HMAC-SHA256, keyed with the webhook's signing
 *    secret, over the raw body bytes. The receiver holds the same secret as Vaultody, and the signature has no
 *    timestamp, so it does not show when a delivery was sent.
 *  - The Vaultody signature (`vaultody`, test-vectors/webhook-signing-v1.json): six X-Vaultody-* headers. An Ed25519
 *    signature over the time of this delivery attempt, the webhook id, the idempotency key and a hash of the raw body,
 *    by a key certified through the same root keys as API responses (no secret is needed):
 *      root (pinned, P-256, in an HSM)
 *        → webhook key (P-256, in an HSM; certificate tag vaultody-webhook-key-v1, valid for at most 2 years)
 *        → the signer's own key (Ed25519; certificate tag vaultody-webhook-pod-key-v1, at most an hour)
 *        → the delivery.
 *    A delivery signed more than the tolerance (5 minutes by default) away from this machine's clock is refused.
 *
 * The Vaultody signature does not name the receiver: a genuine delivery to one customer's webhook verifies just as
 * well when it is sent on to another customer's endpoint within the tolerance. What ties a delivery to its receiver is
 * X-Signature, made with that receiver's own secret, or the webhook id checked against the receiver's own ids. So
 * every mode checks one of them.
 *
 * verifyDelivery() takes a mode:
 *  - `either` (the default; it needs the secrets): X-Signature must verify. A delivery that carries any X-Vaultody-*
 *    header is judged by the Vaultody signature first: when that verifies and X-Signature does too, the delivery is
 *    accepted as `vaultody`; when it fails but X-Signature verifies, it is accepted as `hmac` and the result's
 *    vaultodySignatureError says why the Vaultody signature failed; when both fail, the Vaultody failure is thrown.
 *    This accepts nothing the secret alone would not, while a clock that is off or an ended certificate does not
 *    make a receiver miss deliveries. A delivery with none of those headers is judged by X-Signature;
 *  - `vaultody`: the Vaultody signature only, for a receiver without the secret. It needs expectedWebhookIds;
 *  - `hmac`: X-Signature only.
 *
 * The Vaultody signature's checks run in the order of the Node helper (@vaultody-com/verify/webhook) and Vaultody's
 * signer, which decides the reason a caller sees: the six headers (`missing`, or `invalid` when one is repeated), the
 * version (`unsupported_version`), the webhook key certificate (`invalid`; a root that is not trusted is
 * `unknown_root`), the signer's certificate (`invalid`), the time (`expired`, then `stale`), the ids, the signature and
 * the body (`invalid`), and the expected webhook ids (`wrong_webhook`).
 *
 * Neither signature proves that a delivery is new: Vaultody retries a delivery that failed, and may deliver the same
 * event more than once. Before acting on an event, check whether it was acted on already (the README says how).
 */
final class Webhook
{
    public const SIGNATURE_HEADER = 'x-signature';

    /** The Vaultody signature's headers, in the order they are checked. */
    public const VAULTODY_HEADERS = [
        'signature' => 'x-vaultody-signature',
        'timestamp' => 'x-vaultody-timestamp',
        'version' => 'x-vaultody-signature-version',
        'cert' => 'x-vaultody-cert',
        'webhookId' => 'x-vaultody-webhook-id',
        'idempotencyKey' => 'x-vaultody-idempotency-key',
    ];

    public const MODES = ['either', 'vaultody', 'hmac'];
    public const SIGN_VERSION = '1';
    public const DEFAULT_TOLERANCE_SECONDS = 300;

    /**
     * The longest the webhook key's certificate may be valid: 2 years of 365 days. A fixed rule, not an option: the
     * root certifies the webhook key once, and a looser value would let a certificate signed by mistake be used for
     * decades.
     */
    public const MAX_KEY_CERT_LIFETIME_SECONDS = 2 * 365 * 86400;

    /** The signer's own key is certified for at most an hour, as a gateway instance's key is for responses. */
    public const MAX_POD_CERT_LIFETIME_SECONDS = 3600;

    // Exactly what the signer writes: no prefix, no whitespace, lowercase.
    private const SIGNATURE_FORMAT = '/^[0-9a-f]{64}$/D';
    private const KEY_CERT_TAG = 'vaultody-webhook-key-v1';
    private const POD_CERT_TAG = 'vaultody-webhook-pod-key-v1';
    private const MESSAGE_TAG = 'vaultody-webhook-v1';
    private const CERT_LINES = 6;
    private const ROOT_ID = '/^[0-9a-f]{64}$/D';
    private const CERT_TEXT = '/^[\x20-\x7e\n]+$/D';
    // The ids sit on their own lines in the signed message, so they must be printable ASCII.
    private const HEADER_FIELD = '/^[\x20-\x7e]+$/D';
    // A P-256 SubjectPublicKeyInfo with a named curve and an uncompressed point: this fixed 27-byte header and the
    // 64-byte point. The webhook key id is a hash of these bytes, so no other layout of the same key is accepted.
    private const P256_SPKI_PREFIX = '3059301306072a8648ce3d020106082a8648ce3d03010703420004';
    private const P256_SPKI_BYTES = 91;
    private const ED25519_PUBLIC_KEY_BYTES = 32;
    private const ED25519_SIGNATURE_BYTES = 64;
    // Unix seconds stay below this for thousands of years, while milliseconds are far above it.
    private const LARGEST_PLAUSIBLE_SECONDS = 100000000000;
    private const OPTIONS = ['mode', 'secrets', 'roots', 'now', 'toleranceSeconds', 'expectedWebhookIds'];

    /**
     * Verifies X-Signature on one webhook delivery before its body is parsed (the `hmac` mode of verifyDelivery()).
     *
     * @param string $rawBody the body exactly as received (php://input), not decoded JSON
     * @param array<array-key, mixed> $headers the request headers; X-Signature is matched case-insensitively
     * @param string|list<string> $secrets the signing secret, or the secrets accepted during a rotation, in order
     * @return array{valid: true, secretIndex: int} the index of the first secret that matches
     * @throws WebhookSignatureError the signature is missing, malformed or matches no secret
     * @throws ConfigurationError no usable secret is given
     */
    public static function verifySignature(mixed $rawBody, array $headers, #[\SensitiveParameter] mixed $secrets): array
    {
        $list = self::readSecrets($secrets);
        if (!is_string($rawBody)) {
            throw new \InvalidArgumentException('rawBody must be the raw body as received (a string); verify before decoding the JSON');
        }

        return ['valid' => true, 'secretIndex' => self::checkHmac($rawBody, $headers, $list)];
    }

    /**
     * Verifies one webhook delivery before its body is parsed, by the Vaultody signature, X-Signature, or either.
     *
     * @param string $rawBody the body exactly as received (php://input), not decoded JSON
     * @param array<array-key, mixed> $headers the request headers (name => value or name => list of values), names
     *        matched case-insensitively
     * @param array{mode?: string, secrets?: string|list<string>, roots?: mixed, now?: int|\DateTimeInterface|null, toleranceSeconds?: int, expectedWebhookIds?: string|list<string>} $options
     *        mode: 'either' (the default), 'vaultody' or 'hmac'. secrets: the webhook's signing secret for
     *        X-Signature, or the secrets accepted during a rotation; required in modes 'either' and 'hmac'. roots: the
     *        root keys to trust instead of the embedded ones (the roots of API responses: one chain of trust). now:
     *        Unix seconds or a date. toleranceSeconds (300): how far the delivery's signing time may be from this
     *        machine's clock. expectedWebhookIds: the ids of this receiver's webhooks; a delivery for another one is
     *        refused (wrong_webhook); required in mode 'vaultody'.
     * @return array{valid: true, scheme: string, secretIndex: ?int, webhookId: ?string, idempotencyKey: ?string, timestamp: ?int, rootId: ?string, webhookKeyId: ?string, podKeyId: ?string, vaultodySignatureError: ?WebhookSignatureError}
     *         secretIndex is set whenever X-Signature was checked (modes 'either' and 'hmac'); scheme 'vaultody': the
     *         signed ids, the timestamp and the chain; vaultodySignatureError when mode 'either' accepted X-Signature
     *         after the Vaultody signature failed
     * @throws WebhookSignatureError the delivery fails verification; $scheme says which signature was judged (in mode
     *         'either', the Vaultody signature's failure when X-Signature does not verify either, and X-Signature's
     *         failure when only it fails)
     * @throws ConfigurationError no usable secret where the mode needs one, no usable expectedWebhookIds in mode
     *         'vaultody', a malformed root, or a delivery with the Vaultody signature and no root keys
     * @throws \InvalidArgumentException an argument of the wrong shape
     */
    public static function verifyDelivery(mixed $rawBody, array $headers, #[\SensitiveParameter] array $options = []): array
    {
        $settings = self::readOptions($options);
        if (!is_string($rawBody)) {
            throw new \InvalidArgumentException('rawBody must be the raw body as received (a string); verify before decoding the JSON');
        }

        if ($settings['mode'] === 'hmac' || ($settings['mode'] === 'either' && !self::carriesVaultodySignature($headers))) {
            return self::hmacResult($rawBody, $headers, $settings, null);
        }

        try {
            $signed = self::checkVaultodySignature($rawBody, $headers, $settings);
        } catch (WebhookSignatureError $failure) {
            if ($settings['mode'] !== 'either') {
                throw $failure;
            }
            // Mode "either": the secret can sign X-Signature anyway, so a delivery it verifies is accepted, with the
            // reason the Vaultody signature failed. When X-Signature fails too, the Vaultody failure is the one thrown.
            try {
                return self::hmacResult($rawBody, $headers, $settings, $failure);
            } catch (WebhookSignatureError) {
                throw $failure;
            }
        }

        // Mode "either": a genuine Vaultody signature may be on a delivery for another receiver, so X-Signature, made
        // with this receiver's own secret, must verify as well.
        $secretIndex = $settings['mode'] === 'either' ? self::checkHmac($rawBody, $headers, $settings['secrets'] ?? []) : null;

        return ['valid' => true, 'scheme' => 'vaultody', 'secretIndex' => $secretIndex] + $signed + ['vaultodySignatureError' => null];
    }

    /**
     * X-Signature, then expectedWebhookIds against the body, as the result of verifyDelivery().
     *
     * @param array<array-key, mixed> $headers
     * @param array{mode: string, secrets: list<string>|null, roots: list<Root>|null, now: int, toleranceSeconds: int, expectedWebhookIds: list<string>|null} $settings
     * @return array{valid: true, scheme: string, secretIndex: int, webhookId: null, idempotencyKey: null, timestamp: null, rootId: null, webhookKeyId: null, podKeyId: null, vaultodySignatureError: ?WebhookSignatureError}
     */
    private static function hmacResult(string $rawBody, array $headers, #[\SensitiveParameter] array $settings, ?WebhookSignatureError $vaultodySignatureError): array
    {
        $secretIndex = self::checkHmac($rawBody, $headers, $settings['secrets'] ?? []);
        if ($settings['expectedWebhookIds'] !== null) {
            $payload = self::bodyObject($rawBody);
            $webhookId = $payload?->webhookId ?? null;
            if (!is_string($webhookId) || !in_array($webhookId, $settings['expectedWebhookIds'], true)) {
                throw new WebhookSignatureError(WebhookSignatureError::WRONG_WEBHOOK, 'the delivery body names no webhookId of expectedWebhookIds', 'hmac');
            }
        }

        return [
            'valid' => true, 'scheme' => 'hmac', 'secretIndex' => $secretIndex, 'webhookId' => null, 'idempotencyKey' => null,
            'timestamp' => null, 'rootId' => null, 'webhookKeyId' => null, 'podKeyId' => null, 'vaultodySignatureError' => $vaultodySignatureError,
        ];
    }

    /**
     * @return list<string>
     */
    private static function readSecrets(#[\SensitiveParameter] mixed $secrets): array
    {
        $list = is_array($secrets) ? $secrets : [$secrets];
        if ($list === [] || !array_is_list($list)) {
            throw new ConfigurationError('the webhook signing secret must be a non-empty string, or a non-empty list of them during a rotation');
        }
        foreach ($list as $secret) {
            if (!is_string($secret) || $secret === '') {
                throw new ConfigurationError('the webhook signing secret must be a non-empty string, or a non-empty list of them during a rotation');
            }
        }

        return $list;
    }

    /**
     * X-Signature against each secret; the index of the first that matches.
     *
     * @param array<array-key, mixed> $headers
     * @param list<string> $secrets
     */
    private static function checkHmac(string $rawBody, array $headers, #[\SensitiveParameter] array $secrets): int
    {
        $values = Encoding::headerValues($headers, self::SIGNATURE_HEADER);
        $nonEmpty = array_filter($values, static fn (mixed $value): bool => $value !== '');
        if ($nonEmpty === []) {
            throw new WebhookSignatureError(WebhookSignatureError::MISSING, 'the delivery has no X-Signature header', 'hmac');
        }
        if (count($values) > 1 || !is_string($values[0]) || preg_match(self::SIGNATURE_FORMAT, $values[0]) !== 1) {
            throw new WebhookSignatureError(WebhookSignatureError::MALFORMED, 'X-Signature must be one value of 64 lowercase hex characters', 'hmac');
        }
        $received = $values[0];

        // Every secret is tried, so the time taken does not tell which one matched.
        $secretIndex = -1;
        foreach ($secrets as $index => $secret) {
            if (hash_equals(hash_hmac('sha256', $rawBody, $secret), $received) && $secretIndex === -1) {
                $secretIndex = $index;
            }
        }
        if ($secretIndex === -1) {
            throw new WebhookSignatureError(WebhookSignatureError::MISMATCH, 'no configured secret produces this signature over the body received', 'hmac');
        }

        return $secretIndex;
    }

    /**
     * @param array<string, mixed> $options
     * @return array{mode: string, secrets: list<string>|null, roots: list<Root>|null, now: int, toleranceSeconds: int, expectedWebhookIds: list<string>|null}
     */
    private static function readOptions(#[\SensitiveParameter] array $options): array
    {
        // A misspelt option would otherwise be ignored without a word, and these options decide what is accepted.
        foreach (array_keys($options) as $key) {
            if (!in_array($key, self::OPTIONS, true)) {
                throw new \InvalidArgumentException(sprintf('unknown option %s; the options are %s', $key, implode(', ', self::OPTIONS)));
            }
        }
        $hasSecrets = ($options['secrets'] ?? null) !== null;
        $mode = $options['mode'] ?? 'either';
        if (!in_array($mode, self::MODES, true)) {
            throw new \InvalidArgumentException('mode must be one of ' . implode(', ', self::MODES));
        }
        if ($mode !== 'vaultody' && !$hasSecrets) {
            throw new ConfigurationError(sprintf('mode "%s" checks X-Signature, so it needs the webhook signing secret (secrets); without one, pass mode "vaultody" with expectedWebhookIds', $mode));
        }
        $tolerance = $options['toleranceSeconds'] ?? self::DEFAULT_TOLERANCE_SECONDS;
        if (!is_int($tolerance) || $tolerance < 0) {
            throw new \InvalidArgumentException('toleranceSeconds must be a non-negative number of seconds');
        }

        $now = $options['now'] ?? null;
        if ($now === null) {
            $nowSeconds = time();
        } elseif ($now instanceof \DateTimeInterface) {
            $nowSeconds = $now->getTimestamp();
        } elseif (is_int($now)) {
            if ($now > self::LARGEST_PLAUSIBLE_SECONDS) {
                throw new \InvalidArgumentException('now must be Unix seconds; this looks like milliseconds');
            }
            $nowSeconds = $now;
        } else {
            throw new \InvalidArgumentException('now must be Unix seconds (an int) or a DateTimeInterface');
        }

        $expected = self::readExpectedWebhookIds($options['expectedWebhookIds'] ?? null, $mode);

        return [
            'mode' => $mode,
            // Read even where the mode does not use them, so a wrong secret is reported at once.
            'secrets' => $hasSecrets ? self::readSecrets($options['secrets']) : null,
            // Parsed now, so a malformed root is reported at once; a root is required only once a delivery turns out
            // to carry the Vaultody signature, so a delivery judged by X-Signature needs none.
            'roots' => Roots::parse($options['roots'] ?? null),
            'now' => $nowSeconds,
            'toleranceSeconds' => $tolerance,
            'expectedWebhookIds' => $expected,
        ];
    }

    /**
     * The receiver's webhook ids, read as the secrets are: they are what ties a delivery to this receiver, so a missing
     * list in mode 'vaultody', or an empty one, is a setup error.
     *
     * @return list<string>|null
     */
    private static function readExpectedWebhookIds(mixed $ids, string $mode): ?array
    {
        if ($ids === null) {
            if ($mode === 'vaultody') {
                throw new ConfigurationError('mode "vaultody" needs expectedWebhookIds, the ids of your webhooks: the Vaultody signature does not name the receiver, so without them a genuine delivery for another webhook passes');
            }

            return null;
        }
        $list = is_array($ids) ? $ids : [$ids];
        if ($list === [] || !array_is_list($list)) {
            throw new ConfigurationError('expectedWebhookIds must be a webhook id, or a non-empty list of them');
        }
        foreach ($list as $id) {
            if (!is_string($id) || $id === '') {
                throw new ConfigurationError('expectedWebhookIds must be a webhook id, or a non-empty list of them');
            }
        }

        return $list;
    }

    /**
     * Whether a delivery carries any of the Vaultody signature's headers with a value.
     *
     * @param array<array-key, mixed> $headers
     */
    private static function carriesVaultodySignature(array $headers): bool
    {
        foreach (self::VAULTODY_HEADERS as $name) {
            foreach (Encoding::headerValues($headers, $name) as $value) {
                if ($value !== '') {
                    return true;
                }
            }
        }

        return false;
    }

    /** The body as a JSON object, or null when it is not UTF-8 JSON with an object at the top. */
    private static function bodyObject(string $body): ?\stdClass
    {
        try {
            $value = json_decode($body, false, 512, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (\JsonException) {
            return null;
        }

        return $value instanceof \stdClass ? $value : null;
    }

    private static function ecdsaVerifies(string $data, string $derSignature, \OpenSSLAsymmetricKey $key): bool
    {
        Encoding::clearOpensslErrors();
        $verified = openssl_verify($data, $derSignature, $key, OPENSSL_ALGO_SHA256) === 1;
        Encoding::clearOpensslErrors();

        return $verified;
    }

    /**
     * The Vaultody signature, in the order of the class comment.
     *
     * @param array<array-key, mixed> $headers
     * @param array{mode: string, secrets: list<string>|null, roots: list<Root>|null, now: int, toleranceSeconds: int, expectedWebhookIds: list<string>|null} $settings
     * @return array{webhookId: string, idempotencyKey: string, timestamp: int, rootId: string, webhookKeyId: string, podKeyId: string}
     */
    private static function checkVaultodySignature(string $body, array $headers, array $settings): array
    {
        $fail = static fn (string $reason, string $detail): WebhookSignatureError => new WebhookSignatureError($reason, $detail, 'vaultody');

        // 1. The six headers, then the version.
        $raw = [];
        foreach (self::VAULTODY_HEADERS as $field => $name) {
            $values = Encoding::headerValues($headers, $name);
            if ($values === [] || $values[0] === '') {
                throw $fail(WebhookSignatureError::MISSING, $name . ' is missing or empty');
            }
            if (count($values) > 1 || !is_string($values[0])) {
                throw $fail(WebhookSignatureError::INVALID, $name . ' appears more than once or is not a string');
            }
            $raw[$field] = $values[0];
        }
        if ($raw['version'] !== self::SIGN_VERSION) {
            throw $fail(WebhookSignatureError::UNSUPPORTED_VERSION, sprintf('signature version "%s" is not supported; this verifier understands "%s"', $raw['version'], self::SIGN_VERSION));
        }

        // 2. The webhook key, certified by a root. Only the tag and the root id are read before the root's signature
        // is checked.
        $parts = explode('.', $raw['cert']);
        if (count($parts) !== 4) {
            throw $fail(WebhookSignatureError::INVALID, self::VAULTODY_HEADERS['cert'] . ' must be four base64 parts joined by "."');
        }
        [$keyCert, $rootSignature, $podCert, $keySignature] = array_map([Encoding::class, 'strictBase64'], $parts);
        if ($keyCert === null || $rootSignature === null || $podCert === null || $keySignature === null) {
            throw $fail(WebhookSignatureError::INVALID, self::VAULTODY_HEADERS['cert'] . ' is not canonical base64');
        }
        if (preg_match('/[\x80-\xff]/', $keyCert . $podCert) === 1) {
            throw $fail(WebhookSignatureError::INVALID, 'a certificate is not ASCII');
        }
        $keyLines = explode("\n", $keyCert);
        if (count($keyLines) < 2 || $keyLines[0] !== self::KEY_CERT_TAG || preg_match(self::ROOT_ID, $keyLines[1]) !== 1) {
            throw $fail(WebhookSignatureError::INVALID, 'the first certificate does not start with the tag ' . self::KEY_CERT_TAG . ' and a root id');
        }
        $rootId = $keyLines[1];

        // The roots are looked up only now that the delivery carries the signature: with none configured it fails
        // closed here, while a delivery judged by X-Signature never needed them.
        $root = null;
        foreach (Roots::require($settings['roots']) as $candidate) {
            if ($candidate->rootId === $rootId) {
                $root = $candidate;
                break;
            }
        }
        if ($root === null) {
            throw $fail(WebhookSignatureError::UNKNOWN_ROOT, sprintf('the webhook key certificate names root %s, which is not trusted', $rootId));
        }
        if (!self::ecdsaVerifies($keyCert, $rootSignature, $root->key)) {
            throw $fail(WebhookSignatureError::INVALID, 'the root signature on the webhook key certificate does not verify');
        }

        if (count($keyLines) !== self::CERT_LINES || preg_match(self::CERT_TEXT, $keyCert) !== 1) {
            throw $fail(WebhookSignatureError::INVALID, sprintf('the webhook key certificate must be %d lines of printable ASCII', self::CERT_LINES));
        }
        [, , $keySpkiText, $webhookKeyId, $keyNotBeforeText, $keyNotAfterText] = $keyLines;
        $keySpki = Encoding::strictBase64($keySpkiText);
        if ($keySpki === null || strlen($keySpki) !== self::P256_SPKI_BYTES || !str_starts_with($keySpki, (string) hex2bin(self::P256_SPKI_PREFIX))) {
            throw $fail(WebhookSignatureError::INVALID, 'the webhook key is not canonical base64 of a P-256 SPKI (named curve, uncompressed point)');
        }
        Encoding::clearOpensslErrors();
        $webhookKey = openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($keySpki), 64, "\n") . "-----END PUBLIC KEY-----\n");
        Encoding::clearOpensslErrors();
        if ($webhookKey === false) {
            throw $fail(WebhookSignatureError::INVALID, 'the webhook key is not a usable P-256 key');
        }
        if ($webhookKeyId !== hash('sha256', $keySpki)) {
            throw $fail(WebhookSignatureError::INVALID, 'the webhook key id does not match its key');
        }
        $keyNotBefore = Encoding::strictSeconds($keyNotBeforeText);
        $keyNotAfter = Encoding::strictSeconds($keyNotAfterText);
        if ($keyNotBefore === null || $keyNotAfter === null) {
            throw $fail(WebhookSignatureError::INVALID, 'the webhook key certificate times are not canonical decimals');
        }
        if ($keyNotAfter - $keyNotBefore > self::MAX_KEY_CERT_LIFETIME_SECONDS) {
            throw $fail(WebhookSignatureError::INVALID, sprintf('the webhook key certificate is valid for more than %d seconds', self::MAX_KEY_CERT_LIFETIME_SECONDS));
        }

        // 3. The signer's key, certified by the webhook key.
        $podLines = explode("\n", $podCert);
        if (count($podLines) < 2 || $podLines[0] !== self::POD_CERT_TAG || $podLines[1] !== $webhookKeyId) {
            throw $fail(WebhookSignatureError::INVALID, 'the second certificate does not start with the tag ' . self::POD_CERT_TAG . ' and the webhook key id');
        }
        if (!self::ecdsaVerifies($podCert, $keySignature, $webhookKey)) {
            throw $fail(WebhookSignatureError::INVALID, 'the webhook key signature on the signer certificate does not verify');
        }
        if (count($podLines) !== self::CERT_LINES || preg_match(self::CERT_TEXT, $podCert) !== 1) {
            throw $fail(WebhookSignatureError::INVALID, sprintf('the signer certificate must be %d lines of printable ASCII', self::CERT_LINES));
        }
        [, , $podKeyText, $podKeyId, $podNotBeforeText, $podNotAfterText] = $podLines;
        $podPublicKey = Encoding::strictBase64($podKeyText);
        if ($podPublicKey === null || strlen($podPublicKey) !== self::ED25519_PUBLIC_KEY_BYTES) {
            throw $fail(WebhookSignatureError::INVALID, 'the signer key is not canonical base64 of 32 bytes');
        }
        if ($podKeyId !== substr(hash('sha256', $podPublicKey), 0, 32)) {
            throw $fail(WebhookSignatureError::INVALID, 'the signer key id does not match its key');
        }
        $podNotBefore = Encoding::strictSeconds($podNotBeforeText);
        $podNotAfter = Encoding::strictSeconds($podNotAfterText);
        if ($podNotBefore === null || $podNotAfter === null) {
            throw $fail(WebhookSignatureError::INVALID, 'the signer certificate times are not canonical decimals');
        }
        if ($podNotAfter - $podNotBefore > self::MAX_POD_CERT_LIFETIME_SECONDS) {
            throw $fail(WebhookSignatureError::INVALID, sprintf('the signer certificate is valid for more than %d seconds', self::MAX_POD_CERT_LIFETIME_SECONDS));
        }

        // 4. Time. The attempt must be signed inside both windows, an ended certificate can't be used past the
        // tolerance, and the attempt must be recent: a delivery captured and sent again later is stale.
        $timestamp = Encoding::strictSeconds($raw['timestamp']);
        if ($timestamp === null) {
            throw $fail(WebhookSignatureError::INVALID, self::VAULTODY_HEADERS['timestamp'] . ' is not a canonical decimal');
        }
        if ($timestamp < $keyNotBefore || $timestamp > $keyNotAfter || $timestamp < $podNotBefore || $timestamp > $podNotAfter) {
            throw $fail(WebhookSignatureError::EXPIRED, sprintf('the delivery was signed at %d, outside a certificate window', $timestamp));
        }
        $ended = min($keyNotAfter, $podNotAfter);
        if ($settings['now'] > $ended + $settings['toleranceSeconds']) {
            throw $fail(WebhookSignatureError::EXPIRED, sprintf('a certificate ended at %d; the clock here reads %d', $ended, $settings['now']));
        }
        if (abs($settings['now'] - $timestamp) > $settings['toleranceSeconds']) {
            throw $fail(WebhookSignatureError::STALE, sprintf('the delivery was signed at %d, more than %d seconds from the clock here (%d)', $timestamp, $settings['toleranceSeconds'], $settings['now']));
        }

        // 5. The signature over this delivery.
        if (preg_match(self::HEADER_FIELD, $raw['webhookId']) !== 1 || preg_match(self::HEADER_FIELD, $raw['idempotencyKey']) !== 1) {
            throw $fail(WebhookSignatureError::INVALID, self::VAULTODY_HEADERS['webhookId'] . ' and ' . self::VAULTODY_HEADERS['idempotencyKey'] . ' must be printable ASCII');
        }
        $signature = Encoding::strictBase64($raw['signature']);
        if ($signature === null || strlen($signature) !== self::ED25519_SIGNATURE_BYTES) {
            throw $fail(WebhookSignatureError::INVALID, self::VAULTODY_HEADERS['signature'] . ' is not canonical base64 of 64 bytes');
        }
        $message = implode("\n", [self::MESSAGE_TAG, $raw['timestamp'], $raw['webhookId'], $raw['idempotencyKey'], hash('sha256', $body)]);
        try {
            $verified = sodium_crypto_sign_verify_detached($signature, $message, $podPublicKey);
        } catch (\SodiumException) {
            $verified = false;
        }
        if (!$verified) {
            throw $fail(WebhookSignatureError::INVALID, 'the signature does not match this body and these headers');
        }

        // 6. The body names the same webhook and delivery as the signed headers.
        $payload = self::bodyObject($body);
        if ($payload === null || ($payload->webhookId ?? null) !== $raw['webhookId'] || ($payload->idempotencyKey ?? null) !== $raw['idempotencyKey']) {
            throw $fail(WebhookSignatureError::INVALID, 'the body is not a JSON object with the webhookId and idempotencyKey of the signed headers');
        }
        if ($settings['expectedWebhookIds'] !== null && !in_array($raw['webhookId'], $settings['expectedWebhookIds'], true)) {
            throw $fail(WebhookSignatureError::WRONG_WEBHOOK, sprintf('the delivery is for webhook %s, which is not one of expectedWebhookIds', $raw['webhookId']));
        }

        return [
            'webhookId' => $raw['webhookId'],
            'idempotencyKey' => $raw['idempotencyKey'],
            'timestamp' => $timestamp,
            'rootId' => $rootId,
            'webhookKeyId' => $webhookKeyId,
            'podKeyId' => $podKeyId,
        ];
    }
}
