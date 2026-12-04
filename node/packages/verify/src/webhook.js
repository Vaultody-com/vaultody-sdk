'use strict';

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
 * verifyWebhookDelivery takes a mode:
 *  - `either` (the default; it needs the secrets): X-Signature must verify. A delivery that carries any X-Vaultody-*
 *    header is judged by the Vaultody signature first: when that verifies and X-Signature does too, the delivery is
 *    accepted as `vaultody`; when it fails but X-Signature verifies, it is accepted as `hmac` and the result's
 *    vaultodySignatureError says why the Vaultody signature failed; when both fail, the Vaultody failure is thrown.
 *    This accepts nothing the secret alone would not, while a clock that is off or an ended certificate does not
 *    make a receiver miss deliveries. A delivery with none of those headers is judged by X-Signature;
 *  - `vaultody`: the Vaultody signature only, for a receiver without the secret. It needs expectedWebhookIds;
 *  - `hmac`: X-Signature only.
 *
 * The Vaultody signature's checks run in a fixed order, shared with Vaultody's signer and the other language helpers.
 * The order decides which reason a caller sees:
 *  1. X-Vaultody-Signature, -Timestamp, -Signature-Version, -Cert, -Webhook-Id and -Idempotency-Key, in turn: present
 *     and non-empty, else `missing`; given once, else `invalid`;
 *  2. X-Vaultody-Signature-Version is exactly "1", else `unsupported_version`;
 *  3. X-Vaultody-Cert is four canonical base64 parts joined by ".": the webhook key certificate, the root's signature
 *     over it, the signer's certificate, the webhook key's signature over that. Each pair is one x-api-response-cert
 *     link. Else `invalid`;
 *  4. the webhook key certificate is ASCII, its first line is the tag vaultody-webhook-key-v1 (a response certificate
 *     fails here) and its second a lowercase hex root id, else `invalid`;
 *  5. the root id names a trusted root, else `unknown_root`;
 *  6. the root's ECDSA P-256 / SHA-256 signature (DER) verifies over the webhook key certificate, else `invalid`;
 *  7. the webhook key certificate is canonical: 6 lines, the key a canonical base64 P-256 SPKI (named curve,
 *     uncompressed point, 91 bytes), the key id its lowercase hex SHA-256 (as a root id), canonical decimal times,
 *     and valid for at most 2 years, else `invalid`;
 *  8. the signer's certificate is ASCII, its tag is vaultody-webhook-pod-key-v1 and its issuer the webhook key id,
 *     else `invalid`;
 *  9. the webhook key's ECDSA signature verifies over the signer's certificate, else `invalid`;
 * 10. the signer's certificate is canonical (6 lines, a 32-byte key as canonical base64, the key id the first 32 hex
 *     characters of its SHA-256, canonical decimal times) and valid for at most 3600 seconds, else `invalid`;
 * 11. X-Vaultody-Timestamp is a canonical decimal, else `invalid`;
 * 12. the timestamp is inside both certificates' windows, and this machine's clock is at most the tolerance past the
 *     earlier end, else `expired`;
 * 13. the timestamp is at most the tolerance away from this machine's clock, else `stale`;
 * 14. X-Vaultody-Webhook-Id and X-Vaultody-Idempotency-Key are printable ASCII, else `invalid`;
 * 15. X-Vaultody-Signature is canonical base64 of 64 bytes and the Ed25519 signature verifies over the message
 *     rebuilt from the headers and the raw body, else `invalid`;
 * 16. the body is a JSON object whose webhookId and idempotencyKey equal the two headers, else `invalid`;
 * 17. with expectedWebhookIds given (always in mode `vaultody`), the webhook id is one of them, else `wrong_webhook`.
 *
 * Neither signature proves that a delivery is new: Vaultody retries a delivery that failed, and may deliver the same
 * event more than once. Before acting on an event, check whether it was acted on already (the README says how).
 */

const crypto = require('node:crypto');

const { ConfigurationError } = require('./errors');
const { sha256, strictBase64, strictSeconds, toBytes } = require('./encoding');
const { parseRoots, requireRoots } = require('./rootKeys');

const SIGNATURE_HEADER = 'x-signature';
// Exactly what the signer writes: no prefix, no whitespace, lowercase.
const SIGNATURE_FORMAT = /^[0-9a-f]{64}$/;

// The Vaultody signature's headers, in the order they are checked.
const VAULTODY_HEADERS = Object.freeze({
    signature: 'x-vaultody-signature',
    timestamp: 'x-vaultody-timestamp',
    version: 'x-vaultody-signature-version',
    cert: 'x-vaultody-cert',
    webhookId: 'x-vaultody-webhook-id',
    idempotencyKey: 'x-vaultody-idempotency-key',
});

const SIGN_VERSION = '1';
const KEY_CERT_TAG = 'vaultody-webhook-key-v1';
const POD_CERT_TAG = 'vaultody-webhook-pod-key-v1';
const MESSAGE_TAG = 'vaultody-webhook-v1';
const CERT_LINES = 6;

const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
// The longest the webhook key's certificate may be valid: 2 years of 365 days. A fixed rule, not an option: the root
// certifies the webhook key once, and a looser value would let a certificate signed by mistake be used for decades.
const MAX_WEBHOOK_KEY_CERT_LIFETIME_SECONDS = 2 * 365 * 86400;
// The signer's own key is certified for at most an hour, as a gateway instance's key is for responses.
const MAX_POD_CERT_LIFETIME_SECONDS = 3600;

const ROOT_ID = /^[0-9a-f]{64}$/;
const CERT_TEXT = /^[\x20-\x7e\n]+$/;
// The ids sit on their own lines in the signed message, so they must be printable ASCII.
const HEADER_FIELD = /^[\x20-\x7e]+$/;

// A P-256 SubjectPublicKeyInfo with a named curve and an uncompressed point: this fixed 27-byte header and the
// 64-byte point. The webhook key id is a hash of these bytes, so no other layout of the same key is accepted.
const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004', 'hex');
const P256_SPKI_BYTES = P256_SPKI_PREFIX.length + 64;
// An Ed25519 SubjectPublicKeyInfo in DER is this fixed 12-byte header followed by the raw 32-byte key.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PUBLIC_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;

// Unix seconds stay below this for thousands of years, while Date.now() milliseconds are far above it.
const LARGEST_PLAUSIBLE_SECONDS = 1e11;

const WEBHOOK_MODES = Object.freeze(['either', 'vaultody', 'hmac']);
const OPTIONS = new Set(['mode', 'secrets', 'roots', 'now', 'toleranceSeconds', 'expectedWebhookIds']);

const WEBHOOK_REASONS = Object.freeze({
    // No X-Signature header, or an empty one; for the Vaultody signature, one of its six headers.
    MISSING: 'missing',
    // X-Signature is not 64 lowercase hex characters.
    MALFORMED: 'malformed',
    // X-Signature is well formed, but no configured secret produces it over this body.
    MISMATCH: 'mismatch',
    // The Vaultody signature's headers or certificates are malformed or not for webhooks, or the signature does not
    // match this body and these headers.
    INVALID: 'invalid',
    // A Vaultody signature version this helper does not understand.
    UNSUPPORTED_VERSION: 'unsupported_version',
    // The certificate chain starts at a root key this helper does not trust.
    UNKNOWN_ROOT: 'unknown_root',
    // Signed outside a certificate's window, or this machine's clock is past it.
    EXPIRED: 'expired',
    // Signed more than the tolerance away from this machine's clock: an old delivery sent again, or a clock that is off.
    STALE: 'stale',
    // Genuine, but for a webhook that is not one of expectedWebhookIds.
    WRONG_WEBHOOK: 'wrong_webhook',
});

/**
 * Thrown when a delivery's signature does not check out. Treat the body as untrusted. `reason` is one of
 * WEBHOOK_REASONS; `scheme` says which signature was judged: 'vaultody' (the X-Vaultody-* headers) or 'hmac'
 * (X-Signature). The message and `detail` say more, for logs, but are not meant to be matched on.
 */
class WebhookSignatureError extends Error {
    constructor(reason, detail, scheme = 'hmac') {
        super(`Vaultody webhook signature check failed (${reason}): ${detail}`);
        this.name = 'WebhookSignatureError';
        this.reason = reason;
        this.scheme = scheme;
        this.detail = detail;
    }
}

const hmacError = (reason, detail) => new WebhookSignatureError(reason, detail, 'hmac');
const vaultodyError = (reason, detail) => new WebhookSignatureError(reason, detail, 'vaultody');

function requireHeaders(headers) {
    if (headers === undefined || headers === null || typeof headers !== 'object') {
        throw new TypeError('headers must be the request headers: a plain object, a Headers instance or a Map');
    }
}

/**
 * Every value given for one header, matched case-insensitively. An array value counts as several; a fetch Headers
 * object joins repeated values with ", ", which the format checks refuse.
 */
function headerValues(headers, name) {
    let values;
    if (headers instanceof Map) {
        values = [...headers].filter(([key]) => typeof key === 'string' && key.toLowerCase() === name).map(([, value]) => value);
    } else if (typeof headers.get === 'function') {
        values = [headers.get(name)];
    } else {
        values = Object.keys(headers).filter(key => key.toLowerCase() === name).map(key => headers[key]);
    }

    return values.flat().filter(value => value !== undefined && value !== null);
}

function readSecrets(secrets) {
    const list = Array.isArray(secrets) ? secrets : [secrets];
    if (list.length === 0 || !list.every(secret => typeof secret === 'string' && secret !== '')) {
        throw new ConfigurationError('the webhook signing secret must be a non-empty string, or a non-empty array of them during a rotation');
    }

    return list;
}

/** X-Signature against each secret; the index of the first that matches. */
function checkHmac(body, headers, secrets) {
    const values = headerValues(headers, SIGNATURE_HEADER);
    if (values.length === 0 || values.every(value => value === '')) {
        throw hmacError(WEBHOOK_REASONS.MISSING, 'the delivery has no X-Signature header');
    }
    if (values.length > 1 || typeof values[0] !== 'string' || !SIGNATURE_FORMAT.test(values[0])) {
        throw hmacError(WEBHOOK_REASONS.MALFORMED, 'X-Signature must be one value of 64 lowercase hex characters');
    }
    const received = Buffer.from(values[0], 'hex');

    // Every secret is tried, so the time taken does not tell which one matched.
    let secretIndex = -1;
    secrets.forEach((secret, index) => {
        const expected = crypto.createHmac('sha256', Buffer.from(secret, 'utf8')).update(body).digest();
        if (crypto.timingSafeEqual(expected, received) && secretIndex === -1) {
            secretIndex = index;
        }
    });
    if (secretIndex === -1) {
        throw hmacError(WEBHOOK_REASONS.MISMATCH, 'no configured secret produces this signature over the body received');
    }

    return secretIndex;
}

/**
 * Verifies X-Signature on one webhook delivery before its body is parsed (the `hmac` mode of verifyWebhookDelivery).
 *
 * @param {Buffer|Uint8Array|ArrayBuffer|string} rawBody the body exactly as received (not parsed JSON)
 * @param {Object|Headers|Map} headers the request headers; X-Signature is matched case-insensitively
 * @param {string|string[]} secrets the signing secret, or the secrets accepted during a rotation, in order
 * @returns {{ valid: true, secretIndex: number }} the index of the first secret that matches
 * @throws {WebhookSignatureError} the signature is missing, malformed or matches no secret
 * @throws {ConfigurationError} no usable secret is configured
 */
function verifyWebhookSignature(rawBody, headers, secrets) {
    const list = readSecrets(secrets);
    const body = toBytes(rawBody, 'rawBody');
    requireHeaders(headers);

    return { valid: true, secretIndex: checkHmac(body, headers, list) };
}

function readNow(now) {
    if (now === undefined || now === null) {
        return Math.floor(Date.now() / 1000);
    }
    if (now instanceof Date && Number.isFinite(now.getTime())) {
        return Math.floor(now.getTime() / 1000);
    }
    if (typeof now === 'number' && Number.isFinite(now)) {
        if (now > LARGEST_PLAUSIBLE_SECONDS) {
            throw new TypeError('now must be Unix seconds; this looks like milliseconds');
        }

        return now;
    }

    throw new TypeError('now must be Unix seconds (a number) or a Date');
}

function readExpectedWebhookIds(ids, mode) {
    if (ids === undefined || ids === null) {
        if (mode === 'vaultody') {
            throw new ConfigurationError('mode "vaultody" needs expectedWebhookIds, the ids of your webhooks: the Vaultody signature does not name the receiver, so without them a genuine delivery for another webhook passes');
        }

        return null;
    }
    // Read as the secrets are: these ids are what ties a delivery to this receiver, so an empty list is a setup error.
    const list = Array.isArray(ids) ? ids : [ids];
    if (list.length === 0 || !list.every(id => typeof id === 'string' && id !== '')) {
        throw new ConfigurationError('expectedWebhookIds must be a webhook id, or a non-empty array of them');
    }

    return list;
}

function readDeliveryOptions(options) {
    if (options === undefined || options === null) {
        options = {};
    }
    if (typeof options !== 'object' || Array.isArray(options)) {
        throw new TypeError('options must be an object');
    }
    // A misspelt option would otherwise be ignored without a word, and these options decide what is accepted.
    for (const key of Object.keys(options)) {
        if (!OPTIONS.has(key)) {
            throw new TypeError(`unknown option ${key}; the options are ${[...OPTIONS].join(', ')}`);
        }
    }

    const { mode, secrets, roots, now, toleranceSeconds = DEFAULT_WEBHOOK_TOLERANCE_SECONDS, expectedWebhookIds } = options;
    const hasSecrets = secrets !== undefined && secrets !== null;
    const chosen = mode === undefined || mode === null ? 'either' : mode;
    if (!WEBHOOK_MODES.includes(chosen)) {
        throw new TypeError(`mode must be one of ${WEBHOOK_MODES.join(', ')}`);
    }
    if (chosen !== 'vaultody' && !hasSecrets) {
        throw new ConfigurationError(`mode "${chosen}" checks X-Signature, so it needs the webhook signing secret (secrets); without one, pass mode "vaultody" with expectedWebhookIds`);
    }
    if (typeof toleranceSeconds !== 'number' || !Number.isFinite(toleranceSeconds) || toleranceSeconds < 0) {
        throw new TypeError('toleranceSeconds must be a non-negative number of seconds');
    }

    return {
        mode: chosen,
        // Read even where the mode does not use them, so a wrong secret is reported at once.
        secrets: hasSecrets ? readSecrets(secrets) : null,
        // Parsed now, so a malformed root is reported at once; a root is required only once a delivery turns out to
        // carry the Vaultody signature, so a delivery checked by X-Signature needs none.
        roots: parseRoots(roots),
        now: readNow(now),
        toleranceSeconds,
        expectedWebhookIds: readExpectedWebhookIds(expectedWebhookIds, chosen),
    };
}

/** Whether a delivery carries any of the Vaultody signature's headers with a value. */
function carriesVaultodySignature(headers) {
    return Object.values(VAULTODY_HEADERS).some(name => headerValues(headers, name).some(value => value !== ''));
}

const isAscii = bytes => bytes.every(byte => byte <= 0x7f);

function ecdsaVerifies(key, data, derSignature) {
    try {
        return crypto.verify('sha256', data, { key, dsaEncoding: 'der' }, derSignature);
    } catch (e) {
        return false;
    }
}

const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** The body as a JSON object, or null when it is not valid UTF-8 JSON with an object at the top. */
function parseBodyObject(body) {
    try {
        const value = JSON.parse(UTF8.decode(body));

        return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
    } catch (e) {
        return null;
    }
}

/** The Vaultody signature, in the order of the module comment. */
function checkVaultodySignature(body, headers, settings) {
    // 1. Headers, then the version.
    const raw = {};
    for (const [field, name] of Object.entries(VAULTODY_HEADERS)) {
        const values = headerValues(headers, name);
        if (values.length === 0 || values[0] === '') {
            throw vaultodyError(WEBHOOK_REASONS.MISSING, `${name} is missing or empty`);
        }
        if (values.length > 1 || typeof values[0] !== 'string') {
            throw vaultodyError(WEBHOOK_REASONS.INVALID, `${name} appears more than once or is not a string`);
        }
        raw[field] = values[0];
    }
    if (raw.version !== SIGN_VERSION) {
        throw vaultodyError(WEBHOOK_REASONS.UNSUPPORTED_VERSION, `signature version "${raw.version}" is not supported; this helper understands "${SIGN_VERSION}"`);
    }

    // 2. The webhook key, certified by a root. Only the tag and the root id are read before the root's signature is
    // checked.
    const parts = raw.cert.split('.');
    if (parts.length !== 4) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `${VAULTODY_HEADERS.cert} must be four base64 parts joined by "."`);
    }
    const [keyCertBytes, rootSignature, podCertBytes, keySignature] = parts.map(strictBase64);
    if (!keyCertBytes || !rootSignature || !podCertBytes || !keySignature) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `${VAULTODY_HEADERS.cert} is not canonical base64`);
    }
    if (!isAscii(keyCertBytes) || !isAscii(podCertBytes)) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'a certificate is not ASCII');
    }
    const keyText = keyCertBytes.toString('latin1');
    const keyLines = keyText.split('\n');
    if (keyLines.length < 2 || keyLines[0] !== KEY_CERT_TAG || !ROOT_ID.test(keyLines[1])) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `the first certificate does not start with the tag ${KEY_CERT_TAG} and a root id`);
    }
    const rootId = keyLines[1];

    // The roots are looked up only now that the delivery carries the signature: with none configured it fails closed
    // here, while a delivery judged by X-Signature never needed them.
    const root = requireRoots(settings.roots).find(candidate => candidate.rootId === rootId);
    if (!root) {
        throw vaultodyError(WEBHOOK_REASONS.UNKNOWN_ROOT, `the webhook key certificate names root ${rootId}, which is not trusted`);
    }
    if (!ecdsaVerifies(root.key, keyCertBytes, rootSignature)) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the root signature on the webhook key certificate does not verify');
    }

    if (keyLines.length !== CERT_LINES || !CERT_TEXT.test(keyText)) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `the webhook key certificate must be ${CERT_LINES} lines of printable ASCII`);
    }
    const [, , keySpkiText, webhookKeyId, keyNotBeforeText, keyNotAfterText] = keyLines;
    const keySpki = strictBase64(keySpkiText);
    if (!keySpki || keySpki.length !== P256_SPKI_BYTES || !keySpki.subarray(0, P256_SPKI_PREFIX.length).equals(P256_SPKI_PREFIX)) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the webhook key is not canonical base64 of a P-256 SPKI (named curve, uncompressed point)');
    }
    let webhookKey;
    try {
        webhookKey = crypto.createPublicKey({ key: keySpki, format: 'der', type: 'spki' });
    } catch (e) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the webhook key is not a usable P-256 key');
    }
    if (webhookKeyId !== sha256(keySpki).toString('hex')) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the webhook key id does not match its key');
    }
    const keyNotBefore = strictSeconds(keyNotBeforeText);
    const keyNotAfter = strictSeconds(keyNotAfterText);
    if (keyNotBefore === null || keyNotAfter === null) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the webhook key certificate times are not canonical decimals');
    }
    if (keyNotAfter - keyNotBefore > MAX_WEBHOOK_KEY_CERT_LIFETIME_SECONDS) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `the webhook key certificate is valid for more than ${MAX_WEBHOOK_KEY_CERT_LIFETIME_SECONDS} seconds`);
    }

    // 3. The signer's key, certified by the webhook key.
    const podText = podCertBytes.toString('latin1');
    const podLines = podText.split('\n');
    if (podLines.length < 2 || podLines[0] !== POD_CERT_TAG || podLines[1] !== webhookKeyId) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `the second certificate does not start with the tag ${POD_CERT_TAG} and the webhook key id`);
    }
    if (!ecdsaVerifies(webhookKey, podCertBytes, keySignature)) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the webhook key signature on the signer certificate does not verify');
    }
    if (podLines.length !== CERT_LINES || !CERT_TEXT.test(podText)) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `the signer certificate must be ${CERT_LINES} lines of printable ASCII`);
    }
    const [, , podKeyText, podKeyId, podNotBeforeText, podNotAfterText] = podLines;
    const podPublicKey = strictBase64(podKeyText);
    if (!podPublicKey || podPublicKey.length !== ED25519_PUBLIC_KEY_BYTES) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the signer key is not canonical base64 of 32 bytes');
    }
    if (podKeyId !== sha256(podPublicKey).toString('hex').slice(0, 32)) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the signer key id does not match its key');
    }
    const podNotBefore = strictSeconds(podNotBeforeText);
    const podNotAfter = strictSeconds(podNotAfterText);
    if (podNotBefore === null || podNotAfter === null) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the signer certificate times are not canonical decimals');
    }
    if (podNotAfter - podNotBefore > MAX_POD_CERT_LIFETIME_SECONDS) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `the signer certificate is valid for more than ${MAX_POD_CERT_LIFETIME_SECONDS} seconds`);
    }

    // 4. Time. The attempt must be signed inside both windows, an ended certificate can't be used past the tolerance,
    // and the attempt must be recent: a delivery captured and sent again later is stale.
    const timestamp = strictSeconds(raw.timestamp);
    if (timestamp === null) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `${VAULTODY_HEADERS.timestamp} is not a canonical decimal`);
    }
    if (timestamp < keyNotBefore || timestamp > keyNotAfter || timestamp < podNotBefore || timestamp > podNotAfter) {
        throw vaultodyError(WEBHOOK_REASONS.EXPIRED, `the delivery was signed at ${timestamp}, outside a certificate window`);
    }
    if (settings.now > Math.min(keyNotAfter, podNotAfter) + settings.toleranceSeconds) {
        throw vaultodyError(WEBHOOK_REASONS.EXPIRED, `a certificate ended at ${Math.min(keyNotAfter, podNotAfter)}; the clock here reads ${settings.now}`);
    }
    if (Math.abs(settings.now - timestamp) > settings.toleranceSeconds) {
        throw vaultodyError(WEBHOOK_REASONS.STALE, `the delivery was signed at ${timestamp}, more than ${settings.toleranceSeconds} seconds from the clock here (${settings.now})`);
    }

    // 5. The signature over this delivery.
    if (!HEADER_FIELD.test(raw.webhookId) || !HEADER_FIELD.test(raw.idempotencyKey)) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `${VAULTODY_HEADERS.webhookId} and ${VAULTODY_HEADERS.idempotencyKey} must be printable ASCII`);
    }
    const signature = strictBase64(raw.signature);
    if (!signature || signature.length !== ED25519_SIGNATURE_BYTES) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, `${VAULTODY_HEADERS.signature} is not canonical base64 of 64 bytes`);
    }
    let podKey;
    try {
        podKey = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, podPublicKey]), format: 'der', type: 'spki' });
    } catch (e) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the signer key is not a usable Ed25519 key');
    }
    const message = Buffer.from(`${MESSAGE_TAG}\n${raw.timestamp}\n${raw.webhookId}\n${raw.idempotencyKey}\n${sha256(body).toString('hex')}`, 'latin1');
    let verified = false;
    try {
        verified = crypto.verify(null, message, podKey, signature);
    } catch (e) {
        verified = false;
    }
    if (!verified) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the signature does not match this body and these headers');
    }

    // 6. The body names the same webhook and delivery as the signed headers.
    const parsed = parseBodyObject(body);
    if (!parsed || parsed.webhookId !== raw.webhookId || parsed.idempotencyKey !== raw.idempotencyKey) {
        throw vaultodyError(WEBHOOK_REASONS.INVALID, 'the body is not a JSON object with the webhookId and idempotencyKey of the signed headers');
    }
    if (settings.expectedWebhookIds && !settings.expectedWebhookIds.includes(raw.webhookId)) {
        throw vaultodyError(WEBHOOK_REASONS.WRONG_WEBHOOK, `the delivery is for webhook ${raw.webhookId}, which is not one of expectedWebhookIds`);
    }

    return { webhookId: raw.webhookId, idempotencyKey: raw.idempotencyKey, timestamp, rootId, webhookKeyId, podKeyId };
}

/**
 * Verifies one webhook delivery before its body is parsed, by the Vaultody signature, X-Signature, or either.
 *
 * @param {Buffer|Uint8Array|ArrayBuffer|string} rawBody the body exactly as received (not parsed JSON)
 * @param {Object|Headers|Map} headers the request headers, names matched case-insensitively
 * @param {Object} options
 * @param {'either'|'vaultody'|'hmac'} [options.mode='either']
 * @param {string|string[]} [options.secrets] the webhook's signing secret for X-Signature, or the secrets accepted
 *        during a rotation, in order; required in modes 'either' and 'hmac'
 * @param {string|Object|Array} [options.roots] root public keys to trust instead of the embedded ones (the roots of
 *        API responses: one chain of trust)
 * @param {number|Date} [options.now] the current time, as Unix seconds or a Date
 * @param {number} [options.toleranceSeconds=300] how far the delivery's signing time may be from this machine's clock
 * @param {string|string[]} [options.expectedWebhookIds] the ids of this receiver's webhooks; a delivery for another
 *        webhook is refused (wrong_webhook); required in mode 'vaultody'
 * @returns {{ valid: true, scheme: 'vaultody'|'hmac', secretIndex: number|null, webhookId: string|null,
 *            idempotencyKey: string|null, timestamp: number|null, rootId: string|null, webhookKeyId: string|null,
 *            podKeyId: string|null, vaultodySignatureError: WebhookSignatureError|null }} secretIndex is set whenever
 *          X-Signature was checked (modes 'either' and 'hmac'); for 'vaultody' the signed ids, the timestamp and the
 *          chain; vaultodySignatureError when mode 'either' fell back from a Vaultody signature that failed
 * @throws {WebhookSignatureError} the delivery fails verification; `scheme` says which signature was judged (in mode
 *         'either', the Vaultody signature's failure when X-Signature does not verify either, and X-Signature's
 *         failure when only it fails)
 * @throws {ConfigurationError} no usable secret where the mode needs one, no usable expectedWebhookIds in mode
 *         'vaultody', a malformed root, or a delivery with the Vaultody signature and no root keys
 */
function verifyWebhookDelivery(rawBody, headers, options) {
    const settings = readDeliveryOptions(options);
    const body = toBytes(rawBody, 'rawBody');
    requireHeaders(headers);

    if (settings.mode === 'hmac' || (settings.mode === 'either' && !carriesVaultodySignature(headers))) {
        return hmacResult(body, headers, settings, null);
    }

    let signed;
    try {
        signed = checkVaultodySignature(body, headers, settings);
    } catch (error) {
        if (settings.mode !== 'either' || !(error instanceof WebhookSignatureError)) {
            throw error;
        }
        // Mode "either": the secret can sign X-Signature anyway, so a delivery it verifies is accepted, with the reason
        // the Vaultody signature failed. When X-Signature fails too, the Vaultody failure is the one reported.
        try {
            return hmacResult(body, headers, settings, error);
        } catch (hmacFailure) {
            if (hmacFailure instanceof WebhookSignatureError) {
                throw error;
            }
            throw hmacFailure;
        }
    }

    // Mode "either": a genuine Vaultody signature may be on a delivery for another receiver, so X-Signature, made
    // with this receiver's own secret, must verify as well.
    const secretIndex = settings.mode === 'either' ? checkHmac(body, headers, settings.secrets) : null;

    return { valid: true, scheme: 'vaultody', secretIndex, ...signed, vaultodySignatureError: null };
}

/** X-Signature, then expectedWebhookIds against the body, as the result of verifyWebhookDelivery. */
function hmacResult(body, headers, settings, vaultodySignatureError) {
    const secretIndex = checkHmac(body, headers, settings.secrets);
    if (settings.expectedWebhookIds) {
        const parsed = parseBodyObject(body);
        if (!parsed || !settings.expectedWebhookIds.includes(parsed.webhookId)) {
            throw hmacError(WEBHOOK_REASONS.WRONG_WEBHOOK, 'the delivery body names no webhookId of expectedWebhookIds');
        }
    }

    return {
        valid: true,
        scheme: 'hmac',
        secretIndex,
        webhookId: null,
        idempotencyKey: null,
        timestamp: null,
        rootId: null,
        webhookKeyId: null,
        podKeyId: null,
        vaultodySignatureError,
    };
}

// Plain names only, so Node's ESM loader finds every one.
module.exports = {
    verifyWebhookSignature,
    verifyWebhookDelivery,
    WebhookSignatureError,
    WEBHOOK_REASONS,
    WEBHOOK_MODES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_WEBHOOK_KEY_CERT_LIFETIME_SECONDS,
    SIGNATURE_HEADER,
    VAULTODY_HEADERS,
};
