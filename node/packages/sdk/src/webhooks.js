'use strict';

/**
 * Webhook deliveries: verify the signature over the raw body, then read the event.
 *
 * Vaultody signs each delivery in two ways (@vaultody-com/verify/webhook says how): X-Signature, an HMAC with the
 * webhook's signing secret (test-vectors/webhook-v1.json), and the Vaultody signature, the X-Vaultody-* headers, which
 * needs no secret: a key certified through the same root as API responses signs the time of the attempt, the webhook
 * id, the idempotency key and a hash of the body (test-vectors/webhook-signing-v1.json). The Vaultody signature does
 * not name the receiver, so a genuine delivery to another customer's webhook, sent on to your endpoint within the
 * tolerance, verifies too: what ties a delivery to you is X-Signature with your secret, or the webhook id checked
 * against your own. The mode says which one counts:
 *  - 'either' (the default; it needs the secrets): X-Signature must verify. When the delivery carries any of the
 *    Vaultody signature's headers, that signature is checked first: if it verifies too, the delivery is accepted as
 *    'vaultody'; if it fails, as 'hmac', with vaultodySignatureError and one warning saying why (if X-Signature fails
 *    too, the Vaultody failure is thrown). This accepts nothing the secret alone would not, while a clock that is off
 *    or an ended certificate does not make you miss deliveries;
 *  - 'vaultody': the Vaultody signature only, for a receiver without the secret; it needs expectedWebhookIds;
 *  - 'hmac': X-Signature only.
 *
 * The signature is checked before anything is parsed. X-Signature is checked against each configured secret in
 * constant time, so a rotation can accept the old and the new secret for a while. Neither signature proves that a
 * delivery is new: Vaultody retries a delivery that failed and may deliver the same event more than once. The
 * Vaultody signature refuses a delivery signed more than toleranceSeconds (5 minutes) ago, so keep the
 * (webhookId, idempotencyKey) of each delivery you acted on for that long and skip a repeat; record it only after
 * acting, so a delivery that failed is still taken when it comes again. Before acting on an event, also check whether
 * it was acted on already, keyed on what the event is about, as the docs' Webhook Notifications page says (outgoing
 * transaction events: item.requestId and event; incoming ones: item.transactionId, item.address, event and
 * item.currentConfirmations, with item.parentTransactionId and item.operationId in place of transactionId for an
 * internal transfer). The SDK stores nothing.
 */

const { verifyWebhookDelivery, WebhookSignatureError: VerifyWebhookError } = require('@vaultody-com/verify/webhook');
const { ConfigurationError: VerifyConfigurationError, parseRoots } = require('@vaultody-com/verify/response');
const { WebhookSignatureError, WebhookPayloadError, ConfigurationError } = require('./errors');

/** The events the API documents; any other value of data.event is returned as it is, with known: false. */
const WEBHOOK_EVENTS = Object.freeze([
    'TRANSACTION_REQUEST',
    'TRANSACTION_APPROVED',
    'TRANSACTION_REJECTED',
    'TRANSACTION_BROADCASTED',
    'OUTGOING_MINED',
    'OUTGOING_MINED_WITH_ERRORS',
    'OUTGOING_FAILED',
    'INCOMING_MINED_TX',
    'INCOMING_CONFIRMED_COIN_TX',
    'INCOMING_CONFIRMED_TOKEN_TX',
    'INCOMING_CONFIRMED_INTERNAL_TX',
    // An incoming transaction that was in a block the chain left (a reorganisation).
    'INCOMING_TX_REVERTED',
]);
const KNOWN = new Set(WEBHOOK_EVENTS);
// What a call may set; secrets is the third argument.
const OPTIONS = new Set(['mode', 'roots', 'now', 'toleranceSeconds', 'expectedWebhookIds']);

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const stringOrNull = value => (typeof value === 'string' ? value : null);
// What the client does with a warning when it has no logger.
const DEFAULT_WARN = message => process.emitWarning(message, 'VaultodyWarning');

function readSecrets(secrets) {
    if (secrets === undefined || secrets === null) {
        return null;
    }
    const list = Array.isArray(secrets) ? secrets : [secrets];
    if (list.length === 0 || !list.every(secret => typeof secret === 'string' && secret !== '')) {
        throw new ConfigurationError('invalid_webhook_secret', 'the webhook signing secret must be a non-empty string, or a non-empty array of them during a rotation');
    }

    return list;
}

/** In mode 'vaultody' the receiver's webhook ids are what ties a delivery to it, so they are required there. */
function readExpectedWebhookIds(ids, mode) {
    if (ids === undefined || ids === null) {
        if (mode === 'vaultody') {
            throw new ConfigurationError('invalid_option', 'mode "vaultody" needs expectedWebhookIds, the ids of your webhooks: the Vaultody signature does not name the receiver, so without them a genuine delivery for another webhook passes');
        }

        return;
    }
    const list = Array.isArray(ids) ? ids : [ids];
    if (list.length === 0 || !list.every(id => typeof id === 'string' && id !== '')) {
        throw new ConfigurationError('invalid_option', 'expectedWebhookIds must be a webhook id, or a non-empty array of them');
    }
}

function readOptions(options) {
    if (options === undefined || options === null) {
        return {};
    }
    if (!isObject(options)) {
        throw new TypeError('options must be an object: { mode, roots, now, toleranceSeconds, expectedWebhookIds }');
    }
    for (const key of Object.keys(options)) {
        if (!OPTIONS.has(key)) {
            throw new TypeError(`unknown option ${key}; the options are ${[...OPTIONS].join(', ')} (the secrets are the third argument)`);
        }
    }
    if (options.roots !== undefined && options.roots !== null) {
        try {
            parseRoots(options.roots);
        } catch (e) {
            throw new ConfigurationError('invalid_option', `roots: ${e.message}`, { cause: e });
        }
    }

    return options;
}

/**
 * Verifies one delivery and reads its event.
 *
 * @param {Buffer|Uint8Array|ArrayBuffer|string} rawBody the body exactly as received, not parsed JSON
 * @param {Object|Headers|Map} headers the request headers
 * @param {string|string[]} [secrets] the webhook's signing secret for X-Signature, or the secrets accepted during a
 *        rotation; required unless options.mode is 'vaultody'
 * @param {Object} [options]
 * @param {'either'|'vaultody'|'hmac'} [options.mode='either']
 * @param {*} [options.roots] the root keys to trust instead of the embedded ones (test environments), as the client's
 *        roots option takes them
 * @param {number|Date} [options.now] the current time, as Unix seconds or a Date
 * @param {number} [options.toleranceSeconds=300] how far the delivery's signing time may be from this machine's clock
 * @param {string|string[]} [options.expectedWebhookIds] the ids of your webhooks: a delivery for another one is refused
 *        (wrong_webhook); required in mode 'vaultody'
 * @returns {{ event: string, known: boolean, item: Object|null, idempotencyKey: string|null, webhookId: string|null,
 *            walletId: string|null, apiVersion: string|null, inclusion: *, scheme: 'vaultody'|'hmac',
 *            timestamp: number|null, secretIndex: number|null, vaultodySignatureError: WebhookSignatureError|null,
 *            body: Object }}
 *          item is data.item; inclusion is data.inclusion when the event carries one (where the transaction sits in the
 *          chain); scheme is the signature that passed; timestamp is when this attempt was signed (the Vaultody
 *          signature), secretIndex the secret that matched (whenever X-Signature was checked);
 *          vaultodySignatureError why the Vaultody signature failed when mode 'either' accepted the delivery by
 *          X-Signature instead (also logged as a warning, through process.emitWarning; the client uses its logger);
 *          body is the whole parsed delivery, unknown fields included
 * @throws {WebhookSignatureError} the delivery fails its check (`reason`, `scheme`): treat the body as untrusted
 * @throws {WebhookPayloadError} it verified but is not a JSON object with data.event
 * @throws {ConfigurationError} invalid_webhook_secret (no usable secret where the mode needs one), invalid_option (a
 *         malformed root, or no usable expectedWebhookIds in mode 'vaultody'), no_root_keys (a delivery with the
 *         Vaultody signature and no root to check it)
 */
function verifyWebhook(rawBody, headers, secrets, options) {
    return verifyWebhookWarning(DEFAULT_WARN, rawBody, headers, secrets, options);
}

/** verifyWebhook, with `warn(message)` for the warning of a Vaultody signature that failed in mode 'either'. */
function verifyWebhookWarning(warn, rawBody, headers, secrets, options) {
    const list = readSecrets(secrets);
    const settings = readOptions(options);
    if (list === null && (settings.mode === undefined || settings.mode === null)) {
        throw new ConfigurationError('invalid_webhook_secret', 'pass the webhook signing secret, or set webhookSecrets on the client (without one, pass mode "vaultody" with expectedWebhookIds)');
    }
    if (list === null && (settings.mode === 'either' || settings.mode === 'hmac')) {
        throw new ConfigurationError('invalid_webhook_secret', `mode "${settings.mode}" checks X-Signature: pass the webhook signing secret, or set webhookSecrets on the client`);
    }
    readExpectedWebhookIds(settings.expectedWebhookIds, settings.mode);

    let verdict;
    try {
        verdict = verifyWebhookDelivery(rawBody, headers, { ...settings, ...(list === null ? {} : { secrets: list }) });
    } catch (error) {
        if (error instanceof VerifyWebhookError) {
            throw new WebhookSignatureError(error.reason, `the webhook delivery failed its signature check (${error.scheme}: ${error.reason}); do not use its body`, error.scheme);
        }
        if (error instanceof VerifyConfigurationError) {
            // The secrets, the webhook ids and the roots option were read above, so what is left is a signed delivery
            // with no root key.
            throw new ConfigurationError('no_root_keys', `${error.message} Pass the root public keys in the roots option.`, { cause: error });
        }
        throw error;
    }

    let body;
    try {
        body = JSON.parse(Buffer.from(typeof rawBody === 'string' ? Buffer.from(rawBody, 'utf8') : rawBody).toString('utf8'));
    } catch (e) {
        throw new WebhookPayloadError('the webhook delivery verified, but its body is not JSON');
    }
    const data = isObject(body) ? body.data : null;
    if (!isObject(data) || typeof data.event !== 'string' || data.event === '') {
        throw new WebhookPayloadError('the webhook delivery verified, but it has no data.event');
    }
    let vaultodySignatureError = null;
    if (verdict.vaultodySignatureError) {
        const failure = verdict.vaultodySignatureError;
        vaultodySignatureError = new WebhookSignatureError(failure.reason, `the Vaultody signature failed (${failure.reason}): ${failure.detail}`, 'vaultody');
        try {
            warn(`Vaultody webhook delivery ${stringOrNull(body.webhookId) || '?'}/${stringOrNull(body.idempotencyKey) || '?'} accepted by X-Signature: `
                + `its Vaultody signature failed (${failure.reason}: ${failure.detail}). Mode "vaultody" refuses such deliveries.`);
        } catch (e) {
            // a logger must not break a call
        }
    }

    return {
        event: data.event,
        known: KNOWN.has(data.event),
        item: isObject(data.item) ? data.item : null,
        idempotencyKey: stringOrNull(body.idempotencyKey),
        webhookId: stringOrNull(body.webhookId),
        walletId: stringOrNull(body.walletId),
        apiVersion: stringOrNull(body.apiVersion),
        inclusion: data.inclusion === undefined ? null : data.inclusion,
        scheme: verdict.scheme,
        timestamp: verdict.timestamp,
        secretIndex: verdict.secretIndex,
        vaultodySignatureError,
        body,
    };
}

module.exports = {
    WEBHOOK_EVENTS,
    verifyWebhook,
    verifyWebhookWarning,
};
