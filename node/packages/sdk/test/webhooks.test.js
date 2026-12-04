'use strict';

// test-vectors/webhook-v1.json (X-Signature) and webhook-signing-v1.json (the Vaultody signature, X-Vaultody-*)
// through the client's webhook helper: every verdict, then the typed event.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');

const { Vaultody, MemoryVaultKeyStore, verifyWebhook, WebhookSignatureError, WebhookPayloadError, ConfigurationError, WEBHOOK_EVENTS } = require('../src');
const { CREDENTIALS, rootPem } = require('./helpers');
const { load } = require('./vectors');

const VECTORS = load('webhook-v1.json');
const SIGNING = load('webhook-signing-v1.json');

const client = (secrets, extra = {}) => new Vaultody({ apiKey: CREDENTIALS.apiKey, apiSecret: CREDENTIALS.apiSecret, passphrase: CREDENTIALS.passphrase, vaultKeyStore: new MemoryVaultKeyStore(), ...(secrets ? { webhookSecrets: secrets } : {}), ...extra });
const sign = (body, secret) => crypto.createHmac('sha256', Buffer.from(secret, 'utf8')).update(body).digest('hex');

describe('test-vectors/webhook-v1.json through the webhook helper', () => {
    for (const vector of VECTORS.cases) {
        it(vector.name, () => {
            const body = Buffer.from(vector.bodyBase64, 'base64');
            const fromClient = () => client(vector.secrets).webhooks.verify(body, vector.headers);
            if (vector.expected.valid) {
                const event = fromClient();
                assert.equal(event.secretIndex, vector.expected.secretIndex);
                assert.equal(event.scheme, 'hmac');
                assert.equal(event.timestamp, null);
                assert.equal(event.vaultodySignatureError, null);
                const parsed = JSON.parse(body.toString('utf8'));
                assert.equal(event.event, parsed.data.event);
                assert.equal(event.idempotencyKey, parsed.idempotencyKey === undefined ? null : parsed.idempotencyKey);
                assert.deepEqual(event.body, parsed);
                assert.deepEqual(verifyWebhook(body, vector.headers, vector.secrets), event);
            } else {
                assert.throws(fromClient, error => error instanceof WebhookSignatureError && error.reason === vector.expected.reason && error.scheme === 'hmac');
            }
        });
    }
});

describe('test-vectors/webhook-signing-v1.json through the webhook helper', () => {
    const SECRET = 'TEST-ONLY webhook signing secret A';
    // Mode "vaultody" needs the receiver's webhook ids: a case that names none is received by the webhook it was
    // signed for.
    const vaultodyOf = vector => ({
        mode: 'vaultody',
        now: vector.verify.now,
        expectedWebhookIds: vector.verify.expectedWebhookIds === undefined ? [vector.signed.webhookId] : vector.verify.expectedWebhookIds,
    });
    const caseNamed = name => SIGNING.cases.find(candidate => candidate.name === name);

    for (const vector of SIGNING.cases) {
        it(vector.name, () => {
            const body = Buffer.from(vector.verify.bodyBase64, 'base64');
            const { headers } = vector.verify;
            const roots = vector.verify.pinnedRoots.map(rootPem);
            // A client for the test roots and no secret: the Vaultody signature only.
            // roots: null in the call keeps the client's, as in Python and PHP.
            const fromClient = () => client(undefined, { roots }).webhooks.verify(body, headers, undefined, { ...vaultodyOf(vector), roots: null });
            // A secret too (the default, "either"): X-Signature must verify as well.
            const either = extra => verifyWebhook(body, { ...headers, ...extra }, SECRET, {
                roots, now: vector.verify.now, ...(vector.verify.expectedWebhookIds === undefined ? {} : { expectedWebhookIds: vector.verify.expectedWebhookIds }),
            });
            if (vector.expected.valid) {
                const event = fromClient();
                const parsed = JSON.parse(body.toString('utf8'));
                assert.equal(event.scheme, 'vaultody');
                assert.equal(event.timestamp, vector.expected.result.timestamp);
                assert.equal(event.secretIndex, null);
                assert.equal(event.webhookId, vector.expected.result.webhookId);
                assert.equal(event.idempotencyKey, vector.expected.result.idempotencyKey);
                assert.equal(event.event, parsed.data.event);
                assert.deepEqual(event.body, parsed);
                assert.deepEqual(either({ 'X-Signature': sign(body, SECRET) }), { ...event, secretIndex: 0 });
                assert.throws(() => either({ 'X-Signature': sign(body, 'another secret') }), error => error instanceof WebhookSignatureError && error.reason === 'mismatch' && error.scheme === 'hmac');
            } else {
                assert.throws(fromClient, error => error instanceof WebhookSignatureError && error.reason === vector.expected.reason && error.scheme === 'vaultody');
                // Without X-Signature as well, the Vaultody failure is the one thrown.
                assert.throws(() => either({}), error => error instanceof WebhookSignatureError && error.reason === vector.expected.reason);
            }
        });
    }

    it('checks against the embedded roots by default, which never signed these test deliveries', () => {
        const vector = caseNamed('valid_current_root');
        const body = Buffer.from(vector.verify.bodyBase64, 'base64');
        assert.throws(() => client().webhooks.verify(body, vector.verify.headers, undefined, vaultodyOf(vector)), { reason: 'unknown_root', scheme: 'vaultody' });
        assert.throws(() => verifyWebhook(body, vector.verify.headers, undefined, vaultodyOf(vector)), { reason: 'unknown_root' });
    });

    it('a call can pass its own roots, mode and tolerance', () => {
        const vector = caseNamed('replay_after_30_minutes');
        const body = Buffer.from(vector.verify.bodyBase64, 'base64');
        const options = { ...vaultodyOf(vector), roots: [rootPem('current')] };
        assert.throws(() => client().webhooks.verify(body, vector.verify.headers, undefined, options), { reason: 'stale' });
        assert.equal(client().webhooks.verify(body, vector.verify.headers, undefined, { ...options, toleranceSeconds: 1800 }).scheme, 'vaultody');
        // "hmac" ignores the X-Vaultody-* headers
        const signed = { ...vector.verify.headers, 'X-Signature': sign(body, SECRET) };
        assert.equal(client(SECRET).webhooks.verify(body, signed, undefined, { mode: 'hmac' }).scheme, 'hmac');
    });

    describe('a genuine delivery for another customer\'s webhook, sent on to this receiver within the tolerance', () => {
        // Customer A receives a genuine signed delivery for its own webhook and sends the same bytes and headers, its
        // own X-Signature included, to customer B's endpoint. The Vaultody signature names no receiver, so it verifies.
        const vector = caseNamed('valid_current_root');
        const body = Buffer.from(vector.verify.bodyBase64, 'base64');
        const replayed = { ...vector.verify.headers, 'X-Signature': sign(body, 'secret of customer A') };
        const roots = vector.verify.pinnedRoots.map(rootPem);
        const now = { now: vector.verify.now };

        it('the default mode refuses it: X-Signature does not verify with B\'s secret', () => {
            assert.throws(() => client('secret of customer B', { roots }).webhooks.verify(body, replayed, undefined, now),
                error => error instanceof WebhookSignatureError && error.reason === 'mismatch' && error.scheme === 'hmac');
            assert.throws(() => verifyWebhook(body, replayed, ['secret of customer B'], { ...now, roots }),
                error => error instanceof WebhookSignatureError && error.reason === 'mismatch' && error.scheme === 'hmac');
            // A's own client still takes it.
            assert.equal(client('secret of customer A', { roots }).webhooks.verify(body, replayed, undefined, now).scheme, 'vaultody');
        });

        it('mode "vaultody" refuses it: its webhook id is not one of B\'s', () => {
            assert.throws(() => client(undefined, { roots }).webhooks.verify(body, replayed, undefined, { ...now, mode: 'vaultody', expectedWebhookIds: ['webhook of customer B'] }),
                error => error instanceof WebhookSignatureError && error.reason === 'wrong_webhook' && error.scheme === 'vaultody');
            assert.throws(() => verifyWebhook(body, replayed, undefined, { ...now, roots, mode: 'vaultody', expectedWebhookIds: 'webhook of customer B' }),
                error => error instanceof WebhookSignatureError && error.reason === 'wrong_webhook');
        });

        it('neither mode can be called without what ties a delivery to its receiver', () => {
            const withRoots = client(undefined, { roots });
            // No secret in the default mode: refused before anything is checked, as before the Vaultody signature.
            for (const run of [() => withRoots.webhooks.verify(body, replayed), () => withRoots.webhooks.verify(body, replayed, undefined, now), () => verifyWebhook(body, replayed)]) {
                assert.throws(run, error => error instanceof ConfigurationError && error.code === 'invalid_webhook_secret');
            }
            // Mode "vaultody" without the receiver's webhook ids, with or without a secret.
            for (const expectedWebhookIds of [undefined, null, [], '', [''], [undefined]]) {
                for (const secrets of [undefined, 'secret of customer B']) {
                    assert.throws(() => withRoots.webhooks.verify(body, replayed, secrets, { ...now, mode: 'vaultody', expectedWebhookIds }),
                        error => error instanceof ConfigurationError && error.code === 'invalid_option');
                }
            }
            assert.throws(() => verifyWebhook(body, replayed, undefined, { mode: 'vaultody' }), error => error instanceof ConfigurationError && error.code === 'invalid_option');
        });
    });

    it('mode "either": a Vaultody signature that fails is warned about and the delivery accepted by a valid X-Signature', () => {
        const vector = caseNamed('stale_too_old');
        const body = Buffer.from(vector.verify.bodyBase64, 'base64');
        const options = { now: vector.verify.now };
        const roots = vector.verify.pinnedRoots.map(rootPem);
        const warnings = [];
        const withLogger = secrets => client(secrets, { roots, logger: { warn: message => warnings.push(message) } });

        const event = withLogger(SECRET).webhooks.verify(body, { ...vector.verify.headers, 'X-Signature': sign(body, SECRET) }, undefined, options);
        assert.equal(event.scheme, 'hmac');
        assert.equal(event.secretIndex, 0);
        assert.equal(event.timestamp, null);
        assert.ok(event.vaultodySignatureError instanceof WebhookSignatureError);
        assert.equal(event.vaultodySignatureError.reason, 'stale');
        assert.equal(event.vaultodySignatureError.scheme, 'vaultody');
        assert.equal(warnings.length, 1);
        assert.match(warnings[0], new RegExp(`^Vaultody webhook delivery ${event.webhookId}/${event.idempotencyKey} accepted by X-Signature: its Vaultody signature failed \\(stale: `));

        // X-Signature wrong too: refused with the Vaultody reason. Mode "vaultody": refused, no fallback.
        warnings.length = 0;
        assert.throws(() => withLogger(SECRET).webhooks.verify(body, { ...vector.verify.headers, 'X-Signature': sign(body, 'another secret') }, undefined, options),
            error => error instanceof WebhookSignatureError && error.reason === 'stale' && error.scheme === 'vaultody');
        for (const secrets of [undefined, SECRET]) {
            assert.throws(() => withLogger(secrets).webhooks.verify(body, { ...vector.verify.headers, 'X-Signature': sign(body, SECRET) }, undefined, vaultodyOf(vector)),
                error => error instanceof WebhookSignatureError && error.reason === 'stale' && error.scheme === 'vaultody');
        }
        assert.deepEqual(warnings, []);
        // A valid Vaultody signature has none, and the secret that matched X-Signature is given.
        const valid = caseNamed('valid_current_root');
        const validBody = Buffer.from(valid.verify.bodyBase64, 'base64');
        const both = client(SECRET, { roots }).webhooks.verify(validBody, { ...valid.verify.headers, 'X-Signature': sign(validBody, SECRET) }, undefined, { now: valid.verify.now });
        assert.equal(both.scheme, 'vaultody');
        assert.equal(both.secretIndex, 0);
        assert.equal(both.vaultodySignatureError, null);
    });

    it('setup errors are ConfigurationErrors with a code', () => {
        const vector = caseNamed('valid_current_root');
        const body = Buffer.from(vector.verify.bodyBase64, 'base64');
        const options = { now: vector.verify.now };
        assert.throws(() => client(undefined, { unsupported: { embeddedRoots: { current: '', next: '' } } }).webhooks.verify(body, vector.verify.headers, undefined, vaultodyOf(vector)),
            error => error instanceof ConfigurationError && error.code === 'no_root_keys');
        assert.throws(() => verifyWebhook(body, vector.verify.headers, undefined, { ...options, roots: 'not a key' }),
            error => error instanceof ConfigurationError && error.code === 'invalid_option');
        assert.throws(() => client().webhooks.verify(body, vector.verify.headers, undefined, { mode: 'either' }),
            error => error instanceof ConfigurationError && error.code === 'invalid_webhook_secret');
        assert.throws(() => verifyWebhook(body, vector.verify.headers, undefined, { secrets: 'x' }), TypeError);
        assert.throws(() => verifyWebhook(body, vector.verify.headers, undefined, { mode: 'strict' }), TypeError);
        assert.throws(() => client().webhooks.verify(body, vector.verify.headers, undefined, 'strict'), TypeError);
    });
});

describe('webhook events', () => {
    const secret = 'TEST-ONLY webhook signing secret A';
    const deliver = data => {
        const body = Buffer.from(JSON.stringify({ walletId: 'w', webhookId: 'h', idempotencyKey: 'k', apiVersion: '2026-03-20', data }), 'utf8');

        return verifyWebhook(body, { 'X-Signature': sign(body, secret) }, secret);
    };

    it('types the documented events, INCOMING_TX_REVERTED included, and passes inclusion through', () => {
        assert.ok(WEBHOOK_EVENTS.includes('INCOMING_TX_REVERTED'));
        const event = deliver({ event: 'INCOMING_TX_REVERTED', item: { transactionId: 't' }, inclusion: { blockHeight: 7, blockHash: 'b' } });
        assert.equal(event.known, true);
        assert.deepEqual(event.inclusion, { blockHeight: 7, blockHash: 'b' });
        assert.deepEqual(event.item, { transactionId: 't' });
        assert.equal(event.webhookId, 'h');
    });

    it('returns an unknown event as a generic one, never an error', () => {
        const event = deliver({ event: 'SOMETHING_NEW', item: { a: 1 } });
        assert.equal(event.known, false);
        assert.equal(event.event, 'SOMETHING_NEW');
    });

    it('refuses a parsed object, and a body that verified but is no event', () => {
        assert.throws(() => verifyWebhook({ data: {} }, { 'x-signature': 'a'.repeat(64) }, secret), TypeError);
        const body = Buffer.from('[]');
        assert.throws(() => verifyWebhook(body, { 'x-signature': sign(body, secret) }, secret), WebhookPayloadError);
    });

    it('takes the secret from the call or the client; without either, only mode "vaultody" with webhook ids can be used', () => {
        const body = Buffer.from(JSON.stringify({ webhookId: 'h', idempotencyKey: 'k', data: { event: 'OUTGOING_MINED' } }), 'utf8');
        const headers = { 'X-Signature': sign(body, secret) };
        assert.equal(client(secret).webhooks.verify(body, headers).secretIndex, 0);
        assert.equal(client().webhooks.verify(body, headers, [secret]).secretIndex, 0);
        assert.throws(() => client().webhooks.verify(body, headers), error => error instanceof ConfigurationError && error.code === 'invalid_webhook_secret');
        assert.throws(() => verifyWebhook(body, headers), error => error instanceof ConfigurationError && error.code === 'invalid_webhook_secret');
        assert.throws(() => client().webhooks.verify(body, headers, undefined, { mode: 'vaultody', expectedWebhookIds: 'h' }), error => error instanceof WebhookSignatureError && error.reason === 'missing' && error.scheme === 'vaultody');
        assert.throws(() => client().webhooks.verify(body, headers, undefined, { mode: 'hmac' }), error => error instanceof ConfigurationError && error.code === 'invalid_webhook_secret');
        assert.throws(() => verifyWebhook(body, headers, []), error => error instanceof ConfigurationError && error.code === 'invalid_webhook_secret');
        assert.throws(() => client(secret).webhooks.verify(body, headers, undefined, { expectedWebhookIds: 'another' }), { reason: 'wrong_webhook', scheme: 'hmac' });
    });
});
