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
    const optionsOf = vector => ({
        now: vector.verify.now,
        ...(vector.verify.expectedWebhookIds === undefined ? {} : { expectedWebhookIds: vector.verify.expectedWebhookIds }),
    });

    for (const vector of SIGNING.cases) {
        it(vector.name, () => {
            const body = Buffer.from(vector.verify.bodyBase64, 'base64');
            const { headers } = vector.verify;
            const roots = vector.verify.pinnedRoots.map(rootPem);
            // A client for the test roots and no secret: the Vaultody signature only.
            // roots: null in the call keeps the client's, as in Python and PHP.
            const fromClient = () => client(undefined, { roots }).webhooks.verify(body, headers, undefined, { ...optionsOf(vector), roots: null });
            // A secret too (mode "either"): the Vaultody signature still decides, as the delivery carries it.
            const either = () => verifyWebhook(body, headers, SECRET, { roots, ...optionsOf(vector) });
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
                assert.deepEqual(either(), event);
            } else {
                assert.throws(fromClient, error => error instanceof WebhookSignatureError && error.reason === vector.expected.reason && error.scheme === 'vaultody');
                assert.throws(either, error => error instanceof WebhookSignatureError && error.reason === vector.expected.reason);
            }
        });
    }

    it('checks against the embedded roots by default, which never signed these test deliveries', () => {
        const vector = SIGNING.cases.find(candidate => candidate.name === 'valid_current_root');
        const body = Buffer.from(vector.verify.bodyBase64, 'base64');
        assert.throws(() => client().webhooks.verify(body, vector.verify.headers, undefined, { now: vector.verify.now }), { reason: 'unknown_root', scheme: 'vaultody' });
        assert.throws(() => verifyWebhook(body, vector.verify.headers, undefined, { now: vector.verify.now }), { reason: 'unknown_root' });
    });

    it('a call can pass its own roots, mode and tolerance', () => {
        const vector = SIGNING.cases.find(candidate => candidate.name === 'replay_after_30_minutes');
        const body = Buffer.from(vector.verify.bodyBase64, 'base64');
        const options = { roots: [rootPem('current')], now: vector.verify.now };
        assert.throws(() => client().webhooks.verify(body, vector.verify.headers, undefined, options), { reason: 'stale' });
        assert.equal(client().webhooks.verify(body, vector.verify.headers, undefined, { ...options, toleranceSeconds: 1800 }).scheme, 'vaultody');
        // "hmac" ignores the X-Vaultody-* headers
        const signed = { ...vector.verify.headers, 'X-Signature': sign(body, SECRET) };
        assert.equal(client(SECRET).webhooks.verify(body, signed, undefined, { mode: 'hmac' }).scheme, 'hmac');
    });

    it('mode "either": a Vaultody signature that fails is warned about and the delivery accepted by a valid X-Signature', () => {
        const vector = SIGNING.cases.find(candidate => candidate.name === 'stale_too_old');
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

        // X-Signature wrong too: refused with the Vaultody reason. No secret ("vaultody"): refused, no fallback.
        warnings.length = 0;
        assert.throws(() => withLogger(SECRET).webhooks.verify(body, { ...vector.verify.headers, 'X-Signature': sign(body, 'another secret') }, undefined, options),
            error => error instanceof WebhookSignatureError && error.reason === 'stale' && error.scheme === 'vaultody');
        assert.throws(() => withLogger().webhooks.verify(body, { ...vector.verify.headers, 'X-Signature': sign(body, SECRET) }, undefined, options),
            error => error instanceof WebhookSignatureError && error.reason === 'stale' && error.scheme === 'vaultody');
        assert.throws(() => withLogger(SECRET).webhooks.verify(body, { ...vector.verify.headers, 'X-Signature': sign(body, SECRET) }, undefined, { ...options, mode: 'vaultody' }),
            error => error instanceof WebhookSignatureError && error.reason === 'stale');
        assert.deepEqual(warnings, []);
        // A valid Vaultody signature has none.
        const valid = SIGNING.cases.find(candidate => candidate.name === 'valid_current_root');
        assert.equal(client(SECRET, { roots }).webhooks.verify(Buffer.from(valid.verify.bodyBase64, 'base64'), valid.verify.headers, undefined, { now: valid.verify.now }).vaultodySignatureError, null);
    });

    it('setup errors are ConfigurationErrors with a code', () => {
        const vector = SIGNING.cases.find(candidate => candidate.name === 'valid_current_root');
        const body = Buffer.from(vector.verify.bodyBase64, 'base64');
        const options = { now: vector.verify.now };
        assert.throws(() => client(undefined, { unsupported: { embeddedRoots: { current: '', next: '' } } }).webhooks.verify(body, vector.verify.headers, undefined, options),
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

    it('checks X-Signature only with a secret, from the call or the client; without one only the Vaultody signature passes', () => {
        const body = Buffer.from(JSON.stringify({ webhookId: 'h', idempotencyKey: 'k', data: { event: 'OUTGOING_MINED' } }), 'utf8');
        const headers = { 'X-Signature': sign(body, secret) };
        assert.equal(client(secret).webhooks.verify(body, headers).secretIndex, 0);
        assert.equal(client().webhooks.verify(body, headers, [secret]).secretIndex, 0);
        assert.throws(() => client().webhooks.verify(body, headers), error => error instanceof WebhookSignatureError && error.reason === 'missing' && error.scheme === 'vaultody');
        assert.throws(() => verifyWebhook(body, headers), error => error instanceof WebhookSignatureError && error.reason === 'missing' && error.scheme === 'vaultody');
        assert.throws(() => client().webhooks.verify(body, headers, undefined, { mode: 'hmac' }), error => error instanceof ConfigurationError && error.code === 'invalid_webhook_secret');
        assert.throws(() => verifyWebhook(body, headers, []), error => error instanceof ConfigurationError && error.code === 'invalid_webhook_secret');
        assert.throws(() => client(secret).webhooks.verify(body, headers, undefined, { expectedWebhookIds: 'another' }), { reason: 'wrong_webhook', scheme: 'hmac' });
    });
});
