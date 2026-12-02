'use strict';

// test-vectors/webhook-signing-v1.json: the Vaultody signature on webhook deliveries (X-Vaultody-*). Every case must
// come out exactly as Vaultody's signer says: same verdict, same reason, and for a valid one the same ids.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { describe, it } = require('node:test');

const {
    verifyWebhookDelivery, verifyWebhookSignature, WebhookSignatureError, DEFAULT_WEBHOOK_TOLERANCE_SECONDS, MAX_WEBHOOK_KEY_CERT_LIFETIME_SECONDS,
    VAULTODY_HEADERS,
} = require('../src/webhook');
const { MAX_CERT_LIFETIME_SECONDS } = require('../src/response');
const { ConfigurationError } = require('../src/errors');

const VECTORS = require('../../../../test-vectors/webhook-signing-v1.json');
const RESPONSE_VECTORS = require('../../../../test-vectors/v1.json');

const SECRET = 'TEST-ONLY webhook signing secret A';

const rootPem = name => crypto.createPublicKey({ key: Buffer.from(VECTORS.keys.roots[name].publicKeySpkiDerBase64, 'base64'), format: 'der', type: 'spki' })
    .export({ format: 'pem', type: 'spki' });
const bodyOf = vector => Buffer.from(vector.verify.bodyBase64, 'base64');
const caseNamed = name => VECTORS.cases.find(candidate => candidate.name === name);

const optionsOf = (vector, extra = {}) => ({
    mode: 'vaultody',
    roots: vector.verify.pinnedRoots.map(rootPem),
    now: vector.verify.now,
    toleranceSeconds: VECTORS.verifier.toleranceSeconds,
    ...(vector.verify.expectedWebhookIds === undefined ? {} : { expectedWebhookIds: vector.verify.expectedWebhookIds }),
    ...extra,
});

/** A verification in the vectors' own shape. Only a WebhookSignatureError counts as a verdict. */
function verdictOf(run) {
    try {
        const { webhookId, idempotencyKey, timestamp, rootId, webhookKeyId, podKeyId } = run();

        return { valid: true, result: { webhookId, idempotencyKey, timestamp, rootId, webhookKeyId, podKeyId } };
    } catch (e) {
        if (e instanceof WebhookSignatureError) {
            return { valid: false, reason: e.reason };
        }
        throw e;
    }
}

const asHeaders = plain => {
    const headers = new Headers();
    for (const [name, value] of Object.entries(plain)) {
        headers.append(name, value);
    }

    return headers;
};

const SHAPES = {
    'plain object': plain => plain,
    'fetch Headers': asHeaders,
    Map: plain => new Map(Object.entries(plain)),
};

const hmacOf = body => crypto.createHmac('sha256', SECRET).update(body).digest('hex');
const withoutVaultodyHeaders = headers => Object.fromEntries(Object.entries(headers).filter(([name]) => !name.toLowerCase().startsWith('x-vaultody-')));

describe('test-vectors/webhook-signing-v1.json', () => {
    it('is the v1 format, with the limits this helper applies', () => {
        assert.equal(VECTORS.format, 'vaultody signed webhook deliveries, wire format v1');
        assert.equal(VECTORS.verifier.toleranceSeconds, DEFAULT_WEBHOOK_TOLERANCE_SECONDS);
        assert.equal(VECTORS.verifier.maxKeyCertificateLifetimeSeconds, MAX_WEBHOOK_KEY_CERT_LIFETIME_SECONDS);
        assert.equal(VECTORS.verifier.maxPodCertificateLifetimeSeconds, MAX_CERT_LIFETIME_SECONDS);
        const categories = new Set(VECTORS.cases.map(vector => vector.category));
        for (const category of ['valid', 'tampered', 'ids', 'time', 'chain', 'certificate_form', 'header']) {
            assert.ok(categories.has(category), `no ${category} cases`);
        }
    });

    it('pins the same test roots as the response vectors: one chain of trust', () => {
        for (const name of Object.keys(VECTORS.keys.roots)) {
            assert.equal(VECTORS.keys.roots[name].publicKeySpkiDerBase64, RESPONSE_VECTORS.keys.roots[name].publicKeySpkiDerBase64, name);
            assert.equal(VECTORS.keys.roots[name].rootId, RESPONSE_VECTORS.keys.roots[name].rootId, name);
        }
    });

    for (const [shape, toShape] of Object.entries(SHAPES)) {
        describe(`headers as a ${shape}`, () => {
            for (const vector of VECTORS.cases) {
                it(`${vector.name} → ${vector.expected.valid ? 'valid' : vector.expected.reason}`, () => {
                    const verdict = verdictOf(() => verifyWebhookDelivery(bodyOf(vector), toShape(vector.verify.headers), optionsOf(vector)));
                    assert.deepEqual(verdict, vector.expected);
                });
            }
        });
    }

    describe('mode "either" with a secret gives the same verdict: the Vaultody signature decides when present', () => {
        for (const vector of VECTORS.cases) {
            it(vector.name, () => {
                const run = () => verifyWebhookDelivery(bodyOf(vector), vector.verify.headers, optionsOf(vector, { mode: 'either', secrets: SECRET }));
                assert.deepEqual(verdictOf(run), vector.expected);
                // Only the delivery with none of the headers is judged by X-Signature, which it lacks too.
                const scheme = vector.name === 'missing_all' ? 'hmac' : 'vaultody';
                if (vector.expected.valid) {
                    const result = run();
                    assert.equal(result.scheme, scheme);
                    assert.equal(result.secretIndex, null);
                } else {
                    assert.throws(run, error => error.scheme === scheme);
                }
            });
        }
    });
});

describe('the Vaultody signature: what the vectors do not cover', () => {
    const VALID = caseNamed('valid_current_root');
    const POD_KEY = crypto.createPrivateKey(VECTORS.keys.podKeys[VALID.signed.signingPod].privateKeyPkcs8Pem);

    /** The headers Vaultody would send for this body: pod key 1 under the certificates of valid_current_root. */
    function signed(body, { webhookId = VALID.signed.webhookId, idempotencyKey = VALID.signed.idempotencyKey } = {}) {
        const ts = String(VALID.signed.ts);
        const hash = crypto.createHash('sha256').update(body).digest('hex');
        const message = Buffer.from(['vaultody-webhook-v1', ts, webhookId, idempotencyKey, hash].join('\n'), 'ascii');

        return {
            'X-Vaultody-Signature-Version': '1',
            'X-Vaultody-Timestamp': ts,
            'X-Vaultody-Signature': crypto.sign(null, message, POD_KEY).toString('base64'),
            'X-Vaultody-Cert': VALID.verify.headers['X-Vaultody-Cert'],
            'X-Vaultody-Webhook-Id': webhookId,
            'X-Vaultody-Idempotency-Key': idempotencyKey,
        };
    }

    it('returns which signature passed, with the certificate chain', () => {
        assert.deepEqual(verifyWebhookDelivery(bodyOf(VALID), VALID.verify.headers, optionsOf(VALID)), {
            valid: true, scheme: 'vaultody', secretIndex: null, ...VALID.expected.result, vaultodySignatureError: null,
        });
    });

    it('the tolerance is an option: a delivery sent again 30 minutes later passes with 1800 seconds', () => {
        const replay = caseNamed('replay_after_30_minutes');
        assert.equal(verdictOf(() => verifyWebhookDelivery(bodyOf(replay), replay.verify.headers, optionsOf(replay))).reason, 'stale');
        assert.equal(verdictOf(() => verifyWebhookDelivery(bodyOf(replay), replay.verify.headers, optionsOf(replay, { toleranceSeconds: 1800 }))).valid, true);
    });

    it('takes a string body and a Date for now', () => {
        const result = verifyWebhookDelivery(bodyOf(VALID).toString('utf8'), VALID.verify.headers, optionsOf(VALID, { now: new Date(VALID.verify.now * 1000) }));
        assert.equal(result.webhookKeyId, VALID.expected.result.webhookKeyId);
    });

    it('refuses a body that is not UTF-8 JSON, even when the signature over it verifies', () => {
        const json = Buffer.from(JSON.stringify({ webhookId: VALID.signed.webhookId, idempotencyKey: VALID.signed.idempotencyKey }));
        assert.equal(verdictOf(() => verifyWebhookDelivery(json, signed(json), optionsOf(VALID))).valid, true);
        for (const body of [Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), json]), Buffer.concat([json.subarray(0, -1), Buffer.from([0xff, 0x7d])]), Buffer.from('[]')]) {
            assert.deepEqual(verdictOf(() => verifyWebhookDelivery(body, signed(body), optionsOf(VALID))), { valid: false, reason: 'invalid' });
        }
    });

    it('mode "either": a Vaultody signature that fails falls back to a valid X-Signature, and says why', () => {
        for (const name of ['stale_too_old', 'pod_cert_expired', 'unknown_root', 'version_2', 'tampered_signature', 'wrong_webhook']) {
            const vector = caseNamed(name);
            const body = bodyOf(vector);
            const headers = { ...vector.verify.headers, 'X-Signature': hmacOf(body) };
            const options = optionsOf(vector, { mode: 'either', secrets: ['other secret', SECRET] });
            if (name === 'wrong_webhook') {
                // expectedWebhookIds holds for X-Signature too, so the Vaultody failure is the one reported.
                assert.throws(() => verifyWebhookDelivery(body, headers, options), { reason: 'wrong_webhook', scheme: 'vaultody' });
                continue;
            }
            const result = verifyWebhookDelivery(body, headers, options);
            assert.equal(result.scheme, 'hmac', name);
            assert.equal(result.secretIndex, 1, name);
            assert.ok(result.vaultodySignatureError instanceof WebhookSignatureError, name);
            assert.equal(result.vaultodySignatureError.reason, vector.expected.reason, name);
            assert.equal(result.vaultodySignatureError.scheme, 'vaultody', name);
            assert.equal(typeof result.vaultodySignatureError.detail, 'string', name);
        }
        // One header left over is enough to be judged by the Vaultody signature first.
        const body = bodyOf(VALID);
        const one = { 'X-Signature': hmacOf(body), 'X-Vaultody-Webhook-Id': VALID.signed.webhookId };
        assert.equal(verifyWebhookDelivery(body, one, { secrets: SECRET }).vaultodySignatureError.reason, 'missing');
    });

    it('mode "either": when X-Signature fails too, the Vaultody failure is thrown', () => {
        const stale = caseNamed('stale_too_old');
        const body = bodyOf(stale);
        const options = optionsOf(stale, { mode: 'either', secrets: SECRET });
        for (const headers of [stale.verify.headers, { ...stale.verify.headers, 'X-Signature': hmacOf(`${body} `) }, { ...stale.verify.headers, 'X-Signature': 'x' }]) {
            assert.throws(() => verifyWebhookDelivery(body, headers, options), { reason: 'stale', scheme: 'vaultody' });
        }
    });

    it('mode "vaultody" stays strict: no fallback, with or without a secret', () => {
        const stale = caseNamed('stale_too_old');
        const body = bodyOf(stale);
        const headers = { ...stale.verify.headers, 'X-Signature': hmacOf(body) };
        for (const extra of [{ mode: 'vaultody', secrets: SECRET }, { mode: undefined }]) {
            assert.throws(() => verifyWebhookDelivery(body, headers, optionsOf(stale, extra)), { reason: 'stale', scheme: 'vaultody' });
        }
    });

    it('mode "either": a delivery without any X-Vaultody-* header is judged by X-Signature, and needs no root', () => {
        const body = bodyOf(VALID);
        const headers = { ...withoutVaultodyHeaders(VALID.verify.headers), 'X-Signature': hmacOf(body), 'X-Vaultody-Cert': '' };
        const options = { mode: 'either', secrets: ['other secret', SECRET], roots: { current: '', next: '' } };
        assert.deepEqual(verifyWebhookDelivery(body, headers, options), {
            valid: true, scheme: 'hmac', secretIndex: 1, webhookId: null, idempotencyKey: null, timestamp: null, rootId: null, webhookKeyId: null, podKeyId: null,
            vaultodySignatureError: null,
        });
        assert.throws(() => verifyWebhookDelivery(`${body} `, headers, options), { reason: 'mismatch', scheme: 'hmac' });
        assert.throws(() => verifyWebhookDelivery(body, {}, options), { reason: 'missing', scheme: 'hmac' });
        // The default with secrets is "either"
        assert.equal(verifyWebhookDelivery(body, headers, { secrets: SECRET }).scheme, 'hmac');
    });

    it('mode "vaultody" (the default without secrets) refuses a delivery with X-Signature only', () => {
        const body = bodyOf(VALID);
        const headers = { 'X-Signature': hmacOf(body) };
        for (const options of [{}, { mode: 'vaultody', secrets: SECRET }]) {
            assert.throws(() => verifyWebhookDelivery(body, headers, options), { reason: 'missing', scheme: 'vaultody' });
        }
    });

    it('mode "hmac" ignores the X-Vaultody-* headers and is verifyWebhookSignature with the delivery fields', () => {
        const stale = caseNamed('stale_too_old');
        const body = bodyOf(stale);
        const headers = { ...stale.verify.headers, 'X-Signature': hmacOf(body) };
        assert.equal(verifyWebhookDelivery(body, headers, { mode: 'hmac', secrets: SECRET }).secretIndex, 0);
        assert.deepEqual(verifyWebhookSignature(body, headers, SECRET), { valid: true, secretIndex: 0 });
    });

    it('expectedWebhookIds applies to X-Signature too', () => {
        const body = bodyOf(VALID);
        const headers = { 'X-Signature': hmacOf(body) };
        assert.equal(verifyWebhookDelivery(body, headers, { secrets: SECRET, expectedWebhookIds: VALID.signed.webhookId }).scheme, 'hmac');
        assert.throws(() => verifyWebhookDelivery(body, headers, { secrets: SECRET, expectedWebhookIds: ['another'] }), { reason: 'wrong_webhook', scheme: 'hmac' });
    });

    it('a signed delivery with no root keys is a setup error, not a verdict', () => {
        assert.throws(() => verifyWebhookDelivery(bodyOf(VALID), VALID.verify.headers, optionsOf(VALID, { roots: { current: '', next: '' } })), ConfigurationError);
        assert.throws(() => verifyWebhookDelivery(bodyOf(VALID), VALID.verify.headers, optionsOf(VALID, { roots: 'not a key' })), ConfigurationError);
    });

    it('refuses wrong options and a parsed body', () => {
        const body = bodyOf(VALID);
        const { headers } = VALID.verify;
        assert.throws(() => verifyWebhookDelivery(body, headers, { mode: 'strict' }), TypeError);
        assert.throws(() => verifyWebhookDelivery(body, headers, { tolerance: 600 }), TypeError);
        assert.throws(() => verifyWebhookDelivery(body, headers, { toleranceSeconds: -1 }), TypeError);
        assert.throws(() => verifyWebhookDelivery(body, headers, { now: Date.now() }), TypeError);
        assert.throws(() => verifyWebhookDelivery(body, headers, { expectedWebhookIds: [] }), TypeError);
        assert.throws(() => verifyWebhookDelivery(JSON.parse(body), headers, optionsOf(VALID)), TypeError);
        assert.throws(() => verifyWebhookDelivery(body, null, optionsOf(VALID)), TypeError);
        for (const mode of ['either', 'hmac']) {
            assert.throws(() => verifyWebhookDelivery(body, headers, { mode }), ConfigurationError);
        }
        assert.throws(() => verifyWebhookDelivery(body, headers, { mode: 'vaultody', secrets: [''] }), ConfigurationError);
    });

    it('names the six headers it reads', () => {
        assert.deepEqual(Object.values(VAULTODY_HEADERS).sort(), Object.keys(VALID.signed.headers).map(name => name.toLowerCase()).sort());
    });
});
