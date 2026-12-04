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

// Mode "vaultody" needs the receiver's webhook ids: a case that names none is received by the webhook it was
// signed for.
const optionsOf = (vector, extra = {}) => {
    const options = {
        mode: 'vaultody',
        roots: vector.verify.pinnedRoots.map(rootPem),
        now: vector.verify.now,
        toleranceSeconds: VECTORS.verifier.toleranceSeconds,
        ...(vector.verify.expectedWebhookIds === undefined ? {} : { expectedWebhookIds: vector.verify.expectedWebhookIds }),
        ...extra,
    };
    if (options.mode === 'vaultody' && options.expectedWebhookIds === undefined) {
        options.expectedWebhookIds = [vector.signed.webhookId];
    }

    return options;
};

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

    describe('mode "either" requires X-Signature with the receiver\'s secret as well', () => {
        for (const vector of VECTORS.cases) {
            it(vector.name, () => {
                const body = bodyOf(vector);
                const either = { mode: 'either', secrets: SECRET };
                const options = { ...optionsOf(vector, either), ...(vector.verify.expectedWebhookIds === undefined ? { expectedWebhookIds: undefined } : {}) };
                const withHmac = { ...vector.verify.headers, 'X-Signature': hmacOf(body) };
                if (vector.expected.valid) {
                    // Both signatures verify: the same verdict, and the secret that matched.
                    const result = verifyWebhookDelivery(body, withHmac, options);
                    assert.deepEqual(verdictOf(() => result), vector.expected);
                    assert.equal(result.scheme, 'vaultody');
                    assert.equal(result.secretIndex, 0);
                    // A genuine Vaultody signature alone is not enough (valid_with_other_headers carries an
                    // X-Signature of its own, made with another secret).
                    const withoutHmac = Object.fromEntries(Object.entries(vector.verify.headers).filter(([name]) => name.toLowerCase() !== 'x-signature'));
                    assert.throws(() => verifyWebhookDelivery(body, withoutHmac, options), { reason: 'missing', scheme: 'hmac' });
                } else {
                    // Without X-Signature the Vaultody failure is thrown: only the delivery with none of its headers is
                    // judged by X-Signature, which it lacks too.
                    const scheme = vector.name === 'missing_all' ? 'hmac' : 'vaultody';
                    assert.throws(() => verifyWebhookDelivery(body, vector.verify.headers, options), error => error instanceof WebhookSignatureError && error.reason === vector.expected.reason && error.scheme === scheme);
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
        for (const extra of [{ mode: 'vaultody', secrets: SECRET }, { mode: 'vaultody' }]) {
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

    it('mode "vaultody" refuses a delivery with X-Signature only', () => {
        const body = bodyOf(VALID);
        const headers = { 'X-Signature': hmacOf(body) };
        for (const options of [{ mode: 'vaultody', expectedWebhookIds: VALID.signed.webhookId }, { mode: 'vaultody', secrets: SECRET, expectedWebhookIds: VALID.signed.webhookId }]) {
            assert.throws(() => verifyWebhookDelivery(body, headers, options), { reason: 'missing', scheme: 'vaultody' });
        }
    });

    describe('a genuine delivery for another customer\'s webhook, sent on to this receiver within the tolerance', () => {
        // Customer A receives a genuine signed delivery for its own webhook and sends the same bytes and headers, its
        // own X-Signature included, to customer B's endpoint. The Vaultody signature names no receiver, so it verifies.
        const body = bodyOf(VALID);
        const replayed = { ...VALID.verify.headers, 'X-Signature': crypto.createHmac('sha256', 'secret of customer A').update(body).digest('hex') };
        const atB = { roots: VALID.verify.pinnedRoots.map(rootPem), now: VALID.verify.now };

        it('the Vaultody signature itself verifies: that is the problem', () => {
            assert.equal(verifyWebhookDelivery(body, replayed, { ...atB, mode: 'vaultody', expectedWebhookIds: VALID.signed.webhookId }).scheme, 'vaultody');
        });

        it('the default mode refuses it: X-Signature does not verify with B\'s secret', () => {
            assert.throws(() => verifyWebhookDelivery(body, replayed, { ...atB, secrets: 'secret of customer B' }), { reason: 'mismatch', scheme: 'hmac' });
            assert.throws(() => verifyWebhookDelivery(body, replayed, { ...atB, mode: 'either', secrets: ['secret of customer B', 'old secret of B'] }), { reason: 'mismatch', scheme: 'hmac' });
            // Without A's X-Signature, it is missing.
            assert.throws(() => verifyWebhookDelivery(body, VALID.verify.headers, { ...atB, secrets: 'secret of customer B' }), { reason: 'missing', scheme: 'hmac' });
        });

        it('mode "vaultody" refuses it: its webhook id is not one of B\'s', () => {
            for (const expectedWebhookIds of ['webhook of customer B', ['webhook of customer B', 'another webhook of B']]) {
                assert.throws(() => verifyWebhookDelivery(body, replayed, { ...atB, mode: 'vaultody', expectedWebhookIds }), { reason: 'wrong_webhook', scheme: 'vaultody' });
            }
        });

        it('neither mode can be called without what ties a delivery to its receiver', () => {
            // No secret: the default mode needs one, as webhooks were checked before the Vaultody signature.
            for (const options of [{}, atB, { ...atB, mode: 'either' }, { ...atB, expectedWebhookIds: 'webhook of customer B' }]) {
                assert.throws(() => verifyWebhookDelivery(body, replayed, options), ConfigurationError);
            }
            // Mode "vaultody" without the receiver's webhook ids, with or without a secret.
            for (const expectedWebhookIds of [undefined, null, [], '', [''], [undefined]]) {
                for (const secrets of [undefined, 'secret of customer B']) {
                    assert.throws(() => verifyWebhookDelivery(body, replayed, { ...atB, mode: 'vaultody', secrets, expectedWebhookIds }), ConfigurationError);
                }
            }
        });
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
        assert.throws(() => verifyWebhookDelivery(body, headers, { secrets: SECRET, toleranceSeconds: -1 }), TypeError);
        assert.throws(() => verifyWebhookDelivery(body, headers, { secrets: SECRET, now: Date.now() }), TypeError);
        assert.throws(() => verifyWebhookDelivery(body, headers, { secrets: SECRET, expectedWebhookIds: [] }), ConfigurationError);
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
