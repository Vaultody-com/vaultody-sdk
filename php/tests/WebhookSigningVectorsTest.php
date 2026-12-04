<?php

declare(strict_types=1);

// test-vectors/webhook-signing-v1.json: the Vaultody signature on webhook deliveries (X-Vaultody-*). Every case must
// come out exactly as Vaultody's signer says: same verdict, same reason, and for a valid one the same ids. Then the
// same cases through the client's webhook helper, against the client's roots.

use Vaultody\Sdk\Exception\ConfigurationError as SdkConfigurationError;
use Vaultody\Sdk\Exception\WebhookSignatureError as SdkWebhookSignatureError;
use Vaultody\Sdk\Vaultody;
use Vaultody\Sdk\Verify\ConfigurationError;
use Vaultody\Sdk\Verify\ResponseVerifier;
use Vaultody\Sdk\Verify\Webhook;
use Vaultody\Sdk\Verify\WebhookSignatureError;
use Vaultody\Sdk\Webhooks;

require_once __DIR__ . '/support/RecordingLogger.php';

$vectors = vectors('webhook-signing-v1.json');
const WEBHOOK_SIGNING_SECRET = 'TEST-ONLY webhook signing secret A';

$signingRoot = static fn (string $name): string => spki_pem($vectors['keys']['roots'][$name]['publicKeySpkiDerBase64']);
$caseNamed = static function (string $name) use ($vectors): array {
    foreach ($vectors['cases'] as $vector) {
        if ($vector['name'] === $name) {
            return $vector;
        }
    }
    throw new RuntimeException('no vector named ' . $name);
};
$bodyOf = static fn (array $vector): string => (string) base64_decode($vector['verify']['bodyBase64'], true);
$optionsOf = static function (array $vector, array $extra = []) use ($vectors, $signingRoot): array {
    $options = [
        'mode' => 'vaultody',
        'roots' => array_map($signingRoot, $vector['verify']['pinnedRoots']),
        'now' => $vector['verify']['now'],
        'toleranceSeconds' => $vectors['verifier']['toleranceSeconds'],
    ];
    if (array_key_exists('expectedWebhookIds', $vector['verify'])) {
        $options['expectedWebhookIds'] = $vector['verify']['expectedWebhookIds'];
    }
    $options = $extra + $options;
    // Mode "vaultody" needs the receiver's webhook ids: a case that names none is received by the webhook it was
    // signed for.
    if ($options['mode'] === 'vaultody' && !array_key_exists('expectedWebhookIds', $options)) {
        $options['expectedWebhookIds'] = [$vector['signed']['webhookId']];
    }

    return $options;
};
// The headers without X-Signature: valid_with_other_headers carries one of its own, made with another secret.
$withoutHmac = static fn (array $headers): array => array_filter($headers, static fn (string $name): bool => strtolower($name) !== 'x-signature', ARRAY_FILTER_USE_KEY);
// A verification in the vectors' own shape. Only a WebhookSignatureError counts as a verdict.
$verdict = static function (callable $run): array {
    try {
        $result = $run();
    } catch (WebhookSignatureError $error) {
        return ['valid' => false, 'reason' => $error->reason];
    }

    return ['valid' => true, 'result' => [
        'webhookId' => $result['webhookId'],
        'idempotencyKey' => $result['idempotencyKey'],
        'timestamp' => $result['timestamp'],
        'rootId' => $result['rootId'],
        'webhookKeyId' => $result['webhookKeyId'],
        'podKeyId' => $result['podKeyId'],
    ]];
};
// The transport collects every header as a list of values, under its lower-case name.
$asLists = static function (array $headers): array {
    $lists = [];
    foreach ($headers as $name => $value) {
        $lists[strtolower((string) $name)][] = $value;
    }

    return $lists;
};
$hmacOf = static fn (string $body): string => hash_hmac('sha256', $body, WEBHOOK_SIGNING_SECRET);

$tests = [
    'webhook-signing-v1.json is the v1 format, with the limits this verifier applies' => static function () use ($vectors): void {
        check($vectors['format'] === 'vaultody signed webhook deliveries, wire format v1', 'format');
        check($vectors['verifier']['toleranceSeconds'] === Webhook::DEFAULT_TOLERANCE_SECONDS, 'tolerance');
        check($vectors['verifier']['maxKeyCertificateLifetimeSeconds'] === Webhook::MAX_KEY_CERT_LIFETIME_SECONDS, 'key certificate lifetime');
        check($vectors['verifier']['maxPodCertificateLifetimeSeconds'] === ResponseVerifier::MAX_CERT_LIFETIME_SECONDS, 'pod certificate lifetime');
        $categories = array_unique(array_column($vectors['cases'], 'category'));
        foreach (['valid', 'tampered', 'ids', 'time', 'chain', 'certificate_form', 'header'] as $category) {
            check(in_array($category, $categories, true), 'no ' . $category . ' cases');
        }
    },
    'webhook-signing-v1.json pins the same test roots as v1.json: one chain of trust' => static function () use ($vectors): void {
        foreach ($vectors['keys']['roots'] as $name => $root) {
            check($root['publicKeySpkiDerBase64'] === vectors('v1.json')['keys']['roots'][$name]['publicKeySpkiDerBase64'], $name);
            check($root['rootId'] === vectors('v1.json')['keys']['roots'][$name]['rootId'], $name);
        }
    },
];

foreach ($vectors['cases'] as $vector) {
    $label = $vector['expected']['valid'] ? 'valid' : $vector['expected']['reason'];
    $tests['webhook-signing-v1.json ' . $vector['name'] . ' -> ' . $label] = static function () use ($vector, $verdict, $bodyOf, $optionsOf, $asLists, $hmacOf, $withoutHmac): void {
        $body = $bodyOf($vector);
        $headers = $vector['verify']['headers'];
        $actual = $verdict(static fn (): array => Webhook::verifyDelivery($body, $headers, $optionsOf($vector)));
        check($actual === $vector['expected'], 'got ' . json_encode($actual));
        $actual = $verdict(static fn (): array => Webhook::verifyDelivery($body, $asLists($headers), $optionsOf($vector)));
        check($actual === $vector['expected'], 'headers as lists: got ' . json_encode($actual));
        // Mode "either" requires X-Signature with the receiver's secret as well.
        $either = $optionsOf($vector, ['mode' => 'either', 'secrets' => WEBHOOK_SIGNING_SECRET]);
        if (!array_key_exists('expectedWebhookIds', $vector['verify'])) {
            unset($either['expectedWebhookIds']);
        }
        if ($vector['expected']['valid']) {
            // Both signatures verify: the same verdict, and the secret that matched.
            $both = static fn (): array => Webhook::verifyDelivery($body, $withoutHmac($headers) + ['X-Signature' => $hmacOf($body)], $either);
            check($verdict($both) === $vector['expected'], 'either');
            check($both()['scheme'] === 'vaultody' && $both()['secretIndex'] === 0, 'either scheme');
            // A genuine Vaultody signature alone is not enough.
            $error = thrown(static fn () => Webhook::verifyDelivery($body, $withoutHmac($headers), $either), WebhookSignatureError::class);
            check($error->reason === 'missing' && $error->scheme === 'hmac', 'either without X-Signature: ' . $error->reason);
        } else {
            // Without X-Signature the Vaultody failure is thrown: only the delivery with none of its headers is judged
            // by X-Signature, which it lacks too.
            $error = thrown(static fn () => Webhook::verifyDelivery($body, $headers, $either), WebhookSignatureError::class);
            $scheme = $vector['name'] === 'missing_all' ? 'hmac' : 'vaultody';
            check($error->reason === $vector['expected']['reason'] && $error->scheme === $scheme, 'either error: ' . $error->reason . ' ' . $error->scheme);
        }
    };
    $tests['webhook-signing-v1.json ' . $vector['name'] . ' (client webhooks) -> ' . $label] = static function () use ($vector, $bodyOf, $signingRoot): void {
        $client = new Vaultody([
            'apiKey' => 'TEST-ONLY-key', 'apiSecret' => base64_encode('TEST-ONLY secret'), 'passphrase' => 'TEST-ONLY passphrase',
            'roots' => array_map($signingRoot, $vector['verify']['pinnedRoots']),
        ]);
        // Mode "vaultody" needs the receiver's webhook ids: a case that names none is received by the webhook it was
        // signed for.
        $options = [
            'now' => $vector['verify']['now'],
            'mode' => 'vaultody',
            'expectedWebhookIds' => $vector['verify']['expectedWebhookIds'] ?? [$vector['signed']['webhookId']],
        ];
        $body = $bodyOf($vector);
        $run = static fn () => $client->webhooks->verify($body, $vector['verify']['headers'], null, $options);
        if ($vector['expected']['valid']) {
            $event = $run();
            $expected = $vector['expected']['result'];
            check($event->scheme === 'vaultody' && $event->timestamp === $expected['timestamp'] && $event->secretIndex === null, 'scheme and time');
            check($event->webhookId === $expected['webhookId'] && $event->idempotencyKey === $expected['idempotencyKey'], 'ids');
            check($event->event === json_decode($body, true)['data']['event'], 'event');
        } else {
            $error = thrown($run, SdkWebhookSignatureError::class);
            check($error->reason === $vector['expected']['reason'] && $error->scheme === 'vaultody', 'got ' . $error->reason . ' ' . $error->scheme);
        }
    };
}

$valid = $caseNamed('valid_current_root');

$tests['webhook-signing: a valid delivery names the chain, and which signature passed'] = static function () use ($valid, $bodyOf, $optionsOf): void {
    $result = Webhook::verifyDelivery($bodyOf($valid), $valid['verify']['headers'], $optionsOf($valid));
    check($result === ['valid' => true, 'scheme' => 'vaultody', 'secretIndex' => null] + $valid['expected']['result'] + ['vaultodySignatureError' => null], json_encode($result));
};

$tests['webhook-signing: the tolerance is an option'] = static function () use ($caseNamed, $verdict, $bodyOf, $optionsOf): void {
    $replay = $caseNamed('replay_after_30_minutes');
    check($verdict(static fn (): array => Webhook::verifyDelivery($bodyOf($replay), $replay['verify']['headers'], $optionsOf($replay)))['reason'] === 'stale', 'stale');
    $result = Webhook::verifyDelivery($bodyOf($replay), $replay['verify']['headers'], $optionsOf($replay, ['toleranceSeconds' => 1800, 'now' => new DateTimeImmutable('@' . $replay['verify']['now'])]));
    check($result['scheme'] === 'vaultody', 'valid with 1800 seconds');
};

$tests['webhook-signing: the body must be a UTF-8 JSON object, even when the signature over it verifies'] = static function () use ($vectors, $valid, $verdict, $optionsOf): void {
    // The pod key of valid_current_root, from its published test-only seed.
    $pod = $vectors['keys']['podKeys'][$valid['signed']['signingPod']];
    $keyPair = sodium_crypto_sign_seed_keypair((string) hex2bin($pod['seedHex']));
    check(base64_encode(sodium_crypto_sign_publickey($keyPair)) === $pod['publicKeyBase64'], 'pod key');
    $secretKey = sodium_crypto_sign_secretkey($keyPair);
    $signed = static function (string $body) use ($valid, $secretKey): array {
        $ts = (string) $valid['signed']['ts'];
        $message = implode("\n", ['vaultody-webhook-v1', $ts, $valid['signed']['webhookId'], $valid['signed']['idempotencyKey'], hash('sha256', $body)]);

        return [
            'X-Vaultody-Signature-Version' => '1',
            'X-Vaultody-Timestamp' => $ts,
            'X-Vaultody-Signature' => base64_encode(sodium_crypto_sign_detached($message, $secretKey)),
            'X-Vaultody-Cert' => $valid['verify']['headers']['X-Vaultody-Cert'],
            'X-Vaultody-Webhook-Id' => $valid['signed']['webhookId'],
            'X-Vaultody-Idempotency-Key' => $valid['signed']['idempotencyKey'],
        ];
    };
    $json = (string) json_encode(['webhookId' => $valid['signed']['webhookId'], 'idempotencyKey' => $valid['signed']['idempotencyKey']]);
    check(Webhook::verifyDelivery($json, $signed($json), $optionsOf($valid))['scheme'] === 'vaultody', 'a signed JSON object');
    foreach (["\xef\xbb\xbf" . $json, substr($json, 0, -1) . "\xff}", '[]', substr($json, 0, -1) . ',"x":NaN}'] as $body) {
        check($verdict(static fn (): array => Webhook::verifyDelivery($body, $signed($body), $optionsOf($valid))) === ['valid' => false, 'reason' => 'invalid'], 'refused: ' . bin2hex(substr($body, 0, 4)));
    }
};

$tests['webhook-signing: mode "either" falls back to a valid X-Signature when the Vaultody signature fails, and says why'] = static function () use ($caseNamed, $bodyOf, $optionsOf, $hmacOf): void {
    foreach (['stale_too_old', 'pod_cert_expired', 'unknown_root', 'version_2', 'tampered_signature'] as $name) {
        $vector = $caseNamed($name);
        $body = $bodyOf($vector);
        $headers = $vector['verify']['headers'] + ['X-Signature' => $hmacOf($body)];
        $result = Webhook::verifyDelivery($body, $headers, $optionsOf($vector, ['mode' => 'either', 'secrets' => ['other secret', WEBHOOK_SIGNING_SECRET]]));
        check($result['scheme'] === 'hmac' && $result['secretIndex'] === 1 && $result['timestamp'] === null, $name . ': accepted as hmac');
        $failure = $result['vaultodySignatureError'];
        check($failure instanceof WebhookSignatureError && $failure->reason === $vector['expected']['reason'] && $failure->scheme === 'vaultody' && $failure->detail !== '', $name . ': the reason');
    }
    // One header left over is enough to be judged by the Vaultody signature first.
    $body = $bodyOf($caseNamed('stale_too_old'));
    $result = Webhook::verifyDelivery($body, ['X-Signature' => $hmacOf($body), 'X-Vaultody-Webhook-Id' => 'x'], ['secrets' => WEBHOOK_SIGNING_SECRET]);
    check($result['vaultodySignatureError']?->reason === 'missing', 'one header');
};

$tests['webhook-signing: mode "either" throws the Vaultody failure when X-Signature fails too; "vaultody" never falls back'] = static function () use ($caseNamed, $bodyOf, $optionsOf, $hmacOf): void {
    $stale = $caseNamed('stale_too_old');
    $body = $bodyOf($stale);
    foreach ([[], ['X-Signature' => $hmacOf($body . ' ')], ['X-Signature' => 'x']] as $extra) {
        $error = thrown(static fn () => Webhook::verifyDelivery($body, $stale['verify']['headers'] + $extra, $optionsOf($stale, ['mode' => 'either', 'secrets' => WEBHOOK_SIGNING_SECRET])), WebhookSignatureError::class);
        check($error->reason === 'stale' && $error->scheme === 'vaultody', 'either: ' . json_encode($extra));
    }
    // expectedWebhookIds holds for X-Signature too, so a delivery for another webhook stays refused.
    $wrong = $caseNamed('wrong_webhook');
    $error = thrown(static fn () => Webhook::verifyDelivery($bodyOf($wrong), $wrong['verify']['headers'] + ['X-Signature' => $hmacOf($bodyOf($wrong))], $optionsOf($wrong, ['mode' => 'either', 'secrets' => WEBHOOK_SIGNING_SECRET])), WebhookSignatureError::class);
    check($error->reason === 'wrong_webhook' && $error->scheme === 'vaultody', 'wrong webhook');
    $headers = $stale['verify']['headers'] + ['X-Signature' => $hmacOf($body)];
    foreach ([['secrets' => WEBHOOK_SIGNING_SECRET], []] as $extra) {
        $error = thrown(static fn () => Webhook::verifyDelivery($body, $headers, $optionsOf($stale, $extra)), WebhookSignatureError::class);
        check($error->reason === 'stale' && $error->scheme === 'vaultody', 'vaultody: ' . json_encode(array_keys($extra)));
    }
};

$tests['webhook-signing: the client accepts the fallback with vaultodySignatureError and one warning through its logger'] = static function () use ($caseNamed, $bodyOf, $hmacOf, $signingRoot): void {
    $stale = $caseNamed('stale_too_old');
    $logger = new RecordingLogger();
    $client = new Vaultody([
        'apiKey' => 'TEST-ONLY-key', 'apiSecret' => base64_encode('TEST-ONLY secret'), 'passphrase' => 'TEST-ONLY passphrase',
        'roots' => array_map($signingRoot, $stale['verify']['pinnedRoots']), 'logger' => $logger,
    ]);
    $body = $bodyOf($stale);
    $signed = $stale['verify']['headers'] + ['X-Signature' => $hmacOf($body)];
    $now = ['now' => $stale['verify']['now']];
    $event = $client->webhooks->verify($body, $signed, WEBHOOK_SIGNING_SECRET, $now);
    check($event->scheme === 'hmac' && $event->secretIndex === 0 && $event->timestamp === null, 'accepted as hmac');
    $failure = $event->vaultodySignatureError;
    check($failure instanceof SdkWebhookSignatureError && $failure->reason === 'stale' && $failure->scheme === 'vaultody', 'the reason');
    check(count($logger->warnings) === 1, 'one warning: ' . json_encode($logger->warnings));
    check(str_starts_with($logger->warnings[0], sprintf('Vaultody webhook delivery %s/%s accepted by X-Signature: its Vaultody signature failed (stale: ', $event->webhookId, $event->idempotencyKey)), $logger->warnings[0]);
    $logger->warnings = [];
    // X-Signature wrong too: the Vaultody reason. Mode "vaultody", with or without a secret: no fallback.
    $vaultody = ['mode' => 'vaultody', 'expectedWebhookIds' => [$stale['signed']['webhookId']]];
    foreach ([['another secret', []], [null, $vaultody], [WEBHOOK_SIGNING_SECRET, $vaultody]] as [$secrets, $options]) {
        $error = thrown(static fn () => $client->webhooks->verify($body, $signed, $secrets, $now + $options), SdkWebhookSignatureError::class);
        check($error->reason === 'stale' && $error->scheme === 'vaultody', 'refused: ' . json_encode([$secrets, $options]));
    }
    check($logger->warnings === [], 'no warning for a refusal');
};

$tests['webhook-signing: mode "either" judges a delivery without X-Vaultody-* headers by X-Signature, with no root needed'] = static function () use ($valid, $bodyOf, $hmacOf): void {
    $body = $bodyOf($valid);
    $headers = ['Content-Type' => 'application/json', 'X-Signature' => $hmacOf($body), 'X-Vaultody-Cert' => ''];
    $options = ['mode' => 'either', 'secrets' => ['other secret', WEBHOOK_SIGNING_SECRET], 'roots' => ['current' => '', 'next' => '']];
    check(Webhook::verifyDelivery($body, $headers, $options) === [
        'valid' => true, 'scheme' => 'hmac', 'secretIndex' => 1, 'webhookId' => null, 'idempotencyKey' => null, 'timestamp' => null,
        'rootId' => null, 'webhookKeyId' => null, 'podKeyId' => null, 'vaultodySignatureError' => null,
    ], 'hmac result');
    $error = thrown(static fn () => Webhook::verifyDelivery($body . ' ', $headers, $options), WebhookSignatureError::class);
    check($error->reason === 'mismatch' && $error->scheme === 'hmac', 'mismatch');
    $error = thrown(static fn () => Webhook::verifyDelivery($body, [], $options), WebhookSignatureError::class);
    check($error->reason === 'missing' && $error->scheme === 'hmac', 'missing');
    check(Webhook::verifyDelivery($body, $headers, ['secrets' => WEBHOOK_SIGNING_SECRET])['scheme'] === 'hmac', 'either is the default with secrets');
};

$tests['webhook-signing: mode "vaultody" refuses X-Signature alone; "hmac" ignores the X-Vaultody-* headers'] = static function () use ($valid, $caseNamed, $bodyOf, $hmacOf): void {
    $body = $bodyOf($valid);
    $mine = ['mode' => 'vaultody', 'expectedWebhookIds' => $valid['signed']['webhookId']];
    foreach ([$mine, $mine + ['secrets' => WEBHOOK_SIGNING_SECRET]] as $options) {
        $error = thrown(static fn () => Webhook::verifyDelivery($body, ['X-Signature' => $hmacOf($body)], $options), WebhookSignatureError::class);
        check($error->reason === 'missing' && $error->scheme === 'vaultody', 'vaultody only');
    }
    $stale = $caseNamed('stale_too_old');
    $headers = $stale['verify']['headers'] + ['X-Signature' => $hmacOf($bodyOf($stale))];
    check(Webhook::verifyDelivery($bodyOf($stale), $headers, ['mode' => 'hmac', 'secrets' => WEBHOOK_SIGNING_SECRET])['secretIndex'] === 0, 'hmac');
};

$tests['webhook-signing: expectedWebhookIds applies to X-Signature too'] = static function () use ($valid, $bodyOf, $hmacOf): void {
    $body = $bodyOf($valid);
    $headers = ['X-Signature' => $hmacOf($body)];
    check(Webhook::verifyDelivery($body, $headers, ['secrets' => WEBHOOK_SIGNING_SECRET, 'expectedWebhookIds' => $valid['signed']['webhookId']])['scheme'] === 'hmac', 'own webhook');
    $error = thrown(static fn () => Webhook::verifyDelivery($body, $headers, ['secrets' => WEBHOOK_SIGNING_SECRET, 'expectedWebhookIds' => ['another']]), WebhookSignatureError::class);
    check($error->reason === 'wrong_webhook' && $error->scheme === 'hmac', 'another webhook');
};

// Customer A receives a genuine signed delivery for its own webhook and sends the same bytes and headers, its own
// X-Signature included, to customer B's endpoint. The Vaultody signature names no receiver, so it verifies.
$tests['webhook-signing: a genuine delivery for another customer\'s webhook, sent on to this receiver, is refused'] = static function () use ($valid, $bodyOf, $signingRoot): void {
    $body = $bodyOf($valid);
    $replayed = $valid['verify']['headers'] + ['X-Signature' => hash_hmac('sha256', $body, 'secret of customer A')];
    $atB = ['roots' => array_map($signingRoot, $valid['verify']['pinnedRoots']), 'now' => $valid['verify']['now']];
    // The Vaultody signature itself verifies: that is the problem.
    check(Webhook::verifyDelivery($body, $replayed, $atB + ['mode' => 'vaultody', 'expectedWebhookIds' => $valid['signed']['webhookId']])['scheme'] === 'vaultody', 'genuine');
    // The default mode: X-Signature does not verify with B's secret (missing without A's X-Signature).
    foreach ([['secrets' => 'secret of customer B'], ['mode' => 'either', 'secrets' => ['secret of customer B', 'old secret of B']]] as $options) {
        $error = thrown(static fn () => Webhook::verifyDelivery($body, $replayed, $atB + $options), WebhookSignatureError::class);
        check($error->reason === 'mismatch' && $error->scheme === 'hmac', 'default: ' . $error->reason);
        $error = thrown(static fn () => Webhook::verifyDelivery($body, $valid['verify']['headers'], $atB + $options), WebhookSignatureError::class);
        check($error->reason === 'missing' && $error->scheme === 'hmac', 'default without X-Signature: ' . $error->reason);
    }
    // Mode "vaultody": its webhook id is not one of B's.
    foreach (['webhook of customer B', ['webhook of customer B', 'another webhook of B']] as $ids) {
        $error = thrown(static fn () => Webhook::verifyDelivery($body, $replayed, $atB + ['mode' => 'vaultody', 'expectedWebhookIds' => $ids]), WebhookSignatureError::class);
        check($error->reason === 'wrong_webhook' && $error->scheme === 'vaultody', 'vaultody: ' . $error->reason);
    }
    // The client helper, the same.
    $client = new Webhooks($atB['roots']);
    $error = thrown(static fn () => $client->verify($body, $replayed, 'secret of customer B', ['now' => $atB['now']]), SdkWebhookSignatureError::class);
    check($error->reason === 'mismatch' && $error->scheme === 'hmac', 'client default');
    check($client->verify($body, $replayed, 'secret of customer A', ['now' => $atB['now']])->scheme === 'vaultody', 'A\'s own receiver');
    $error = thrown(static fn () => $client->verify($body, $replayed, null, ['now' => $atB['now'], 'mode' => 'vaultody', 'expectedWebhookIds' => ['webhook of customer B']]), SdkWebhookSignatureError::class);
    check($error->reason === 'wrong_webhook' && $error->scheme === 'vaultody', 'client vaultody');
};

$tests['webhook-signing: neither mode can be called without what ties a delivery to its receiver'] = static function () use ($valid, $bodyOf, $signingRoot): void {
    $body = $bodyOf($valid);
    $headers = $valid['verify']['headers'] + ['X-Signature' => hash_hmac('sha256', $body, 'secret of customer A')];
    $atB = ['roots' => array_map($signingRoot, $valid['verify']['pinnedRoots']), 'now' => $valid['verify']['now']];
    // No secret: the default mode needs one, as webhooks were checked before the Vaultody signature.
    foreach ([[], ['mode' => 'either'], ['expectedWebhookIds' => 'webhook of customer B']] as $options) {
        thrown(static fn () => Webhook::verifyDelivery($body, $headers, $atB + $options), ConfigurationError::class);
        thrown(static fn () => (new Webhooks($atB['roots']))->verify($body, $headers, null, ['now' => $atB['now']] + $options), SdkConfigurationError::class);
    }
    // Mode "vaultody" without the receiver's webhook ids, with or without a secret.
    foreach ([null, [], '', [''], [null], ['a' => 'webhook of customer B']] as $ids) {
        foreach ([null, 'secret of customer B'] as $secrets) {
            $options = ['mode' => 'vaultody', 'expectedWebhookIds' => $ids] + ($secrets === null ? [] : ['secrets' => $secrets]);
            thrown(static fn () => Webhook::verifyDelivery($body, $headers, $atB + $options), ConfigurationError::class);
            $error = thrown(static fn () => (new Webhooks($atB['roots']))->verify($body, $headers, $secrets, ['now' => $atB['now'], 'mode' => 'vaultody', 'expectedWebhookIds' => $ids]), SdkConfigurationError::class);
            check($error->code !== 'no_root_keys', 'a setup error of its own');
        }
    }
};

$tests['webhook-signing: setup errors and wrong options'] = static function () use ($valid, $bodyOf, $optionsOf): void {
    $body = $bodyOf($valid);
    $headers = $valid['verify']['headers'];
    thrown(static fn () => Webhook::verifyDelivery($body, $headers, $optionsOf($valid, ['roots' => ['current' => '', 'next' => '']])), ConfigurationError::class);
    thrown(static fn () => Webhook::verifyDelivery($body, $headers, $optionsOf($valid, ['roots' => 'not a key'])), ConfigurationError::class);
    foreach ([[], ['mode' => 'either'], ['mode' => 'hmac'], ['mode' => 'vaultody', 'secrets' => [''], 'expectedWebhookIds' => 'h'], ['secrets' => WEBHOOK_SIGNING_SECRET, 'expectedWebhookIds' => []]] as $options) {
        thrown(static fn () => Webhook::verifyDelivery($body, $headers, $options), ConfigurationError::class);
    }
    foreach ([['mode' => 'strict'], ['tolerance' => 600], ['secrets' => WEBHOOK_SIGNING_SECRET, 'toleranceSeconds' => -1], ['secrets' => WEBHOOK_SIGNING_SECRET, 'now' => 1794201002000]] as $options) {
        thrown(static fn () => Webhook::verifyDelivery($body, $headers, $options), InvalidArgumentException::class);
    }
    thrown(static fn () => Webhook::verifyDelivery(json_decode($body, true), $headers, $optionsOf($valid)), InvalidArgumentException::class);
};

$tests['webhook-signing: the client helper, its roots and its errors'] = static function () use ($valid, $caseNamed, $bodyOf, $signingRoot): void {
    $body = $bodyOf($valid);
    $headers = $valid['verify']['headers'];
    $now = ['now' => $valid['verify']['now'], 'mode' => 'vaultody', 'expectedWebhookIds' => [$valid['signed']['webhookId']]];
    // The embedded production root never signed a test delivery.
    $error = thrown(static fn () => (new Webhooks())->verify($body, $headers, null, $now), SdkWebhookSignatureError::class);
    check($error->reason === 'unknown_root' && $error->scheme === 'vaultody', 'embedded root');
    check((new Webhooks())->verify($body, $headers, null, $now + ['roots' => [$signingRoot('current')]])->scheme === 'vaultody', 'roots option');
    $replay = $caseNamed('replay_after_30_minutes');
    $options = ['roots' => [$signingRoot('current')], 'now' => $replay['verify']['now'], 'toleranceSeconds' => 1800, 'mode' => 'vaultody', 'expectedWebhookIds' => $replay['signed']['webhookId']];
    check((new Webhooks())->verify($bodyOf($replay), $replay['verify']['headers'], null, $options)->scheme === 'vaultody', 'tolerance');
    $error = thrown(static fn () => (new Webhooks([]))->verify($body, $headers, null, $now), SdkConfigurationError::class);
    check($error->code === 'no_root_keys', 'no root keys: ' . $error->code);
    thrown(static fn () => (new Webhooks())->verify($body, $headers, null, $now + ['roots' => 'not a key']), SdkConfigurationError::class);
    thrown(static fn () => (new Webhooks())->verify($body, $headers, null, ['mode' => 'hmac']), SdkConfigurationError::class);
    thrown(static fn () => (new Webhooks())->verify($body, $headers, [], $now), SdkConfigurationError::class);
    thrown(static fn () => (new Webhooks())->verify($body, $headers, null, ['secrets' => 'x']), InvalidArgumentException::class);
};

return $tests;
