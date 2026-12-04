<?php

declare(strict_types=1);

namespace Vaultody\Sdk;

use Vaultody\Sdk\Exception\ConfigurationError;
use Vaultody\Sdk\Exception\WebhookPayloadError;
use Vaultody\Sdk\Exception\WebhookSignatureError;
use Vaultody\Sdk\Verify\ConfigurationError as VerifyConfigurationError;
use Vaultody\Sdk\Verify\Root;
use Vaultody\Sdk\Verify\Roots;
use Vaultody\Sdk\Verify\Webhook;
use Vaultody\Sdk\Verify\WebhookSignatureError as VerifyWebhookSignatureError;

/**
 * Verifying webhook deliveries: the signature first, over the raw body, then the body is parsed.
 *
 *   $event = $vaultody->webhooks->verify(file_get_contents('php://input'), getallheaders(), $secret);
 *   // the Vaultody signature only: no secret, but your webhook ids
 *   $event = $vaultody->webhooks->verify(file_get_contents('php://input'), getallheaders(), null, [
 *       'mode' => 'vaultody', 'expectedWebhookIds' => [$webhookId],
 *   ]);
 *
 * Vaultody signs each delivery in two ways (Verify\Webhook says how): X-Signature, an HMAC with the webhook's signing
 * secret (test-vectors/webhook-v1.json), and the Vaultody signature, the X-Vaultody-* headers, which needs no secret: a
 * key certified through the same root as API responses signs the time of the attempt, the webhook id, the idempotency
 * key and a hash of the body (test-vectors/webhook-signing-v1.json). The Vaultody signature does not name the
 * receiver, so a genuine delivery to another customer's webhook, sent on to your endpoint within the tolerance,
 * verifies too: what ties a delivery to you is X-Signature with your secret, or the webhook id checked against your
 * own. The mode option says which one counts:
 *  - 'either' (the default; it needs the secrets): X-Signature must verify. When the delivery carries any of the
 *    Vaultody signature's headers, that signature is checked first: if it verifies too, the delivery is accepted as
 *    'vaultody'; if it fails, as 'hmac', with $vaultodySignatureError and one warning saying why (if X-Signature fails
 *    too, the Vaultody failure is thrown). This accepts nothing the secret alone would not, while a clock that is off
 *    or an ended certificate does not make you miss deliveries;
 *  - 'vaultody': the Vaultody signature only, for a receiver without the secret; it needs expectedWebhookIds;
 *  - 'hmac': X-Signature only.
 */
final class Webhooks
{
    /**
     * @param list<Root>|null $roots the roots the Vaultody signature is checked against: the client's roots option, or
     *        null for the ones this build embeds
     * @param (\Closure(string): void)|null $warn where a warning goes: the client's logger; null: error_log()
     */
    public function __construct(private readonly ?array $roots = null, private readonly ?\Closure $warn = null)
    {
    }

    /**
     * @param string $rawBody the body exactly as received, never a decoded array
     * @param array<array-key, mixed> $headers the request headers (names in any case)
     * @param string|list<string>|null $secrets the webhook's signing secret for X-Signature, or the secrets accepted
     *        during a rotation; null only with mode 'vaultody'
     * @param array{mode?: string, roots?: mixed, now?: int|\DateTimeInterface|null, toleranceSeconds?: int, expectedWebhookIds?: string|list<string>} $options
     *        mode: 'either' (the default), 'vaultody' or 'hmac'. roots: the root keys to trust instead of the client's
     *        (test environments). now: Unix seconds or a date. toleranceSeconds (300): how far the delivery's signing
     *        time may be from this machine's clock. expectedWebhookIds: the ids of your webhooks; a delivery for
     *        another one is refused (wrong_webhook); required in mode 'vaultody'.
     * @throws WebhookSignatureError the delivery fails its check ($reason; $scheme says which signature was judged; in
     *         mode 'either' the Vaultody signature's failure when X-Signature fails too); do not act on the body
     * @throws ConfigurationError no usable secret where the mode needs one, no usable expectedWebhookIds in mode
     *         'vaultody', a malformed root, or a delivery with the Vaultody signature and no root to check it ($code
     *         no_root_keys)
     * @throws WebhookPayloadError a correctly signed body that is not a JSON object with data.event
     */
    public function verify(mixed $rawBody, array $headers, #[\SensitiveParameter] string|array|null $secrets = null, array $options = []): WebhookEvent
    {
        if (array_key_exists('secrets', $options)) {
            throw new \InvalidArgumentException('the secrets are the third argument of verify(), not an option');
        }
        // The secrets, the mode, the webhook ids and the roots are read here, so what the verifier reports as a setup
        // error later can only be a signed delivery with no root key to check it.
        if ($secrets !== null) {
            $list = is_array($secrets) ? $secrets : [$secrets];
            if ($list === [] || !array_is_list($list) || array_filter($list, static fn (mixed $secret): bool => !is_string($secret) || $secret === '') !== []) {
                throw new ConfigurationError('the webhook signing secret must be a non-empty string, or a non-empty list of them during a rotation');
            }
        }
        $mode = $options['mode'] ?? null;
        if ($secrets === null && $mode === null) {
            throw new ConfigurationError('pass the webhook signing secret (without one, pass mode "vaultody" with expectedWebhookIds)');
        }
        if ($secrets === null && ($mode === 'either' || $mode === 'hmac')) {
            throw new ConfigurationError(sprintf('mode "%s" checks X-Signature: pass the webhook signing secret', $mode));
        }
        $expected = $options['expectedWebhookIds'] ?? null;
        if ($expected === null && $mode === 'vaultody') {
            throw new ConfigurationError('mode "vaultody" needs expectedWebhookIds, the ids of your webhooks: the Vaultody signature does not name the receiver, so without them a genuine delivery for another webhook passes');
        }
        if ($expected !== null) {
            $list = is_array($expected) ? $expected : [$expected];
            if ($list === [] || !array_is_list($list) || array_filter($list, static fn (mixed $id): bool => !is_string($id) || $id === '') !== []) {
                throw new ConfigurationError('expectedWebhookIds must be a webhook id, or a non-empty list of them');
            }
        }
        try {
            $roots = ($options['roots'] ?? null) === null ? $this->roots : Roots::parse($options['roots']);
        } catch (VerifyConfigurationError $error) {
            throw new ConfigurationError($error->getMessage(), 0, $error);
        }

        try {
            $verdict = Webhook::verifyDelivery($rawBody, $headers, ['secrets' => $secrets, 'roots' => $roots] + $options);
        } catch (VerifyWebhookSignatureError $error) {
            throw new WebhookSignatureError($error->reason, $error->getMessage(), $error, $error->scheme);
        } catch (VerifyConfigurationError $error) {
            throw ConfigurationError::noRootKeys($error->getMessage() . ' Pass the root public keys in the roots option.', $error);
        }

        $payload = Json::decode((string) $rawBody);
        $data = $payload instanceof \stdClass ? ($payload->data ?? null) : null;
        if (!$data instanceof \stdClass || !is_string($data->event ?? null) || $data->event === '') {
            throw new WebhookPayloadError($payload instanceof \stdClass ? 'the webhook delivery verified, but it has no data.event' : 'the webhook delivery verified, but its body is not a JSON object');
        }
        $item = ($data->item ?? null) instanceof \stdClass ? Json::toArray($data->item) : [];
        $text = static fn (mixed $value): ?string => is_string($value) ? $value : null;
        $vaultodySignatureError = null;
        $failure = $verdict['vaultodySignatureError'];
        if ($failure !== null) {
            $vaultodySignatureError = new WebhookSignatureError($failure->reason, sprintf('the Vaultody signature failed (%s): %s', $failure->reason, $failure->detail), $failure, 'vaultody');
            $this->warning(sprintf(
                'Vaultody webhook delivery %s/%s accepted by X-Signature: its Vaultody signature failed (%s: %s). Mode "vaultody" refuses such deliveries.',
                $text($payload->webhookId ?? null) ?? '?',
                $text($payload->idempotencyKey ?? null) ?? '?',
                $failure->reason,
                $failure->detail,
            ));
        }

        return new WebhookEvent(
            $data->event,
            $item,
            $text($payload->webhookId ?? null),
            $text($payload->idempotencyKey ?? null),
            $text($payload->walletId ?? null),
            $text($payload->apiVersion ?? null),
            Json::toArray($payload),
            $verdict['secretIndex'],
            $verdict['scheme'],
            $verdict['timestamp'],
            $vaultodySignatureError,
        );
    }

    /** One warning line, through the client's logger, else error_log(); a failing logger never breaks a call. */
    private function warning(string $message): void
    {
        try {
            if ($this->warn !== null) {
                ($this->warn)($message);
            } else {
                error_log('vaultody-sdk: ' . $message);
            }
        } catch (\Throwable) {
            // a logger must not break a call
        }
    }
}
