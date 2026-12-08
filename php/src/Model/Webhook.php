<?php

declare(strict_types=1);

namespace Vaultody\Sdk\Model;

use Vaultody\Sdk\Transport\Meta;

/**
 * A webhook (create, list, get and delete). Only createWebhook's own answer carries signingSecret: shown only
 * in that answer, so store it at once. A create sent again with the same x-api-nonce (which the SDK does itself
 * when it resends a write whose answer was lost) gets the first answer back with meta->replayed true and WITHOUT
 * signingSecret, with signingSecretLast4 only; a lost secret can't be shown again: delete the webhook and create a
 * new one.
 */
final class Webhook extends Model
{
    /**
     * @param ?string $createdThrough Where the webhook was created: `api` or `dashboard`.
     * @param ?int $createdTimestamp When the webhook was created, as a Unix timestamp in seconds.
     * @param ?string $description The note given to the webhook when it was created.
     * @param list<string> $events The events the webhook receives.
     * @param ?bool $receivesEvents Whether Vaultody sends the webhook events now: `true` while it is `active`, and while a deletion asked through the API waits for approval; `false` while it waits for approval, and after a deletion asked in the Dashboard.
     * @param ?string $signingSecret The webhook's Signing Secret: 64 hexadecimal characters, in createWebhook's answer only. Shown only in this answer: store it at once. Vaultody signs every delivery with it (X-Signature; check deliveries with webhooks->verify), used as the text it is, without decoding the hex. A create sent again with the same x-api-nonce, which the SDK does itself when it retries a write whose answer was lost, gets the first answer back (meta->replayed true) WITHOUT signingSecret, with signingSecretLast4 only; a lost secret can't be shown again: delete the webhook and create a new one.
     * @param ?string $signingSecretLast4 The last 4 characters of the webhook's active Signing Secret, so you can check which secret you hold. Left out for a secret too short to show part of it.
     * @param ?string $status Where the webhook stands: `pending_approval` (waits for an account owner's approval in the Vaultody mobile app), `active`, or `deletion_pending` (a deletion waits for approval).
     * @param ?string $url The URL Vaultody sends the events to.
     * @param list<string> $vaultIds The IDs of the Vaults whose events the webhook receives.
     * @param ?string $webhookId The webhook's ID. Pass it as `webhookId` to getWebhookDetails and deleteWebhook.
     * @param array<string, mixed> $raw the object as it came, undocumented fields included
     */
    public function __construct(
        public readonly ?string $createdThrough = null,
        public readonly ?int $createdTimestamp = null,
        public readonly ?string $description = null,
        public readonly array $events = [],
        public readonly ?bool $receivesEvents = null,
        public readonly ?string $signingSecret = null,
        public readonly ?string $signingSecretLast4 = null,
        public readonly ?string $status = null,
        public readonly ?string $url = null,
        public readonly array $vaultIds = [],
        public readonly ?string $webhookId = null,
        array $raw = [],
        ?Meta $meta = null,
    ) {
        parent::__construct($raw, $meta);
    }
}
