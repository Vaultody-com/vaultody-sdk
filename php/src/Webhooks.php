<?php

declare(strict_types=1);

namespace Vaultody\Sdk;

use Vaultody\Sdk\Api\Calls;
use Vaultody\Sdk\Attribute\Operation;
use Vaultody\Sdk\Exception\ConfigurationError;
use Vaultody\Sdk\Exception\RequestOutcomeUnknownError;
use Vaultody\Sdk\Exception\VaultodyError;
use Vaultody\Sdk\Exception\WebhookPayloadError;
use Vaultody\Sdk\Exception\WebhookSignatureError;
use Vaultody\Sdk\Model\Page;
use Vaultody\Sdk\Model\Webhook as WebhookModel;
use Vaultody\Sdk\Transport\Transport;
use Vaultody\Sdk\Verify\ConfigurationError as VerifyConfigurationError;
use Vaultody\Sdk\Verify\Webhook;
use Vaultody\Sdk\Verify\WebhookSignatureError as VerifyWebhookSignatureError;

/**
 * Verifying webhook deliveries: X-Signature first, over the raw body, then the body is parsed.
 *
 *   $event = $vaultody->webhooks->verify(file_get_contents('php://input'), getallheaders(), $secret);
 */
final class Webhooks
{
    /**
     * `$vaultody->webhooks` also holds the API's webhook operations: createWebhook, listWebhooks,
     * getWebhookDetails and deleteWebhook, called like every other group's methods. A Webhooks made without the
     * client (`new Webhooks()`) verifies deliveries only; its operations throw ConfigurationError.
     *
     * @param ?Transport $transport the client's transport (internal: the client passes it), which the operations are
     *        sent through; null: verify() only
     */
    public function __construct(private readonly ?Transport $transport = null)
    {
    }

    /**
     * @param string $rawBody the body exactly as received, never a decoded array
     * @param array<array-key, mixed> $headers the request headers (X-Signature in any case)
     * @param string|list<string> $secrets the signing secret, or the secrets accepted during a rotation
     * @throws WebhookSignatureError the signature is missing, malformed or wrong; do not act on the body
     * @throws ConfigurationError no usable secret
     * @throws WebhookPayloadError a correctly signed body that is not a JSON object with data.event
     */
    public function verify(mixed $rawBody, array $headers, #[\SensitiveParameter] string|array $secrets): WebhookEvent
    {
        try {
            $verdict = Webhook::verifySignature($rawBody, $headers, $secrets);
        } catch (VerifyWebhookSignatureError $error) {
            throw new WebhookSignatureError($error->reason, $error->getMessage(), $error);
        } catch (VerifyConfigurationError $error) {
            throw new ConfigurationError($error->getMessage(), 0, $error);
        }

        $payload = Json::decode((string) $rawBody);
        $data = $payload instanceof \stdClass ? ($payload->data ?? null) : null;
        if (!$data instanceof \stdClass || !is_string($data->event ?? null) || $data->event === '') {
            throw new WebhookPayloadError($payload instanceof \stdClass ? 'the webhook delivery verified, but it has no data.event' : 'the webhook delivery verified, but its body is not a JSON object');
        }
        $item = ($data->item ?? null) instanceof \stdClass ? Json::toArray($data->item) : [];
        $text = static fn (mixed $value): ?string => is_string($value) ? $value : null;

        return new WebhookEvent(
            $data->event,
            $item,
            $text($payload->webhookId ?? null),
            $text($payload->idempotencyKey ?? null),
            $text($payload->walletId ?? null),
            $text($payload->apiVersion ?? null),
            Json::toArray($payload),
            $verdict['secretIndex'],
        );
    }

    /**
     * Creates a webhook for the events and Vaults you choose. It starts as `pending_approval` and receives no events
     * until an account owner approves it in the Vaultody mobile app: call getWebhookDetails until `status` is
     * `active`. NotFoundError (resource_not_found) for a webhook you created means it was rejected or deleted.
     *
     * The answer holds signingSecret. Shown only in this answer: store it at once. Vaultody signs every delivery with
     * it (X-Signature; check deliveries with webhooks->verify). A create sent again with the same x-api-nonce, which
     * the SDK does itself when it retries a write whose answer was lost, gets the first answer back
     * (meta->replayed true) WITHOUT signingSecret, with signingSecretLast4 only; a lost secret can't be shown again:
     * delete the webhook and create a new one. Sent again with a new nonce after the first went through, a create is
     * refused with ConflictError already_exists: find the webhook with listWebhooks.
     *
     * At most 3 webhooks created through the API wait for approval at a time (PermissionDeniedError
     * webhook_pending_requests_limit_reached), and they count towards the plan's webhook limit
     * (webhooks_limit_reached).
     *
     * @param array{url: string, events: list<string>, vaultIds: list<string>, description?: string} $params
     * @param array{context?: string} $options
     * @throws RequestOutcomeUnknownError the webhook may have been created; look with listWebhooks before creating it again
     * @throws ConfigurationError made without the client
     * @throws VaultodyError
     */
    #[Operation('createWebhook')]
    public function createWebhook(array $params, array $options = []): WebhookModel
    {
        return $this->calls('createWebhook')->item('createWebhook', WebhookModel::class, $params, $options);
    }

    /**
     * Returns the webhooks of the API key's Vaults, created in the Dashboard or through the API, one page at a time
     * (at most 100 a page), those waiting for approval or deletion included: `status` says which. No webhook
     * carries its Signing Secret, only signingSecretLast4.
     *
     * @param array{limit?: int, startingAfter?: string} $params
     * @param array{context?: string} $options
     * @return Page<WebhookModel>
     * @throws ConfigurationError made without the client
     * @throws VaultodyError
     */
    #[Operation('listWebhooks')]
    public function listWebhooks(array $params = [], array $options = []): Page
    {
        return $this->calls('listWebhooks')->page('listWebhooks', WebhookModel::class, $params, $options);
    }

    /**
     * Returns one webhook with its URL, events, Vaults and status. After createWebhook, call it until `status` is
     * `active`; after deleteWebhook, until it throws NotFoundError (resource_not_found), which for a webhook you
     * created means it was rejected or deleted.
     *
     * @param array{webhookId: string} $params
     * @param array{context?: string} $options
     * @throws ConfigurationError made without the client
     * @throws VaultodyError
     */
    #[Operation('getWebhookDetails')]
    public function getWebhookDetails(array $params, array $options = []): WebhookModel
    {
        return $this->calls('getWebhookDetails')->item('getWebhookDetails', WebhookModel::class, $params, $options);
    }

    /**
     * Asks to delete a webhook. Its `status` becomes `deletion_pending` until an account owner approves in the
     * Vaultody mobile app, and it keeps receiving events meanwhile (`receivesEvents` true). A webhook still waiting
     * for approval of its creation can't be deleted (ConflictError webhook_not_deletable): an owner rejects it in
     * the mobile app instead. A delete sent again while one is pending answers the webhook as it is.
     *
     * The request has no body: the context option goes in the query.
     *
     * @param array{webhookId: string} $params
     * @param array{context?: string} $options
     * @throws RequestOutcomeUnknownError the deletion may have been asked; look with getWebhookDetails
     * @throws ConfigurationError made without the client
     * @throws VaultodyError
     */
    #[Operation('deleteWebhook')]
    public function deleteWebhook(array $params, array $options = []): WebhookModel
    {
        return $this->calls('deleteWebhook')->item('deleteWebhook', WebhookModel::class, $params, $options);
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return [];
    }

    /** The calls of the four operations, made on first use: verify() alone never needs them. */
    private ?Calls $calls = null;

    /** @throws ConfigurationError made without the client */
    private function calls(string $operationId): Calls
    {
        if ($this->transport === null) {
            throw new ConfigurationError(sprintf('%s calls the API: use $vaultody->webhooks->%s(); a Webhooks made without the client only verifies deliveries', $operationId, $operationId));
        }

        return $this->calls ??= new Calls($this->transport);
    }
}
