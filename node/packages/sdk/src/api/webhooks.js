'use strict';

/**
 * Webhooks: create, list, read and delete the webhooks Vaultody sends events to.
 *
 * The `webhooks` namespace of the client: `vaultody.webhooks.<operationId>(params, options)`, beside
 * `vaultody.webhooks.verify`, which checks a delivery and calls nothing (client.js). The operations are documented
 * but not published on production yet (contract/pending/webhooks/).
 *
 * A create or a delete asked through the API waits for an account owner's approval in the Vaultody mobile app:
 * a new webhook is `pending_approval` and receives no events until then; a deletion is `deletion_pending`, and the
 * webhook keeps receiving events until it is approved. Read the outcome with getWebhookDetails: `active` once a
 * create is approved, and 404 `resource_not_found` (NotFoundError) once a create is rejected or a deletion approved.
 */

const { bindOperations } = require('./common');

/** @typedef {import('./common').CallOptions} CallOptions */

/**
 * @typedef {Object} CreateWebhookParams The params of createWebhook: Create Webhook.
 * @property {string} [description] A note of your own about the webhook, at most 250 characters.
 * @property {Array<string>} events The events the webhook receives, at least one.
 * @property {string} url The URL Vaultody sends the events to: `https://`, reachable from the internet, with no user
 *           name or password, at most 2048 characters. An account has one webhook per URL.
 * @property {Array<string>} vaultIds The IDs of the Vaults whose events the webhook receives: 1 to 100 DEFAULT
 *           Vaults that the API key may use, all of the key's type, test or main.
 */

/**
 * @typedef {Object} CreateWebhookResult data.item of createWebhook: the new webhook, with its signing secret.
 * @property {string} [createdThrough] Where the webhook was created: `api` here.
 * @property {number} [createdTimestamp] When the webhook was created, as a Unix timestamp in seconds.
 * @property {string} [description] The note given to the webhook.
 * @property {Array<string>} [events] The events the webhook receives.
 * @property {boolean} [receivesEvents] Whether Vaultody sends the webhook events now: `false` until it is approved.
 * @property {string} [signingSecret] The webhook's Signing Secret: 64 hexadecimal characters, used as the text it
 *           is. Vaultody signs every delivery with it (`X-Signature`; check deliveries with `webhooks.verify`). Shown
 *           only in this answer: store it at once. Absent from a replayed answer (`meta.replayed`), which has
 *           `signingSecretLast4` only.
 * @property {string} [signingSecretLast4] The last 4 characters of the Signing Secret.
 * @property {string} [status] Where the webhook stands: `pending_approval` until an account owner approves it.
 * @property {string} [url] The URL Vaultody sends the events to.
 * @property {Array<string>} [vaultIds] The IDs of the Vaults whose events the webhook receives.
 * @property {string} [webhookId] The new webhook's ID, for getWebhookDetails and deleteWebhook.
 */

/**
 * @typedef {Object} ListWebhooksParams The params of listWebhooks: List Webhooks.
 * @property {number} [limit] How many webhooks to return on one page: at most 100, and 50 when left out.
 * @property {string} [startingAfter] The `webhookId` of the last webhook on the previous page. The next page starts
 *           after it; leave it out for the first page.
 */

/**
 * @typedef {Object} ListWebhooksResult One item of a page of listWebhooks: a webhook whose Vaults are all ones the
 *           API key may use, created in the Dashboard or through the API.
 * @property {string} [createdThrough] Where the webhook was created: `api` or `dashboard`.
 * @property {number} [createdTimestamp] When the webhook was created, as a Unix timestamp in seconds.
 * @property {string} [description] The note given to the webhook when it was created.
 * @property {Array<string>} [events] The events the webhook receives.
 * @property {boolean} [receivesEvents] Whether Vaultody sends the webhook events now.
 * @property {string} [signingSecretLast4] The last 4 characters of the webhook's active Signing Secret.
 * @property {string} [status] `pending_approval`, `active` or `deletion_pending`.
 * @property {string} [url] The URL Vaultody sends the events to.
 * @property {Array<string>} [vaultIds] The IDs of the Vaults whose events the webhook receives.
 * @property {string} [webhookId] The webhook's ID.
 */

/**
 * @typedef {Object} GetWebhookDetailsParams The params of getWebhookDetails: Get Webhook Details.
 * @property {string} webhookId The webhook's ID, as createWebhook or listWebhooks returned it.
 */

/**
 * @typedef {Object} GetWebhookDetailsResult data.item of getWebhookDetails.
 * @property {string} [createdThrough] Where the webhook was created: `api` or `dashboard`.
 * @property {number} [createdTimestamp] When the webhook was created, as a Unix timestamp in seconds.
 * @property {string} [description] The note given to the webhook when it was created.
 * @property {Array<string>} [events] The events the webhook receives.
 * @property {boolean} [receivesEvents] Whether Vaultody sends the webhook events now: `true` while it is `active`,
 *           and while a deletion asked through the API waits for approval.
 * @property {string} [signingSecretLast4] The last 4 characters of the webhook's active Signing Secret.
 * @property {string} [status] `pending_approval` (waits for an account owner's approval), `active`, or
 *           `deletion_pending` (a deletion waits for approval).
 * @property {string} [url] The URL Vaultody sends the events to.
 * @property {Array<string>} [vaultIds] The IDs of the Vaults whose events the webhook receives.
 * @property {string} [webhookId] The webhook's ID.
 */

/**
 * @typedef {Object} DeleteWebhookParams The params of deleteWebhook: Delete Webhook.
 * @property {string} webhookId The ID of the webhook to delete, as createWebhook or listWebhooks returned it.
 */

/**
 * @typedef {Object} DeleteWebhookResult data.item of deleteWebhook: the webhook, its deletion waiting for approval.
 * @property {string} [createdThrough] Where the webhook was created: `api` or `dashboard`.
 * @property {number} [createdTimestamp] When the webhook was created, as a Unix timestamp in seconds.
 * @property {string} [description] The note given to the webhook when it was created.
 * @property {Array<string>} [events] The events the webhook receives.
 * @property {boolean} [receivesEvents] `true` while a deletion asked through the API waits for approval.
 * @property {string} [signingSecretLast4] The last 4 characters of the webhook's active Signing Secret.
 * @property {string} [status] `deletion_pending` until an account owner approves or rejects the deletion.
 * @property {string} [url] The URL Vaultody sends the events to.
 * @property {Array<string>} [vaultIds] The IDs of the Vaults whose events the webhook receives.
 * @property {string} [webhookId] The webhook's ID.
 */

class Webhooks {
    #invoke;

    /** @param {function(string, Object, Object): Promise<Object>} invoke the client's call */
    constructor(invoke) {
        this.#invoke = invoke;
    }

    /**
     * Create Webhook: `POST /webhooks`. A write: never sent twice with a new nonce.
     *
     * The webhook is `pending_approval` and receives no events until an account owner approves it in the Vaultody
     * mobile app; poll getWebhookDetails until its `status` is `active`. Store `item.signingSecret` at once: it is
     * shown only in this answer. A create sent again with the same nonce, as this SDK does when it retries a write
     * whose answer was lost, gets the first answer back (`meta.replayed`) without `signingSecret`, with
     * `signingSecretLast4` only: a lost secret can't be shown again, so delete the webhook and create a new one.
     *
     * @param {CreateWebhookParams} params
     * @param {CallOptions} [options]
     * @returns {Promise<import('./common').ItemResponse<CreateWebhookResult>>}
     */
    createWebhook(params, options) {
        return this.#invoke('createWebhook', params, options);
    }

    /**
     * List Webhooks: `GET /webhooks`. The webhooks whose Vaults are all ones the API key may use, any status, never
     * with a signing secret; paged by `webhookId`.
     *
     * @param {ListWebhooksParams} [params]
     * @param {CallOptions} [options]
     * @returns {import('./common').PageRequest<ListWebhooksResult>}
     */
    listWebhooks(params, options) {
        return this.#invoke('listWebhooks', params, options);
    }

    /**
     * Get Webhook Details: `GET /webhooks/{webhookId}`. A 404 `resource_not_found` (NotFoundError) for a webhook you
     * created means it was rejected or deleted; the same answer comes for an ID the API key may not see.
     *
     * @param {GetWebhookDetailsParams} params
     * @param {CallOptions} [options]
     * @returns {Promise<import('./common').ItemResponse<GetWebhookDetailsResult>>}
     */
    getWebhookDetails(params, options) {
        return this.#invoke('getWebhookDetails', params, options);
    }

    /**
     * Delete Webhook: `DELETE /webhooks/{webhookId}`, with no body. A write: never sent twice with a new nonce.
     *
     * The webhook becomes `deletion_pending` and keeps receiving events until an account owner approves the deletion
     * in the Vaultody mobile app; then getWebhookDetails answers 404. A webhook still waiting for approval of its
     * creation can't be deleted (ConflictError `webhook_not_deletable`): an owner rejects it on the phone instead. A
     * delete sent while a deletion is pending answers with the webhook as it is.
     *
     * @param {DeleteWebhookParams} params
     * @param {CallOptions} [options]
     * @returns {Promise<import('./common').ItemResponse<DeleteWebhookResult>>}
     */
    deleteWebhook(params, options) {
        return this.#invoke('deleteWebhook', params, options);
    }
}

module.exports = {
    Webhooks: bindOperations(Webhooks),
};
