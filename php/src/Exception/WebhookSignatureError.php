<?php

declare(strict_types=1);

namespace Vaultody\Sdk\Exception;

/**
 * A webhook delivery's signature does not check out. Treat the body as untrusted and do not act on it. $scheme is the
 * signature that was judged: 'vaultody' (the X-Vaultody-* headers; $reason missing, invalid, unsupported_version,
 * unknown_root, expired, stale or wrong_webhook) or 'hmac' (X-Signature; missing, malformed, mismatch or wrong_webhook).
 */
final class WebhookSignatureError extends VaultodyError
{
    public function __construct(public readonly string $reason, string $message, ?\Throwable $previous = null, public readonly string $scheme = 'hmac')
    {
        parent::__construct($message, 0, $previous);
    }
}
