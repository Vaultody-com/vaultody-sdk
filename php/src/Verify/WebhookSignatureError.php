<?php

declare(strict_types=1);

namespace Vaultody\Sdk\Verify;

/**
 * A webhook delivery's signature does not check out. Treat the body as untrusted; $reason says why, and $scheme which
 * signature was judged: 'vaultody' (the X-Vaultody-* headers) or 'hmac' (X-Signature).
 */
final class WebhookSignatureError extends \RuntimeException
{
    /** No X-Signature header, or an empty one; for the Vaultody signature, one of its six headers. */
    public const MISSING = 'missing';
    /** X-Signature is not 64 lowercase hex characters. */
    public const MALFORMED = 'malformed';
    /** X-Signature is well formed, but no configured secret produces it over this body. */
    public const MISMATCH = 'mismatch';
    /** The Vaultody signature's headers or certificates are malformed or not for webhooks, or the signature does not match. */
    public const INVALID = 'invalid';
    /** A Vaultody signature version this verifier does not understand. */
    public const UNSUPPORTED_VERSION = 'unsupported_version';
    /** The certificate chain starts at a root key that is not trusted. */
    public const UNKNOWN_ROOT = 'unknown_root';
    /** Signed outside a certificate's window, or this machine's clock is past it. */
    public const EXPIRED = 'expired';
    /** Signed more than the tolerance away from this machine's clock: an old delivery sent again, or a clock that is off. */
    public const STALE = 'stale';
    /** Genuine, but for a webhook that is not one of expectedWebhookIds. */
    public const WRONG_WEBHOOK = 'wrong_webhook';

    public const REASONS = [
        self::MISSING,
        self::MALFORMED,
        self::MISMATCH,
        self::INVALID,
        self::UNSUPPORTED_VERSION,
        self::UNKNOWN_ROOT,
        self::EXPIRED,
        self::STALE,
        self::WRONG_WEBHOOK,
    ];

    /** @param string $detail what failed, for logs; not meant to be matched on */
    public function __construct(public readonly string $reason, public readonly string $detail, public readonly string $scheme = 'hmac')
    {
        parent::__construct(sprintf('Vaultody webhook signature check failed (%s): %s', $reason, $detail));
    }
}
