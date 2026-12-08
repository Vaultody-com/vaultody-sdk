<?php

declare(strict_types=1);

namespace Vaultody\Sdk\Api;

use Vaultody\Sdk\Exception\VaultodyError;
use Vaultody\Sdk\Model\Model;
use Vaultody\Sdk\Model\Page;

/**
 * The calls of a group, for a client namespace that can't extend Group: `webhooks`, whose class also verifies
 * deliveries without a client (Vaultody\Sdk\Webhooks). Its methods name their operation and call these, so they
 * are checked, sent and read exactly as every other group's.
 *
 * @internal
 */
final class Calls extends Group
{
    /**
     * @template T of Model
     * @param class-string<T> $model
     * @param array<array-key, mixed> $params
     * @param array<array-key, mixed> $options
     * @return T
     * @throws VaultodyError
     */
    public function item(string $operationId, string $model, array $params, array $options): Model
    {
        return parent::item($operationId, $model, $params, $options);
    }

    /**
     * @template T of Model
     * @param class-string<T> $model
     * @param array<array-key, mixed> $params
     * @param array<array-key, mixed> $options
     * @return Page<T>
     * @throws VaultodyError
     */
    public function page(string $operationId, string $model, array $params, array $options): Page
    {
        return parent::page($operationId, $model, $params, $options);
    }
}
