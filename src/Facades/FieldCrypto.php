<?php

namespace Jamal\FieldCrypto\Facades;

use Illuminate\Support\Facades\Facade;
use Jamal\FieldCrypto\FieldCryptoManager;

/**
 * @method static array redact(array $data, array $keys = [])
 * @method static mixed withoutAuthorization(callable $callback)
 * @method static string generateKey()
 * @method static \Jamal\FieldCrypto\Contracts\KeyStore keyStore()
 * @method static \Jamal\FieldCrypto\FieldCryptoManager useKeyStore(\Jamal\FieldCrypto\Contracts\KeyStore $store)
 * @method static \Jamal\FieldCrypto\Crypto\Cipher cipher()
 * @method static \Jamal\FieldCrypto\Masking\Masker masker()
 * @method static string[] searchValues(\Illuminate\Database\Eloquent\Model $model, string $column, string $value)
 *
 * @see FieldCryptoManager
 */
class FieldCrypto extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return FieldCryptoManager::class;
    }
}
