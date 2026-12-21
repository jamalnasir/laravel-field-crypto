<?php

namespace Jamal\FieldCrypto\Console;

use Illuminate\Database\Eloquent\Model;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\FieldCryptoManager;

trait ResolvesEncryptedColumns
{
    /**
     * @return array{0: Model, 1: array{deterministic: bool, key: string}}
     */
    protected function resolveColumn(FieldCryptoManager $manager, string $class, string $column): array
    {
        $class = ltrim(str_replace('/', '\\', $class), '\\');

        if (! class_exists($class) && class_exists('App\\Models\\'.$class)) {
            $class = 'App\\Models\\'.$class;
        }

        if (! class_exists($class) || ! is_subclass_of($class, Model::class)) {
            throw new FieldCryptoException("[{$class}] is not an Eloquent model.");
        }

        $model = new $class;
        $definition = $manager->definition($model, $column);

        if ($definition === null) {
            throw new FieldCryptoException("[{$column}] on {$class} does not use an encrypted cast.");
        }

        return [$model, $definition];
    }

    protected function envName(string $keyName, ?int $version = null): string
    {
        $name = 'FIELD_CRYPTO_KEY_'.strtoupper(trim(preg_replace('/[^A-Za-z0-9]+/', '_', $keyName), '_'));

        return $version === null ? $name : $name.'_V'.$version;
    }
}
