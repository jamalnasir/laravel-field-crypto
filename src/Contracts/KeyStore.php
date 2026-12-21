<?php

namespace Jamal\FieldCrypto\Contracts;

use Jamal\FieldCrypto\Keys\Key;

interface KeyStore
{
    /**
     * The newest version of a key; used for all new encryption.
     *
     * @throws \Jamal\FieldCrypto\Exceptions\KeyNotFoundException
     */
    public function current(string $name): Key;

    /**
     * A specific version of a key; used to decrypt existing data.
     *
     * @throws \Jamal\FieldCrypto\Exceptions\KeyNotFoundException
     */
    public function get(string $name, int $version): Key;

    /**
     * All versions known for a key, ascending.
     *
     * @return int[]
     */
    public function versions(string $name): array;

    /**
     * All key names known to the store.
     *
     * @return string[]
     */
    public function names(): array;
}
