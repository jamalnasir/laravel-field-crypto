<?php

namespace Jamal\FieldCrypto\Contracts;

use Jamal\FieldCrypto\Keys\Key;

interface WritableKeyStore extends KeyStore
{
    /**
     * Generate and persist the next version of a key. The new version
     * becomes the current one.
     */
    public function create(string $name): Key;
}
