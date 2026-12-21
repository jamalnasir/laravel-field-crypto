<?php

namespace Jamal\FieldCrypto\KeyStores;

use Jamal\FieldCrypto\Contracts\KeyStore;
use Jamal\FieldCrypto\Exceptions\KeyNotFoundException;
use Jamal\FieldCrypto\Keys\Key;

/**
 * Reads keys from the "keys" array of the config file, which in turn reads
 * them from the environment. Each entry is either a single encoded key
 * (version 1) or a [version => encoded key] map.
 */
class ConfigKeyStore implements KeyStore
{
    /** @var array<string, array<int, Key>> */
    private array $resolved = [];

    /**
     * @param  array<string, string|array<int, string|null>|null>  $keys
     */
    public function __construct(private readonly array $keys)
    {
    }

    public function current(string $name): Key
    {
        $versions = $this->versions($name);

        if ($versions === []) {
            throw KeyNotFoundException::forName($name);
        }

        return $this->get($name, end($versions));
    }

    public function get(string $name, int $version): Key
    {
        if (isset($this->resolved[$name][$version])) {
            return $this->resolved[$name][$version];
        }

        $encoded = $this->entries($name)[$version] ?? null;

        if ($encoded === null) {
            throw KeyNotFoundException::forName($name, $version);
        }

        return $this->resolved[$name][$version] = new Key($name, $version, Key::decode($encoded));
    }

    public function versions(string $name): array
    {
        $versions = array_map('intval', array_keys($this->entries($name)));
        sort($versions);

        return $versions;
    }

    public function names(): array
    {
        return array_values(array_filter(
            array_map('strval', array_keys($this->keys)),
            fn (string $name) => $this->entries($name) !== [],
        ));
    }

    /**
     * @return array<int, string>
     */
    private function entries(string $name): array
    {
        $entry = $this->keys[$name] ?? null;

        if (is_string($entry) && $entry !== '') {
            return [1 => $entry];
        }

        if (is_array($entry)) {
            return array_filter($entry, fn ($value) => is_string($value) && $value !== '');
        }

        return [];
    }
}
