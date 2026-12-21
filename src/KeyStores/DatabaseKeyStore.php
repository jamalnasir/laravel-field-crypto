<?php

namespace Jamal\FieldCrypto\KeyStores;

use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\UniqueConstraintViolationException;
use Jamal\FieldCrypto\Contracts\WritableKeyStore;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\Exceptions\KeyNotFoundException;
use Jamal\FieldCrypto\Keys\Key;
use SensitiveParameter;

/**
 * Stores field keys in a table, each one wrapped (encrypted) with a master
 * key that lives outside the database.
 */
class DatabaseKeyStore implements WritableKeyStore
{
    /** @var array<string, array<int, Key>> */
    private array $cache = [];

    /** @var array<string, int[]> */
    private array $versionCache = [];

    public function __construct(
        private readonly ConnectionInterface $connection,
        private readonly string $table,
        #[SensitiveParameter] private readonly string $masterKey,
    ) {
        if (strlen($masterKey) !== Key::BYTES) {
            throw new FieldCryptoException('The field-crypto master key must be '.Key::BYTES.' bytes.');
        }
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
        if (isset($this->cache[$name][$version])) {
            return $this->cache[$name][$version];
        }

        $row = $this->connection->table($this->table)
            ->where('name', $name)
            ->where('version', $version)
            ->first();

        if ($row === null) {
            throw KeyNotFoundException::forName($name, $version);
        }

        return $this->cache[$name][$version] = new Key(
            $name,
            $version,
            $this->unwrap($name, $version, $row->wrapped_key),
        );
    }

    public function versions(string $name): array
    {
        return $this->versionCache[$name] ??= $this->connection->table($this->table)
            ->where('name', $name)
            ->orderBy('version')
            ->pluck('version')
            ->map(fn ($version) => (int) $version)
            ->all();
    }

    public function names(): array
    {
        return $this->connection->table($this->table)
            ->distinct()
            ->orderBy('name')
            ->pluck('name')
            ->all();
    }

    public function create(string $name): Key
    {
        // The unique (name, version) index makes concurrent rotations safe:
        // the loser of the race retries with the next version number.
        for ($attempt = 0; $attempt < 5; $attempt++) {
            unset($this->versionCache[$name]);

            $versions = $this->versions($name);
            $version = $versions === [] ? 1 : end($versions) + 1;
            $bytes = random_bytes(Key::BYTES);

            try {
                $this->connection->table($this->table)->insert([
                    'name' => $name,
                    'version' => $version,
                    'wrapped_key' => $this->wrap($name, $version, $bytes),
                    'created_at' => now(),
                ]);
            } catch (UniqueConstraintViolationException) {
                continue;
            }

            unset($this->versionCache[$name]);

            return $this->cache[$name][$version] = new Key($name, $version, $bytes);
        }

        throw new FieldCryptoException("Could not create a new version of key [{$name}].");
    }

    /**
     * Forget keys held in memory (long-running workers pick up rotations).
     */
    public function flush(): void
    {
        $this->cache = [];
        $this->versionCache = [];
    }

    private function wrap(string $name, int $version, #[SensitiveParameter] string $bytes): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);

        return base64_encode($nonce.sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            $bytes,
            $this->aad($name, $version),
            $nonce,
            $this->masterKey,
        ));
    }

    private function unwrap(string $name, int $version, string $wrapped): string
    {
        $raw = base64_decode($wrapped, true);
        $nonceBytes = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;

        if ($raw !== false && strlen($raw) > $nonceBytes) {
            $bytes = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
                substr($raw, $nonceBytes),
                $this->aad($name, $version),
                substr($raw, 0, $nonceBytes),
                $this->masterKey,
            );

            if ($bytes !== false) {
                return $bytes;
            }
        }

        throw new FieldCryptoException(
            "Key [{$name}] v{$version} could not be unwrapped. Check FIELD_CRYPTO_MASTER_KEY."
        );
    }

    private function aad(string $name, int $version): string
    {
        return json_encode(['field-crypto-key', $name, $version], JSON_THROW_ON_ERROR);
    }
}
