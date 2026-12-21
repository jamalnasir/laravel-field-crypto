<?php

namespace Jamal\FieldCrypto\Tests;

use Jamal\FieldCrypto\Crypto\Cipher;
use Jamal\FieldCrypto\Crypto\Envelope;
use Jamal\FieldCrypto\Crypto\FieldContext;
use Jamal\FieldCrypto\Exceptions\DecryptionFailedException;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\Exceptions\KeyNotFoundException;
use Jamal\FieldCrypto\Keys\Key;
use Jamal\FieldCrypto\KeyStores\ConfigKeyStore;
use PHPUnit\Framework\TestCase;

class CipherTest extends TestCase
{
    private function cipher(?array $keys = null, string $namespace = 'test'): Cipher
    {
        return new Cipher(new ConfigKeyStore($keys ?? ['users.ssn' => Key::generateEncoded()]), $namespace);
    }

    private function context(?string $id = null, string $column = 'ssn'): FieldContext
    {
        return new FieldContext('users', $column, 'users.ssn', $id);
    }

    public function test_round_trip_with_random_nonce(): void
    {
        $cipher = $this->cipher();

        $a = $cipher->encrypt('123-45-6789', $this->context());
        $b = $cipher->encrypt('123-45-6789', $this->context());

        $this->assertNotSame($a, $b);
        $this->assertStringStartsWith('fc1:r:1:', $a);
        $this->assertStringNotContainsString('123', $a);
        $this->assertSame('123-45-6789', $cipher->decrypt($a, $this->context()));
    }

    public function test_empty_and_multibyte_plaintext(): void
    {
        $cipher = $this->cipher();

        foreach (['', 'żółć 日本語 🔐', str_repeat('x', 10000)] as $plaintext) {
            $this->assertSame($plaintext, $cipher->decrypt($cipher->encrypt($plaintext, $this->context()), $this->context()));
        }
    }

    public function test_ciphertext_cannot_be_moved_to_another_column(): void
    {
        $cipher = $this->cipher();
        $stored = $cipher->encrypt('secret', $this->context());

        $this->expectException(DecryptionFailedException::class);
        $cipher->decrypt($stored, $this->context(column: 'other'));
    }

    public function test_tampered_ciphertext_is_rejected(): void
    {
        $cipher = $this->cipher();
        $stored = $cipher->encrypt('secret', $this->context());
        $tampered = substr($stored, 0, -2).(str_ends_with($stored, 'AA') ? 'BB' : 'AA');

        $this->expectException(DecryptionFailedException::class);
        $cipher->decrypt($tampered, $this->context());
    }

    public function test_namespace_is_authenticated(): void
    {
        $keys = ['users.ssn' => Key::generateEncoded()];
        $stored = $this->cipher($keys, 'app-a')->encrypt('secret', $this->context());

        $this->expectException(DecryptionFailedException::class);
        $this->cipher($keys, 'app-b')->decrypt($stored, $this->context());
    }

    public function test_bound_values_only_decrypt_for_their_row(): void
    {
        $cipher = $this->cipher();
        $stored = $cipher->encrypt('secret', $this->context('7'), bind: true);

        $this->assertStringStartsWith('fc1:b:1:', $stored);
        $this->assertSame('secret', $cipher->decrypt($stored, $this->context('7')));

        $this->expectException(DecryptionFailedException::class);
        $cipher->decrypt($stored, $this->context('8'));
    }

    public function test_binding_without_an_id_falls_back_to_unbound(): void
    {
        $cipher = $this->cipher();
        $stored = $cipher->encrypt('secret', $this->context(), bind: true);

        $this->assertStringStartsWith('fc1:r:1:', $stored);
        $this->assertSame('secret', $cipher->decrypt($stored, $this->context('99')));
    }

    public function test_bound_value_without_id_at_read_time_fails_clearly(): void
    {
        $cipher = $this->cipher();
        $stored = $cipher->encrypt('secret', $this->context('7'), bind: true);

        $this->expectException(FieldCryptoException::class);
        $cipher->decrypt($stored, $this->context());
    }

    public function test_deterministic_is_stable_and_ignores_record_id(): void
    {
        $cipher = $this->cipher();

        $a = $cipher->encryptDeterministic('alice@example.com', $this->context('1'));
        $b = $cipher->encryptDeterministic('alice@example.com', $this->context('2'));
        $c = $cipher->encryptDeterministic('bob@example.com', $this->context('1'));

        $this->assertSame($a, $b);
        $this->assertNotSame($a, $c);
        $this->assertStringStartsWith('fc1:d:1:', $a);
        $this->assertSame('alice@example.com', $cipher->decrypt($a, $this->context()));
    }

    public function test_deterministic_differs_per_column(): void
    {
        $cipher = $this->cipher();

        $this->assertNotSame(
            $cipher->encryptDeterministic('same', $this->context()),
            $cipher->encryptDeterministic('same', $this->context(column: 'other')),
        );
    }

    public function test_old_key_versions_still_decrypt_after_rotation(): void
    {
        $v1 = Key::generateEncoded();
        $old = $this->cipher(['users.ssn' => $v1])->encrypt('secret', $this->context());

        $rotated = $this->cipher(['users.ssn' => [1 => $v1, 2 => Key::generateEncoded()]]);
        $new = $rotated->encrypt('secret', $this->context());

        $this->assertStringStartsWith('fc1:r:2:', $new);
        $this->assertSame('secret', $rotated->decrypt($old, $this->context()));
        $this->assertSame('secret', $rotated->decrypt($new, $this->context()));
    }

    public function test_deterministic_candidates_cover_every_version(): void
    {
        $v1 = Key::generateEncoded();
        $old = $this->cipher(['users.ssn' => $v1])->encryptDeterministic('x', $this->context());

        $rotated = $this->cipher(['users.ssn' => [1 => $v1, 2 => Key::generateEncoded()]]);
        $candidates = $rotated->deterministicCandidates('x', $this->context());

        $this->assertCount(2, $candidates);
        $this->assertContains($old, $candidates);
        $this->assertContains($rotated->encryptDeterministic('x', $this->context()), $candidates);
    }

    public function test_missing_key_and_missing_version(): void
    {
        try {
            $this->cipher([])->encrypt('x', $this->context());
            $this->fail('Expected a missing key error.');
        } catch (KeyNotFoundException $e) {
            $this->assertStringContainsString('users.ssn', $e->getMessage());
        }

        $stored = $this->cipher(['users.ssn' => [1 => Key::generateEncoded(), 2 => Key::generateEncoded()]])
            ->encrypt('x', $this->context());

        $this->expectException(KeyNotFoundException::class);
        $this->cipher(['users.ssn' => Key::generateEncoded()])->decrypt($stored, $this->context());
    }

    public function test_garbage_is_not_a_ciphertext(): void
    {
        $this->assertNull(Envelope::parse('plain text'));
        $this->assertNull(Envelope::parse('fc1:x:1:AAAA'));
        $this->assertNull(Envelope::parse('fc1:r:0:AAAA'));
        $this->assertNull(Envelope::parse('fc1:r:1:***'));

        $this->expectException(DecryptionFailedException::class);
        $this->cipher()->decrypt('fc1:r:1:AAAA', $this->context());
    }

    public function test_keys_must_be_32_bytes(): void
    {
        $this->expectException(FieldCryptoException::class);
        Key::decode('base64:'.base64_encode('too short'));
    }

    public function test_stored_length_estimate_is_an_upper_bound(): void
    {
        $cipher = $this->cipher();
        $plaintext = str_repeat('a', 100);

        $this->assertLessThanOrEqual(Envelope::storedLength(100), strlen($cipher->encrypt($plaintext, $this->context())));
    }
}
