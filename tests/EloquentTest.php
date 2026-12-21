<?php

namespace Jamal\FieldCrypto\Tests;

use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Jamal\FieldCrypto\Eloquent\EncryptedValue;
use Jamal\FieldCrypto\Exceptions\DecryptionFailedException;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\Facades\FieldCrypto;
use Jamal\FieldCrypto\Keys\Key;
use Jamal\FieldCrypto\Tests\Fixtures\User;

class EloquentTest extends TestCase
{
    private function raw(User $user, string $column): ?string
    {
        return DB::table('users')->where('id', $user->id)->value($column);
    }

    private function create(array $attributes = []): User
    {
        return User::create($attributes + ['name' => 'Alice', 'email' => 'alice@example.com', 'ssn' => '123-45-6789']);
    }

    public function test_values_are_encrypted_at_rest_and_readable_after_insert(): void
    {
        $user = $this->create();

        $this->assertStringStartsWith('fc1:d:1:', $this->raw($user, 'email'));
        $this->assertStringStartsWith('fc1:r:1:', $this->raw($user, 'ssn'));
        $this->assertStringNotContainsString('6789', $this->raw($user, 'ssn'));

        // Same instance (created without an id) and a fresh one both decrypt.
        $this->assertSame('123-45-6789', $user->ssn->reveal());
        $this->assertSame('123-45-6789', User::find($user->id)->ssn->reveal());
        $this->assertSame('alice@example.com', $user->fresh()->decrypted('email'));
    }

    public function test_attributes_are_masked_by_default(): void
    {
        $user = $this->create()->fresh();

        $this->assertInstanceOf(EncryptedValue::class, $user->ssn);
        $this->assertSame('***-**-6789', (string) $user->ssn);
        $this->assertSame('al***@example.com', (string) $user->email);

        $array = $user->toArray();
        $this->assertSame('***-**-6789', $array['ssn']);
        $this->assertSame('al***@example.com', $array['email']);

        $json = $user->toJson();
        $this->assertStringNotContainsString('123-45', $json);
        $this->assertStringNotContainsString('alice@', $json);
        $this->assertStringNotContainsString('fc1:', $json);

        $this->assertStringNotContainsString('123-45', print_r($user->ssn, true));
    }

    public function test_null_stays_null(): void
    {
        $user = $this->create(['ssn' => null])->fresh();

        $this->assertNull($user->ssn);
        $this->assertNull($user->decrypted('ssn'));
        $this->assertNull($user->toArray()['ssn']);
    }

    public function test_saving_an_untouched_model_does_not_rewrite_ciphertext(): void
    {
        $user = $this->create()->fresh();
        $before = $this->raw($user, 'ssn');

        (string) $user->ssn;
        $user->name = 'Renamed';
        $this->assertSame(['name'], array_keys($user->getDirty()));
        $user->save();

        $this->assertSame($before, $this->raw($user, 'ssn'));
    }

    public function test_assigning_the_same_plaintext_is_not_dirty(): void
    {
        $user = $this->create()->fresh();

        $user->ssn = '123-45-6789';
        $this->assertFalse($user->isDirty('ssn'));

        $user->ssn = '999-99-9999';
        $this->assertTrue($user->isDirty('ssn'));
        $user->save();

        $this->assertSame('999-99-9999', $user->fresh()->ssn->reveal());
    }

    public function test_assigning_an_encrypted_value_from_another_model(): void
    {
        $a = $this->create();
        $b = $this->create(['email' => 'bob@example.com', 'ssn' => '000-00-0000']);

        $b->ssn = $a->fresh()->ssn;
        $b->save();

        $this->assertSame('123-45-6789', $b->fresh()->ssn->reveal());
    }

    public function test_where_encrypted_finds_rows_by_plaintext(): void
    {
        $alice = $this->create();
        $this->create(['email' => 'bob@example.com']);

        $found = User::whereEncrypted('email', 'alice@example.com')->get();

        $this->assertCount(1, $found);
        $this->assertTrue($found->first()->is($alice));
        $this->assertCount(0, User::whereEncrypted('email', 'nobody@example.com')->get());
        $this->assertCount(2, User::whereEncrypted('email', 'alice@example.com')
            ->orWhereEncrypted('email', 'bob@example.com')->get());
    }

    public function test_where_encrypted_rejects_non_deterministic_columns(): void
    {
        $this->expectException(FieldCryptoException::class);
        User::whereEncrypted('ssn', '123-45-6789')->get();
    }

    public function test_search_keeps_working_across_a_key_rotation(): void
    {
        $v1 = config('field-crypto.keys')['users.email'];
        $alice = $this->create();

        config(['field-crypto.keys.users.email' => null]);
        config(['field-crypto.keys' => ['users.email' => [1 => $v1, 2 => Key::generateEncoded()]] + config('field-crypto.keys')]);
        $this->refreshManager();

        $bob = $this->create(['email' => 'bob@example.com']);

        $this->assertStringStartsWith('fc1:d:1:', $this->raw($alice, 'email'));
        $this->assertStringStartsWith('fc1:d:2:', $this->raw($bob, 'email'));
        $this->assertTrue(User::whereEncrypted('email', 'alice@example.com')->first()->is($alice));
        $this->assertTrue(User::whereEncrypted('email', 'bob@example.com')->first()->is($bob));
    }

    public function test_reveal_is_denied_without_a_gate_and_allowed_with_one(): void
    {
        config(['field-crypto.authorization.bypass_in_console' => false]);
        $user = $this->create()->fresh();

        $this->assertFalse($user->ssn->canReveal());
        $this->assertSame('***-**-6789', $user->ssn->revealOrMask());

        try {
            $user->ssn->reveal();
            $this->fail('Expected reveal() to be denied.');
        } catch (AuthorizationException) {
        }

        Gate::define('view-decrypted', fn ($actor, $model, $attribute) => $attribute === 'ssn');
        $this->actingAs(new Authenticatable);

        $this->assertSame('123-45-6789', $user->ssn->reveal());
        $this->assertFalse($user->email->canReveal());

        $this->assertSame('alice@example.com', FieldCrypto::withoutAuthorization(fn () => $user->email->reveal()));
        $this->assertFalse($user->email->canReveal());
    }

    public function test_blade_output_is_masked_and_reveal_directive_respects_the_gate(): void
    {
        config(['field-crypto.authorization.bypass_in_console' => false]);
        $user = $this->create()->fresh();

        $this->assertSame('***-**-6789', Blade::render('{{ $user->ssn }}', ['user' => $user]));
        $this->assertSame('***-**-6789', Blade::render('@reveal($user->ssn)', ['user' => $user]));

        Gate::define('view-decrypted', fn () => true);
        $this->actingAs(new Authenticatable);

        $this->assertSame('123-45-6789', Blade::render('@reveal($user->ssn)', ['user' => $user]));
    }

    public function test_plaintext_columns_fail_closed_unless_allowed(): void
    {
        $user = $this->create();
        DB::table('users')->where('id', $user->id)->update(['ssn' => 'legacy-plain']);

        try {
            $user->fresh()->ssn->reveal();
            $this->fail('Expected plaintext to be rejected.');
        } catch (DecryptionFailedException) {
        }

        config(['field-crypto.allow_plaintext' => true]);

        $this->assertSame('legacy-plain', $user->fresh()->ssn->reveal());
    }

    public function test_record_binding_blocks_copying_between_rows(): void
    {
        config(['field-crypto.bind_record_id' => true]);

        $a = $this->create();
        $b = $this->create(['email' => 'bob@example.com']);

        // Inserted without an id, so not bound yet; bound on the next write.
        $this->assertStringStartsWith('fc1:r:', $this->raw($a, 'ssn'));
        $a->update(['ssn' => '111-11-1111']);
        $this->assertStringStartsWith('fc1:b:', $this->raw($a, 'ssn'));
        $this->assertSame('111-11-1111', $a->fresh()->ssn->reveal());

        DB::table('users')->where('id', $b->id)->update(['ssn' => $this->raw($a, 'ssn')]);

        $this->expectException(DecryptionFailedException::class);
        $b->fresh()->ssn->reveal();
    }

    public function test_redact_masks_encrypted_values_and_sensitive_keys(): void
    {
        $user = $this->create()->fresh();

        $redacted = FieldCrypto::redact([
            'user' => $user,
            'ssn' => $user->ssn,
            'raw' => $this->raw($user, 'ssn'),
            'nested' => ['Password' => 'hunter2', 'note' => 'fine'],
            'custom' => 'x',
        ], ['custom']);

        $this->assertSame('***-**-6789', $redacted['ssn']);
        $this->assertSame('***-**-6789', $redacted['user']['ssn']);
        $this->assertSame('[REDACTED]', $redacted['raw']);
        $this->assertSame('[REDACTED]', $redacted['nested']['Password']);
        $this->assertSame('fine', $redacted['nested']['note']);
        $this->assertSame('[REDACTED]', $redacted['custom']);
    }

    public function test_encrypted_attributes_are_listed(): void
    {
        $this->assertSame(['email', 'ssn'], (new User)->encryptedAttributes());
    }
}
