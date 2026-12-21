<?php

namespace Jamal\FieldCrypto\Tests;

use Illuminate\Support\Facades\DB;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\Exceptions\KeyNotFoundException;
use Jamal\FieldCrypto\Keys\Key;
use Jamal\FieldCrypto\KeyStores\DatabaseKeyStore;
use Jamal\FieldCrypto\Tests\Fixtures\User;

class KeyStoreAndCommandsTest extends TestCase
{
    public function test_database_store_wraps_keys_and_versions_them(): void
    {
        $this->useDatabaseStore();
        $store = $this->manager()->keyStore();

        $this->assertInstanceOf(DatabaseKeyStore::class, $store);
        $this->assertSame([], $store->versions('users.ssn'));

        $v1 = $store->create('users.ssn');
        $v2 = $store->create('users.ssn');

        $this->assertSame([1, 2], $store->versions('users.ssn'));
        $this->assertSame(2, $store->current('users.ssn')->version);
        $this->assertNotSame($v1->bytes(), $v2->bytes());
        $this->assertSame(['users.ssn'], $store->names());

        // The raw key never appears in the table.
        $wrapped = DB::table('field_crypto_keys')->where('version', 1)->value('wrapped_key');
        $this->assertStringNotContainsString(base64_encode($v1->bytes()), $wrapped);

        // A second process with the same master key reads the same key.
        $store->flush();
        $this->assertSame($v1->bytes(), $store->get('users.ssn', 1)->bytes());
    }

    public function test_database_store_rejects_a_wrong_master_key(): void
    {
        $this->useDatabaseStore();
        $this->manager()->keyStore()->create('users.ssn');

        config(['field-crypto.database.master_key' => Key::generateEncoded()]);

        $this->expectException(FieldCryptoException::class);
        $this->expectExceptionMessage('could not be unwrapped');
        $this->refreshManager()->keyStore()->get('users.ssn', 1);
    }

    public function test_database_store_requires_a_master_key(): void
    {
        config(['field-crypto.store' => 'database', 'field-crypto.database.master_key' => null]);

        $this->expectException(FieldCryptoException::class);
        $this->refreshManager()->keyStore();
    }

    public function test_missing_key_gives_a_clear_error_on_write(): void
    {
        config(['field-crypto.keys' => []]);
        $this->refreshManager();

        $this->expectException(KeyNotFoundException::class);
        $this->expectExceptionMessage('users.email');
        User::create(['email' => 'a@example.com']);
    }

    public function test_generate_prints_a_usable_key(): void
    {
        $this->artisan('field-crypto:key:generate')
            ->expectsOutputToContain('base64:')
            ->assertSuccessful();

        $this->artisan('field-crypto:key:generate', ['name' => 'orders.card'])
            ->expectsOutputToContain('FIELD_CRYPTO_KEY_ORDERS_CARD=base64:')
            ->assertSuccessful();

        $this->artisan('field-crypto:key:generate', ['name' => 'users.ssn'])->assertFailed();
    }

    public function test_generate_and_rotate_with_the_database_store(): void
    {
        $this->useDatabaseStore();

        $this->artisan('field-crypto:key:rotate', ['name' => 'users.ssn'])->assertFailed();
        $this->artisan('field-crypto:key:generate', ['name' => 'users.ssn'])->assertSuccessful();
        $this->artisan('field-crypto:key:rotate', ['name' => 'users.ssn'])->assertSuccessful();

        $this->assertSame([1, 2], $this->manager()->keyStore()->versions('users.ssn'));

        $this->artisan('field-crypto:key:audit')->expectsOutputToContain('users.ssn')->assertSuccessful();
    }

    public function test_rotate_then_reencrypt_moves_every_row_to_the_new_version(): void
    {
        $this->useDatabaseStore();
        $store = $this->manager()->keyStore();
        $store->create('users.email');
        $store->create('users.ssn');

        foreach (range(1, 7) as $i) {
            User::create(['email' => "user{$i}@example.com", 'ssn' => "000-00-000{$i}"]);
        }
        User::create(['email' => null, 'ssn' => null]);

        $store->create('users.email');
        $store->create('users.ssn');

        $this->artisan('field-crypto:reencrypt', ['model' => User::class, 'column' => 'ssn', '--dry-run' => true])
            ->assertSuccessful();
        $this->assertSame(7, DB::table('users')->where('ssn', 'like', 'fc1:r:1:%')->count());

        $this->artisan('field-crypto:reencrypt', ['model' => User::class, 'column' => 'ssn', '--chunk' => 3])
            ->assertSuccessful();
        $this->artisan('field-crypto:reencrypt', ['model' => User::class, 'column' => 'email', '--chunk' => 3])
            ->assertSuccessful();

        $this->assertSame(7, DB::table('users')->where('ssn', 'like', 'fc1:r:2:%')->count());
        $this->assertSame(7, DB::table('users')->where('email', 'like', 'fc1:d:2:%')->count());

        $user = User::whereEncrypted('email', 'user3@example.com')->sole();
        $this->assertSame('000-00-0003', $user->ssn->reveal());

        // Running again is a no-op.
        $before = DB::table('users')->pluck('ssn', 'id')->all();
        $this->artisan('field-crypto:reencrypt', ['model' => User::class, 'column' => 'ssn'])->assertSuccessful();
        $this->assertSame($before, DB::table('users')->pluck('ssn', 'id')->all());
    }

    public function test_reencrypt_can_encrypt_an_existing_plaintext_column(): void
    {
        DB::table('users')->insert([
            ['email' => 'old1@example.com', 'ssn' => '111-11-1111'],
            ['email' => 'old2@example.com', 'ssn' => '222-22-2222'],
        ]);

        $this->artisan('field-crypto:reencrypt', ['model' => User::class, 'column' => 'ssn'])->assertSuccessful();
        $this->assertSame(2, DB::table('users')->where('ssn', 'not like', 'fc1:%')->count());

        foreach (['ssn', 'email'] as $column) {
            $this->artisan('field-crypto:reencrypt', [
                'model' => User::class, 'column' => $column, '--encrypt-plaintext' => true,
            ])->assertSuccessful();
        }

        $this->assertSame(0, DB::table('users')->where('ssn', 'not like', 'fc1:%')->count());

        $user = User::whereEncrypted('email', 'old2@example.com')->sole();
        $this->assertSame('222-22-2222', $user->ssn->reveal());
    }

    public function test_reencrypt_reports_rows_it_cannot_decrypt(): void
    {
        $user = User::create(['email' => 'a@example.com', 'ssn' => '111-11-1111']);
        $other = (new \Jamal\FieldCrypto\Crypto\Cipher(
            new \Jamal\FieldCrypto\KeyStores\ConfigKeyStore(['users.ssn' => [1 => Key::generateEncoded()]]),
            'field-crypto',
        ))->encrypt('x', $this->manager()->contextFor($user, 'ssn'));

        $v1 = config('field-crypto.keys')['users.ssn'];
        config(['field-crypto.keys' => ['users.ssn' => [1 => $v1, 2 => Key::generateEncoded()]] + config('field-crypto.keys')]);
        $this->refreshManager();

        DB::table('users')->where('id', $user->id)->update(['ssn' => $other]);

        $this->artisan('field-crypto:reencrypt', ['model' => User::class, 'column' => 'ssn'])->assertFailed();
        $this->assertSame($other, DB::table('users')->where('id', $user->id)->value('ssn'));
    }

    public function test_reencrypt_rejects_columns_that_are_not_encrypted(): void
    {
        $this->artisan('field-crypto:reencrypt', ['model' => User::class, 'column' => 'name'])->assertFailed();
        $this->artisan('field-crypto:reencrypt', ['model' => 'Nope', 'column' => 'ssn'])->assertFailed();
    }

    public function test_audit_counts_rows_per_version(): void
    {
        User::create(['email' => 'a@example.com', 'ssn' => '111-11-1111']);
        DB::table('users')->insert(['ssn' => 'plain']);

        $this->artisan('field-crypto:key:audit', ['model' => User::class, 'column' => 'ssn'])
            ->expectsOutputToContain('not encrypted')
            ->assertSuccessful();
    }

    public function test_migration_suggest(): void
    {
        $this->artisan('field-crypto:migration:suggest', ['column' => 'email', '--max-length' => 100, '--deterministic' => true])
            ->expectsOutputToContain("\$table->string('email'")
            ->assertSuccessful();

        $this->artisan('field-crypto:migration:suggest', ['column' => 'notes', '--max-length' => 2000])
            ->expectsOutputToContain("\$table->text('notes')")
            ->assertSuccessful();
    }
}
