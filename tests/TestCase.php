<?php

namespace Jamal\FieldCrypto\Tests;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Jamal\FieldCrypto\FieldCryptoManager;
use Jamal\FieldCrypto\FieldCryptoServiceProvider;
use Jamal\FieldCrypto\Keys\Key;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [FieldCryptoServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('database.default', 'testing');
        $app['config']->set('database.connections.testing', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);

        $app['config']->set('field-crypto.keys', [
            'users.email' => Key::generateEncoded(),
            'users.ssn' => Key::generateEncoded(),
        ]);
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $table) {
            $table->id();
            $table->string('name')->nullable();
            $table->string('email')->nullable()->index();
            $table->text('ssn')->nullable();
            $table->timestamps();
        });

        Schema::create('field_crypto_keys', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->unsignedInteger('version');
            $table->text('wrapped_key');
            $table->timestamp('created_at')->nullable();
            $table->unique(['name', 'version']);
        });
    }

    protected function manager(): FieldCryptoManager
    {
        return $this->app->make(FieldCryptoManager::class);
    }

    /**
     * Rebuild the manager after changing configuration.
     */
    protected function refreshManager(): FieldCryptoManager
    {
        $this->app->forgetInstance(FieldCryptoManager::class);

        return $this->manager();
    }

    protected function useDatabaseStore(): void
    {
        config([
            'field-crypto.store' => 'database',
            'field-crypto.database.master_key' => Key::generateEncoded(),
        ]);

        $this->refreshManager();
    }
}
