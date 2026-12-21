<?php

namespace Jamal\FieldCrypto;

use Illuminate\Support\Facades\Blade;
use Illuminate\Support\ServiceProvider;
use Jamal\FieldCrypto\Console\KeyAuditCommand;
use Jamal\FieldCrypto\Console\KeyGenerateCommand;
use Jamal\FieldCrypto\Console\KeyRotateCommand;
use Jamal\FieldCrypto\Console\MigrationSuggestCommand;
use Jamal\FieldCrypto\Console\ReencryptCommand;

class FieldCryptoServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/field-crypto.php', 'field-crypto');

        $this->app->singleton(FieldCryptoManager::class, fn ($app) => new FieldCryptoManager($app));
    }

    public function boot(): void
    {
        // {{ $user->ssn }} always prints the mask; @reveal prints the
        // plaintext for users who pass the gate and the mask for the rest.
        Blade::directive('reveal', fn (string $expression) => "<?php echo e(optional({$expression})->revealOrMask()); ?>");

        if (! $this->app->runningInConsole()) {
            return;
        }

        $this->publishes([
            __DIR__.'/../config/field-crypto.php' => config_path('field-crypto.php'),
        ], 'field-crypto-config');

        $this->publishes([
            __DIR__.'/../database/migrations/create_field_crypto_keys_table.php.stub' => database_path(
                'migrations/'.date('Y_m_d_His').'_create_field_crypto_keys_table.php'
            ),
        ], 'field-crypto-migrations');

        $this->commands([
            KeyGenerateCommand::class,
            KeyRotateCommand::class,
            KeyAuditCommand::class,
            ReencryptCommand::class,
            MigrationSuggestCommand::class,
        ]);
    }
}
