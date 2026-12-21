<?php

namespace Jamal\FieldCrypto\Console;

use Illuminate\Console\Command;
use Jamal\FieldCrypto\Contracts\WritableKeyStore;
use Jamal\FieldCrypto\FieldCryptoManager;

class KeyGenerateCommand extends Command
{
    use ResolvesEncryptedColumns;

    protected $signature = 'field-crypto:key:generate
        {name? : Key name, e.g. users.email. Omit to print a bare key (for the master key)}';

    protected $description = 'Generate a field encryption key';

    public function handle(FieldCryptoManager $manager): int
    {
        $name = $this->argument('name');

        if ($name === null) {
            $this->line($manager->generateKey());

            return self::SUCCESS;
        }

        $store = $manager->keyStore();

        if ($store->versions($name) !== []) {
            $this->error("Key [{$name}] already exists. Use field-crypto:key:rotate to add a new version.");

            return self::FAILURE;
        }

        if ($store instanceof WritableKeyStore) {
            $key = $store->create($name);
            $this->info("Created key [{$name}] v{$key->version}.");

            return self::SUCCESS;
        }

        $env = $this->envName($name);

        $this->line('Add this to your environment (keep a backup somewhere safe):');
        $this->newLine();
        $this->line("{$env}={$manager->generateKey()}");
        $this->newLine();
        $this->line("Then reference it in config/field-crypto.php under 'keys':");
        $this->newLine();
        $this->line("'{$name}' => env('{$env}'),");

        return self::SUCCESS;
    }
}
