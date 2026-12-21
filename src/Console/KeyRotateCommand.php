<?php

namespace Jamal\FieldCrypto\Console;

use Illuminate\Console\Command;
use Jamal\FieldCrypto\Contracts\WritableKeyStore;
use Jamal\FieldCrypto\FieldCryptoManager;

class KeyRotateCommand extends Command
{
    use ResolvesEncryptedColumns;

    protected $signature = 'field-crypto:key:rotate {name : Key name, e.g. users.email}';

    protected $description = 'Add a new version of a key. Old versions keep decrypting existing data';

    public function handle(FieldCryptoManager $manager): int
    {
        $name = $this->argument('name');
        $store = $manager->keyStore();
        $versions = $store->versions($name);

        if ($versions === []) {
            $this->error("Key [{$name}] does not exist. Use field-crypto:key:generate first.");

            return self::FAILURE;
        }

        if ($store instanceof WritableKeyStore) {
            $key = $store->create($name);
            $this->info("Key [{$name}] is now at v{$key->version}. New writes use it immediately.");
        } else {
            $next = end($versions) + 1;

            $this->line('Add this to your environment (keep a backup somewhere safe):');
            $this->newLine();
            $this->line($this->envName($name, $next).'='.$manager->generateKey());
            $this->newLine();
            $this->line("Then list it in config/field-crypto.php as version {$next} of '{$name}',");
            $this->line('keeping every older version in place:');
            $this->newLine();
            $this->line("'{$name}' => [");
            foreach ($versions as $version) {
                $this->line("    {$version} => env('...'),  // existing");
            }
            $this->line("    {$next} => env('".$this->envName($name, $next)."'),");
            $this->line('],');
            $this->newLine();
        }

        $this->line('Move existing rows to the new version with:');
        $this->line('  php artisan field-crypto:reencrypt <Model> <column>');
        $this->line('Do not remove an old version until field-crypto:key:audit shows no rows on it.');

        return self::SUCCESS;
    }
}
