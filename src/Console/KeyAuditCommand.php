<?php

namespace Jamal\FieldCrypto\Console;

use Illuminate\Console\Command;
use Jamal\FieldCrypto\Crypto\Envelope;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\FieldCryptoManager;

class KeyAuditCommand extends Command
{
    use ResolvesEncryptedColumns;

    protected $signature = 'field-crypto:key:audit
        {model? : Model class, to count rows per key version}
        {column? : Encrypted column on that model}';

    protected $description = 'List keys and versions, or show which key versions a column still uses';

    public function handle(FieldCryptoManager $manager): int
    {
        $store = $manager->keyStore();

        if ($this->argument('model') === null) {
            $rows = [];

            foreach ($store->names() as $name) {
                $versions = $store->versions($name);
                $rows[] = [$name, implode(', ', $versions), end($versions)];
            }

            if ($rows === []) {
                $this->warn('No keys are configured.');

                return self::SUCCESS;
            }

            $this->table(['Key', 'Versions', 'Current'], $rows);

            return self::SUCCESS;
        }

        if ($this->argument('column') === null) {
            $this->error('Give both a model and a column.');

            return self::FAILURE;
        }

        try {
            [$model, $definition] = $this->resolveColumn($manager, $this->argument('model'), $this->argument('column'));
        } catch (FieldCryptoException $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        $column = $this->argument('column');
        $versions = $store->versions($definition['key']);
        $current = $versions === [] ? null : end($versions);
        $query = fn () => $model->getConnection()->table($model->getTable())->whereNotNull($column);

        $rows = [];
        $counted = 0;

        foreach ($versions as $version) {
            $count = $query()->where($column, 'like', Envelope::PREFIX.':_:'.$version.':%')->count();
            $counted += $count;
            $rows[] = ["v{$version}".($version === $current ? ' (current)' : ''), $count];
        }

        $encrypted = $query()->where($column, 'like', Envelope::PREFIX.':_:%')->count();
        $total = $query()->count();

        if ($encrypted > $counted) {
            $rows[] = ['unknown key version', $encrypted - $counted];
        }

        $rows[] = ['not encrypted', $total - $encrypted];

        $this->line("Key [{$definition['key']}] for {$model->getTable()}.{$column}:");
        $this->table(['Stored as', 'Rows'], $rows);

        return self::SUCCESS;
    }
}
