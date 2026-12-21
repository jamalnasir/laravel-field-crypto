<?php

namespace Jamal\FieldCrypto\Console;

use Illuminate\Console\Command;
use Jamal\FieldCrypto\Crypto\Envelope;
use Jamal\FieldCrypto\Crypto\FieldContext;
use Jamal\FieldCrypto\Exceptions\FieldCryptoException;
use Jamal\FieldCrypto\FieldCryptoManager;

class ReencryptCommand extends Command
{
    use ResolvesEncryptedColumns;

    protected $signature = 'field-crypto:reencrypt
        {model : Model class, e.g. App\\Models\\User (or just User)}
        {column : Encrypted column}
        {--chunk=500 : Rows per batch}
        {--encrypt-plaintext : Also encrypt values that are still plaintext}
        {--dry-run : Report what would change without writing}';

    protected $description = 'Re-encrypt a column with the current key version';

    public function handle(FieldCryptoManager $manager): int
    {
        try {
            [$model, $definition] = $this->resolveColumn($manager, $this->argument('model'), $this->argument('column'));
            $cipher = $manager->cipher();
            $current = $cipher->currentVersion($definition['key']);
        } catch (FieldCryptoException $e) {
            $this->error($e->getMessage());

            return self::FAILURE;
        }

        $column = $this->argument('column');
        $table = $model->getTable();
        $keyName = $model->getKeyName();
        $dryRun = (bool) $this->option('dry-run');
        $encryptPlaintext = (bool) $this->option('encrypt-plaintext');
        $bind = $manager->bindsRecordId() && ! $definition['deterministic'];
        $connection = $model->getConnection();

        $stats = ['updated' => 0, 'current' => 0, 'plaintext' => 0, 'changed' => 0, 'failed' => 0];

        $connection->table($table)
            ->select([$keyName, $column])
            ->whereNotNull($column)
            ->chunkById(max(1, (int) $this->option('chunk')), function ($rows) use (
                &$stats, $connection, $table, $keyName, $column, $definition, $cipher, $current, $dryRun, $encryptPlaintext, $bind
            ) {
                foreach ($rows as $row) {
                    $stored = (string) $row->{$column};
                    $context = new FieldContext($table, $column, $definition['key'], (string) $row->{$keyName});
                    $envelope = Envelope::parse($stored);

                    if ($envelope === null) {
                        if (! $encryptPlaintext) {
                            $stats['plaintext']++;

                            continue;
                        }

                        $plaintext = $stored;
                    } elseif ($envelope->version === $current && ! ($bind && $envelope->mode === Envelope::MODE_RANDOM)) {
                        $stats['current']++;

                        continue;
                    } else {
                        try {
                            $plaintext = $cipher->decrypt($stored, $context);
                        } catch (FieldCryptoException $e) {
                            $stats['failed']++;
                            $this->warn("Row {$row->{$keyName}}: {$e->getMessage()}");

                            continue;
                        }
                    }

                    if ($dryRun) {
                        $stats['updated']++;

                        continue;
                    }

                    $fresh = $definition['deterministic']
                        ? $cipher->encryptDeterministic($plaintext, $context)
                        : $cipher->encrypt($plaintext, $context, $bind);

                    // Only overwrite the exact value that was read, so a row
                    // edited by the application in the meantime is left alone.
                    $affected = $connection->table($table)
                        ->where($keyName, $row->{$keyName})
                        ->where($column, $stored)
                        ->update([$column => $fresh]);

                    $stats[$affected > 0 ? 'updated' : 'changed']++;
                }
            }, $keyName);

        $this->table(['Result', 'Rows'], [
            [$dryRun ? 'would re-encrypt' : 're-encrypted', $stats['updated']],
            ['already on current key', $stats['current']],
            ['plaintext, skipped', $stats['plaintext']],
            ['changed meanwhile, skipped', $stats['changed']],
            ['failed to decrypt', $stats['failed']],
        ]);

        if ($stats['plaintext'] > 0) {
            $this->line('Run again with --encrypt-plaintext to encrypt the plaintext rows.');
        }

        return $stats['failed'] > 0 ? self::FAILURE : self::SUCCESS;
    }
}
