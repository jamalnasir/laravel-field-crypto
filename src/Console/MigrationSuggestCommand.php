<?php

namespace Jamal\FieldCrypto\Console;

use Illuminate\Console\Command;
use Jamal\FieldCrypto\Crypto\Envelope;

class MigrationSuggestCommand extends Command
{
    protected $signature = 'field-crypto:migration:suggest
        {column : Column name}
        {--max-length=255 : Longest plaintext, in characters}
        {--deterministic : The column uses the EncryptedDeterministic cast}';

    protected $description = 'Suggest a column definition that fits the encrypted value';

    public function handle(): int
    {
        $column = $this->argument('column');
        $characters = max(1, (int) $this->option('max-length'));

        // Worst case of 4 bytes per character in UTF-8.
        $length = Envelope::storedLength($characters * 4);

        $this->line("A {$characters}-character value needs up to {$length} characters once encrypted.");
        $this->newLine();

        if ($this->option('deterministic')) {
            if ($length <= 768) {
                $this->line("\$table->string('{$column}', {$length})->nullable()->index();");
            } else {
                $this->line("\$table->text('{$column}')->nullable();");
                $this->warn('This is too long for a regular index on most databases; lower --max-length to make it searchable.');
            }
        } else {
            $this->line($length <= 255
                ? "\$table->string('{$column}', {$length})->nullable();"
                : "\$table->text('{$column}')->nullable();");
        }

        return self::SUCCESS;
    }
}
