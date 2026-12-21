<?php

namespace Jamal\FieldCrypto\Tests\Fixtures;

use Illuminate\Database\Eloquent\Model;
use Jamal\FieldCrypto\Eloquent\Casts\Encrypted;
use Jamal\FieldCrypto\Eloquent\Casts\EncryptedDeterministic;
use Jamal\FieldCrypto\Eloquent\HasEncryptedFields;

class User extends Model
{
    use HasEncryptedFields;

    protected $table = 'users';

    protected $guarded = [];

    protected $casts = [
        'email' => EncryptedDeterministic::class,
        'ssn' => Encrypted::class,
    ];

    protected $encryptedMasking = [
        'email' => ['type' => 'email', 'keep_start' => 2],
        'ssn' => ['pattern' => '***-**-####'],
    ];
}
