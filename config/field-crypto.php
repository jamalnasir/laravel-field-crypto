<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Key store
    |--------------------------------------------------------------------------
    |
    | "config"   keys come from the "keys" array below (usually the environment)
    | "database" keys live in a table, wrapped with a master key
    |
    | You may also give the class name of your own
    | Jamal\FieldCrypto\Contracts\KeyStore implementation.
    |
    */

    'store' => env('FIELD_CRYPTO_KEY_STORE', 'config'),

    /*
    |--------------------------------------------------------------------------
    | Keys for the "config" store
    |--------------------------------------------------------------------------
    |
    | Key names default to "<table>.<column>". Give one key, or a list of
    | versions when rotating: the highest version encrypts new data and all
    | listed versions can still decrypt.
    |
    |   'users.ssn'   => env('FIELD_CRYPTO_KEY_USERS_SSN'),
    |   'users.email' => [
    |       1 => env('FIELD_CRYPTO_KEY_USERS_EMAIL_V1'),
    |       2 => env('FIELD_CRYPTO_KEY_USERS_EMAIL_V2'),
    |   ],
    |
    */

    'keys' => [
        //
    ],

    /*
    |--------------------------------------------------------------------------
    | Database key store
    |--------------------------------------------------------------------------
    */

    'database' => [
        'connection' => env('FIELD_CRYPTO_DB_CONNECTION'),
        'table' => 'field_crypto_keys',
        'master_key' => env('FIELD_CRYPTO_MASTER_KEY'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Namespace
    |--------------------------------------------------------------------------
    |
    | Authenticated with every ciphertext. Changing it makes existing data
    | undecryptable, so set it once and leave it.
    |
    */

    'namespace' => env('FIELD_CRYPTO_NAMESPACE', 'field-crypto'),

    /*
    |--------------------------------------------------------------------------
    | Bind values to their row
    |--------------------------------------------------------------------------
    |
    | When on, a value is also tied to its record id whenever the id is known
    | at write time (updates, and inserts with UUID/ULID keys), so it cannot be
    | copied to another row. Rows inserted with an auto-increment id are bound
    | the next time the value is written. Deterministic columns are never bound.
    |
    */

    'bind_record_id' => false,

    /*
    |--------------------------------------------------------------------------
    | Plaintext pass-through
    |--------------------------------------------------------------------------
    |
    | Turn on only while moving an existing plaintext column to encryption.
    | Unencrypted values are then read as they are instead of raising an error.
    |
    */

    'allow_plaintext' => env('FIELD_CRYPTO_ALLOW_PLAINTEXT', false),

    /*
    |--------------------------------------------------------------------------
    | Authorization
    |--------------------------------------------------------------------------
    |
    | reveal() asks this Gate ability, with the model and the attribute name.
    | If you do not define the ability, nobody can reveal values over HTTP.
    | Console commands and queue workers have no user, so by default they are
    | trusted.
    |
    */

    'authorization' => [
        'enabled' => true,
        'ability' => 'view-decrypted',
        'bypass_in_console' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Default masking rule
    |--------------------------------------------------------------------------
    |
    | Used for attributes without their own rule. With nothing kept, the mask
    | has a fixed length so it does not reveal the length of the value.
    |
    */

    'masking' => [
        'mask' => '*',
        'keep_start' => 0,
        'keep_end' => 0,
        'length' => 8,
    ],

    /*
    |--------------------------------------------------------------------------
    | Log redaction
    |--------------------------------------------------------------------------
    |
    | FieldCrypto::redact() replaces the values under these key names.
    |
    */

    'redact' => [
        'replacement' => '[REDACTED]',
        'keys' => ['password', 'password_confirmation', 'secret', 'token', 'api_key', 'authorization'],
    ],

];
