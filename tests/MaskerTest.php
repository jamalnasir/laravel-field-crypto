<?php

namespace Jamal\FieldCrypto\Tests;

use Jamal\FieldCrypto\Masking\Masker;
use PHPUnit\Framework\TestCase;

class MaskerTest extends TestCase
{
    public function test_default_hides_everything_with_a_fixed_length(): void
    {
        $masker = new Masker;

        $this->assertSame('********', $masker->mask('abc'));
        $this->assertSame('********', $masker->mask('a much longer secret value'));
    }

    public function test_keep_edges(): void
    {
        $masker = new Masker;

        $this->assertSame('************1111', $masker->mask('4111111111111111', ['keep_end' => 4]));
        $this->assertSame('41##########1111', $masker->mask('4111111111111111', ['keep_start' => 2, 'keep_end' => 4, 'mask' => '#']));
    }

    public function test_short_values_are_fully_masked(): void
    {
        $this->assertSame('***', (new Masker)->mask('abc', ['keep_start' => 2, 'keep_end' => 2]));
    }

    public function test_email(): void
    {
        $masker = new Masker;

        $this->assertSame('al***@example.com', $masker->mask('alice@example.com', ['type' => 'email', 'keep_start' => 2]));
        $this->assertSame('**@example.com', $masker->mask('al@example.com', ['type' => 'email', 'keep_start' => 2]));
        $this->assertSame('********', $masker->mask('not-an-email', ['type' => 'email']));
    }

    public function test_pattern(): void
    {
        $masker = new Masker;

        $this->assertSame('***-**-6789', $masker->mask('123-45-6789', ['pattern' => '***-**-####']));
        $this->assertSame('***-**-6789', $masker->mask('123456789', ['pattern' => '***-**-####']));
        $this->assertSame('***-**-6***', $masker->mask('123456', ['pattern' => '***-**-####']));
    }

    public function test_multibyte(): void
    {
        $this->assertSame('ż**ć', (new Masker)->mask('żółć', ['keep_start' => 1, 'keep_end' => 1]));
    }
}
