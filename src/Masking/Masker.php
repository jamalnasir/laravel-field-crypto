<?php

namespace Jamal\FieldCrypto\Masking;

use SensitiveParameter;

class Masker
{
    /**
     * @param  array<string, mixed>  $defaults
     */
    public function __construct(private readonly array $defaults = [])
    {
    }

    /**
     * Mask a value. Supported rules:
     *
     *   ['pattern' => '***-**-####']                 "#" shows a character, "*" hides it
     *   ['type' => 'email', 'keep_start' => 1, ...]  hides the local part, keeps the domain
     *   ['keep_start' => 0, 'keep_end' => 4]         keeps the edges
     *   []                                           hides everything, including the length
     *
     * @param  array<string, mixed>  $rule
     */
    public function mask(#[SensitiveParameter] string $value, array $rule = []): string
    {
        $rule += $this->defaults;
        $char = (string) ($rule['mask'] ?? '*');
        $char = $char === '' ? '*' : mb_substr($char, 0, 1);

        if (isset($rule['pattern']) && is_string($rule['pattern'])) {
            return $this->pattern($value, $rule['pattern'], $char);
        }

        $start = max(0, (int) ($rule['keep_start'] ?? 0));
        $end = max(0, (int) ($rule['keep_end'] ?? 0));

        if (($rule['type'] ?? null) === 'email' && ($at = mb_strrpos($value, '@')) !== false && $at > 0) {
            return $this->edges(mb_substr($value, 0, $at), $start, $end, $char).mb_substr($value, $at);
        }

        if ($start === 0 && $end === 0) {
            return str_repeat($char, max(1, (int) ($rule['length'] ?? 8)));
        }

        return $this->edges($value, $start, $end, $char);
    }

    private function edges(string $value, int $start, int $end, string $char): string
    {
        $length = mb_strlen($value);

        // Never reveal more than half of a short value.
        if ($start + $end > intdiv($length, 2)) {
            return str_repeat($char, max(1, $length));
        }

        return mb_substr($value, 0, $start)
            .str_repeat($char, $length - $start - $end)
            .($end > 0 ? mb_substr($value, -$end) : '');
    }

    private function pattern(string $value, string $pattern, string $char): string
    {
        $chars = mb_str_split($value);
        $position = 0;
        $out = '';

        foreach (mb_str_split($pattern) as $symbol) {
            if ($symbol === '#' || $symbol === '*') {
                $current = $chars[$position] ?? null;
                $position++;

                $out .= $symbol === '#' && $current !== null ? $current : $char;

                continue;
            }

            $out .= $symbol;

            if (($chars[$position] ?? null) === $symbol) {
                $position++;
            }
        }

        return $out;
    }
}
