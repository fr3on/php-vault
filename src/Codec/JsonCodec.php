<?php

declare(strict_types=1);

namespace Fr3on\Vault\Codec;

/**
 * Default codec using JSON serialization.
 */
final class JsonCodec implements CodecInterface
{
    /**
     * @param mixed $data
     * @return string
     * @throws \RuntimeException
     */
    public function encode(mixed $data): string
    {
        try {
            return json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (\JsonException $e) {
            throw new \RuntimeException("Failed to encode data as JSON: " . $e->getMessage(), 0, $e);
        }
    }

    /**
     * @param string $encoded
     * @return mixed
     * @throws \RuntimeException
     */
    public function decode(string $encoded): mixed
    {
        try {
            return json_decode($encoded, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \RuntimeException("Failed to decode data from JSON: " . $e->getMessage(), 0, $e);
        }
    }
}
