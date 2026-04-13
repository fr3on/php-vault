<?php

declare(strict_types=1);

namespace Fr3on\Vault\Codec;

/**
 * Interface for encoding and decoding structured data for storage in the vault.
 */
interface CodecInterface
{
    /**
     * Encodes mixed data into a string for encryption.
     * 
     * @param mixed $data
     * @return string
     */
    public function encode(mixed $data): string;

    /**
     * Decodes a string back into its original mixed data structure.
     * 
     * @param string $encoded
     * @return mixed
     */
    public function decode(string $encoded): mixed;
}
