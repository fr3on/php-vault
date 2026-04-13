<?php

declare(strict_types=1);

namespace Fr3on\Vault\Dek;

use SensitiveParameter;

/**
 * Data Encryption Key (DEK).
 * 
 * This is a final, readonly value object that wraps the raw key bytes.
 * It ensures the key material is never accidentally dumped or serialized, 
 * and is wiped from memory when no longer needed.
 */
final class Dek
{
    /**
     * @param string $key Raw 32-byte key material
     */
    public function __construct(
        #[SensitiveParameter]
        private string $key
    ) {
        if (strlen($this->key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new \InvalidArgumentException(sprintf(
                "DEK must be exactly %d bytes, %d given.",
                SODIUM_CRYPTO_SECRETBOX_KEYBYTES,
                strlen($this->key)
            ));
        }
    }

    /**
     * Returns the raw key bytes.
     * Use with extreme caution.
     */
    public function getRawKey(): string
    {
        return $this->key;
    }

    /**
     * Wipes the key material from memory when the object is destroyed.
     */
    public function __destruct()
    {
        /** @phpstan-ignore-next-line */
        sodium_memzero($this->key);
    }

    /**
     * Prevents the raw key from being revealed in debug dumps (var_dump, print_r).
     * 
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['key' => '**redacted**'];
    }

    /**
     * Prevents serialization of the DEK.
     * 
     * @return array<empty>
     */
    public function __sleep(): array
    {
        throw new \LogicException("Dek objects cannot be serialized.");
    }
}
