<?php

declare(strict_types=1);

namespace Fr3on\Vault\Dek;

/**
 * Factory for creating fresh Data Encryption Keys.
 */
class DekFactory
{
    /**
     * Generates a new random DEK.
     * 
     * @return Dek
     */
    public function create(): Dek
    {
        return new Dek(random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES));
    }
}
