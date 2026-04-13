<?php

declare(strict_types=1);

namespace Fr3on\Vault\Kek;

use SensitiveParameter;

/**
 * Interface for Master Key Encryption Keys (KEK).
 */
interface KekInterface
{
    /**
     * Encrypts a raw DEK.
     * 
     * @param string $dek Raw 32-byte DEK
     * @param string $nonce 24-byte nonce
     * @return string Encrypted DEK (including MAC)
     */
    public function encrypt(
        #[SensitiveParameter]
        string $dek,
        string $nonce
    ): string;

    /**
     * Decrypts an encrypted DEK.
     * 
     * @param string $encryptedDek Encrypted DEK (including MAC)
     * @param string $nonce 24-byte nonce
     * @return string Raw 32-byte DEK
     */
    public function decrypt(
        string $encryptedDek,
        string $nonce
    ): string;
}
