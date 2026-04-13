<?php

declare(strict_types=1);

namespace Fr3on\Vault\Kek;

use SensitiveParameter;

/**
 * Master Key stored locally (constructor or env).
 */
final class LocalKek implements KekInterface
{
    /**
     * @param string $key Raw 32-byte master key
     */
    public function __construct(
        #[SensitiveParameter]
        private string $key
    ) {
        if (strlen($this->key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new \InvalidArgumentException(sprintf(
                "KEK must be exactly %d bytes.",
                SODIUM_CRYPTO_SECRETBOX_KEYBYTES
            ));
        }
    }

    public function encrypt(
        #[SensitiveParameter]
        string $dek,
        string $nonce
    ): string {
        return sodium_crypto_secretbox($dek, $nonce, $this->key);
    }

    public function decrypt(
        string $encryptedDek,
        string $nonce
    ): string {
        $decrypted = sodium_crypto_secretbox_open($encryptedDek, $nonce, $this->key);
        
        if ($decrypted === false) {
            throw new \RuntimeException("DEK decryption failed. Possible KEK mismatch or tamper.");
        }

        return $decrypted;
    }

    public function __destruct()
    {
        /** @phpstan-ignore-next-line */
        sodium_memzero($this->key);
    }

    /**
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['key' => '**redacted**'];
    }
}
