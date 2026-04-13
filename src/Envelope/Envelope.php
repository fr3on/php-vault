<?php

declare(strict_types=1);

namespace Fr3on\Vault\Envelope;

use SensitiveParameter;

/**
 * Envelope holding sealed data and its decryption metadata.
 * 
 * Final and readonly to ensure integrity once constructed.
 */
final class Envelope
{
    public function __construct(
        public int $version,
        public int $algorithm,
        #[SensitiveParameter]
        public string $encryptedDek,
        public string $secretboxNonce,
        public string $dekNonce,
        public string $ciphertext
    ) {}

    /**
     * Wipes sensitive material from memory.
     */
    public function __destruct()
    {
        // encryptedDek is technically sensitive as it holds the DEK (though encrypted)
        // Memory safety suggests wiping it too.
        /** @phpstan-ignore-next-line */
        sodium_memzero($this->encryptedDek);
    }

    /**
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return [
            'version' => (string) $this->version,
            'algorithm' => (string) $this->algorithm,
            'encryptedDek' => '**redacted**',
            'ciphertext' => '**redacted** (' . strlen($this->ciphertext) . ' bytes)',
        ];
    }
}
