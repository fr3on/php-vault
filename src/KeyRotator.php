<?php

declare(strict_types=1);

namespace Fr3on\Vault;

use Fr3on\Vault\Kek\KekInterface;
use Fr3on\Vault\Envelope\Envelope;
use Fr3on\Vault\Envelope\EnvelopeSerializer;

/**
 * Service for rotating Master Keys (KEK) without re-encrypting the underlying data.
 */
class KeyRotator
{
    private readonly EnvelopeSerializer $serializer;

    public function __construct(
        ?EnvelopeSerializer $serializer = null
    ) {
        $this->serializer = $serializer ?? new EnvelopeSerializer();
    }

    /**
     * Re-encrypts the DEK using a new KEK.
     * 
     * @param string $sealed The sealed envelope
     * @param KekInterface $oldKek The KEK used to encrypt the DEK originally
     * @param KekInterface $newKek The new KEK to use
     * @return string New sealed envelope with same ciphertext but new encrypted DEK
     */
    public function rotate(string $sealed, KekInterface $oldKek, KekInterface $newKek): string
    {
        // 1. Deserialize
        $envelope = $this->serializer->deserialize($sealed);

        // 2. Decrypt DEK with OLD KEK
        $rawDek = $oldKek->decrypt($envelope->encryptedDek, $envelope->secretboxNonce);

        // 3. Prepare NEW secretbox nonce (Good practice to use a fresh nonce for re-encryption)
        $newSecretboxNonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        // 4. Encrypt DEK with NEW KEK
        $newEncryptedDek = $newKek->encrypt($rawDek, $newSecretboxNonce);

        // Cleanup raw key bytes
        sodium_memzero($rawDek);

        // 5. Build NEW Envelope
        $newEnvelope = new Envelope(
            $envelope->version,
            $envelope->algorithm,
            $newEncryptedDek,
            $newSecretboxNonce,
            $envelope->dekNonce,
            $envelope->ciphertext
        );

        return $this->serializer->serialize($newEnvelope);
    }
}
