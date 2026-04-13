<?php

declare(strict_types=1);

namespace Fr3on\Vault;

use Fr3on\Vault\Dek\Dek;
use Fr3on\Vault\Dek\DekFactory;
use Fr3on\Vault\Kek\KekInterface;
use Fr3on\Vault\Envelope\Envelope;
use Fr3on\Vault\Envelope\EnvelopeSerializer;
use Fr3on\Vault\Codec\CodecInterface;
use Fr3on\Vault\Codec\JsonCodec;

/**
 * Main entry point for the Vault encryption service.
 */
class Vault
{
    private const VERSION = 1;
    private const ALGORITHM_XCHACHA20 = 1;

    private readonly DekFactory $dekFactory;
    private readonly EnvelopeSerializer $serializer;
    private readonly CodecInterface $codec;

    public function __construct(
        private readonly KekInterface $kek,
        ?CodecInterface $codec = null,
        ?DekFactory $dekFactory = null,
        ?EnvelopeSerializer $serializer = null
    ) {
        $this->codec = $codec ?? new JsonCodec();
        $this->dekFactory = $dekFactory ?? new DekFactory();
        $this->serializer = $serializer ?? new EnvelopeSerializer();
    }

    /**
     * Seals data into an encrypted envelope.
     * 
     * @param mixed $data
     * @return string URL-safe Base64 envelope
     */
    public function seal(mixed $data): string
    {
        // 1. Generate unique DEK
        $dek = $this->dekFactory->create();

        // 2. Prepare nonces
        $secretboxNonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $dekNonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);

        // 3. Encrypt DEK with KEK
        $encryptedDek = $this->kek->encrypt($dek->getRawKey(), $secretboxNonce);

        // 4. Encode and Encrypt Data with DEK
        $plaintext = $this->codec->encode($data);
        $ciphertext = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            $plaintext,
            '', // No associated data for now
            $dekNonce,
            $dek->getRawKey()
        );

        // 5. Build Envelope
        $envelope = new Envelope(
            self::VERSION,
            self::ALGORITHM_XCHACHA20,
            $encryptedDek,
            $secretboxNonce,
            $dekNonce,
            $ciphertext
        );

        return $this->serializer->serialize($envelope);
    }

    /**
     * Opens a sealed envelope and returns the original data.
     * 
     * @param string $sealed URL-safe Base64 envelope
     * @return mixed
     * @throws \RuntimeException If decryption fails or data is tampered
     */
    public function open(string $sealed): mixed
    {
        // 1. Deserialize
        $envelope = $this->serializer->deserialize($sealed);

        // 2. Decrypt DEK with KEK
        $rawDek = $this->kek->decrypt($envelope->encryptedDek, $envelope->secretboxNonce);
        
        // 3. Decrypt Ciphertext with DEK
        $plaintext = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            $envelope->ciphertext,
            '',
            $envelope->dekNonce,
            $rawDek
        );

        // Cleanup raw key bytes as soon as possible
        sodium_memzero($rawDek);

        if ($plaintext === false) {
            throw new \RuntimeException("Decryption failed. Envelope may be tampered or KEK is incorrect.");
        }

        // 4. Decode data
        return $this->codec->decode($plaintext);
    }
}
