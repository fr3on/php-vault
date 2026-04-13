<?php

declare(strict_types=1);

namespace Fr3on\Vault\Envelope;

/**
 * Serializes and deserializes Envelopes into the v1 wire format.
 */
class EnvelopeSerializer
{
    private const ENCRYPTED_DEK_SIZE = 64; // Spec mandates 64 bytes
    private const SECRETBOX_NONCE_SIZE = 24;
    private const DEK_NONCE_SIZE = 24;
    private const HEADER_SIZE = 1 + 1 + self::ENCRYPTED_DEK_SIZE + self::SECRETBOX_NONCE_SIZE + self::DEK_NONCE_SIZE; // 114 bytes

    /**
     * Serializes an Envelope into a URL-safe Base64 string.
     */
    public function serialize(Envelope $envelope): string
    {
        // Pad encryptedDek to 64 bytes if it's shorter (Libsodium secretbox output is usually 48B)
        // We pad with null bytes.
        $paddedDek = str_pad($envelope->encryptedDek, self::ENCRYPTED_DEK_SIZE, "\0", STR_PAD_RIGHT);

        $binary = pack(
            'CCa' . self::ENCRYPTED_DEK_SIZE . 'a' . self::SECRETBOX_NONCE_SIZE . 'a' . self::DEK_NONCE_SIZE,
            $envelope->version,
            $envelope->algorithm,
            $paddedDek,
            $envelope->secretboxNonce,
            $envelope->dekNonce
        );

        $binary .= $envelope->ciphertext;

        return sodium_bin2base64($binary, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    /**
     * Deserializes a string back into an Envelope object.
     */
    public function deserialize(string $sealed): Envelope
    {
        $binary = sodium_base642bin($sealed, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);

        if (strlen($binary) < self::HEADER_SIZE) {
            throw new \InvalidArgumentException("Invalid sealed payload: too short.");
        }

        $header = unpack(
            'Cversion/Calgorithm/a' . self::ENCRYPTED_DEK_SIZE . 'encryptedDek/a' . self::SECRETBOX_NONCE_SIZE . 'secretboxNonce/a' . self::DEK_NONCE_SIZE . 'dekNonce',
            $binary
        );

        if ($header === false) {
            throw new \RuntimeException("Failed to unpack envelope header.");
        }

        $ciphertext = substr($binary, self::HEADER_SIZE);

        // Remove padding from encryptedDek. 
        // We know that for v1 (secretbox), it's 48 bytes (32 key + 16 MAC).
        // If we want to be more generic, we'd need to know the algorithm's expected size.
        // For now, we strictly follow secretbox (48B).
        $encryptedDek = substr($header['encryptedDek'], 0, 48);

        return new Envelope(
            (int) $header['version'],
            (int) $header['algorithm'],
            $encryptedDek,
            $header['secretboxNonce'],
            $header['dekNonce'],
            $ciphertext
        );
    }
}
