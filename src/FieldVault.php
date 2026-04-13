<?php

declare(strict_types=1);

namespace Fr3on\Vault;

/**
 * Service for sealing and opening specific fields within an associative array.
 */
class FieldVault
{
    private const SEAL_PREFIX = 'v1:';

    public function __construct(
        private readonly Vault $vault
    ) {}

    /**
     * Seals specified fields in an array.
     * 
     * @param array<int, string> $fields
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function sealFields(array $fields, array $record): array
    {
        foreach ($fields as $field) {
            if (!isset($record[$field])) {
                continue;
            }

            $record[$field] = self::SEAL_PREFIX . $this->vault->seal($record[$field]);
        }

        return $record;
    }

    /**
     * Opens sealed fields in an array.
     * 
     * @param array<string, mixed> $record
     * @return array<string, mixed>
     */
    public function openFields(array $record): array
    {
        foreach ($record as $key => $value) {
            if (!is_string($value) || !str_starts_with($value, self::SEAL_PREFIX)) {
                continue;
            }

            $sealed = substr($value, strlen(self::SEAL_PREFIX));
            try {
                $record[$key] = $this->vault->open($sealed);
            } catch (\Throwable) {
                // If it fails to open, we leave it as is (might not be a valid envelope)
                continue;
            }
        }

        return $record;
    }
}
