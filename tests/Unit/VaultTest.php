<?php

declare(strict_types=1);

namespace Fr3on\Vault\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Fr3on\Vault\Vault;
use Fr3on\Vault\FieldVault;
use Fr3on\Vault\KeyRotator;
use Fr3on\Vault\Kek\LocalKek;

class VaultTest extends TestCase
{
    private LocalKek $kek;
    private Vault $vault;

    protected function setUp(): void
    {
        $this->kek = new LocalKek(random_bytes(32));
        $this->vault = new Vault($this->kek);
    }

    public function testRoundTrip(): void
    {
        $data = ['id' => 1, 'name' => 'John Doe', 'secret' => 'password123'];
        $sealed = $this->vault->seal($data);
        
        $this->assertIsString($sealed);
        $this->assertNotEmpty($sealed);

        $opened = $this->vault->open($sealed);
        $this->assertEquals($data, $opened);
    }

    public function testTamperDetection(): void
    {
        $sealed = $this->vault->seal("Secret Data");
        $binary = sodium_base642bin($sealed, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        
        // Flip a bit in the ciphertext (which starts after 114 bytes of header)
        $binary[strlen($binary) - 1] = chr(ord($binary[strlen($binary) - 1]) ^ 1);
        
        $tampered = sodium_bin2base64($binary, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage("Decryption failed");
        $this->vault->open($tampered);
    }

    public function testKeyRotation(): void
    {
        $data = "Sensitive info";
        $sealed = $this->vault->seal($data);

        $newKek = new LocalKek(random_bytes(32));
        $rotator = new KeyRotator();

        $rotated = $rotator->rotate($sealed, $this->kek, $newKek);

        // Should open with new KEK
        $newVault = new Vault($newKek);
        $this->assertEquals($data, $newVault->open($rotated));

        // Should fail with old KEK
        $this->expectException(\RuntimeException::class);
        $newVaultOpenWithOldKek = new Vault($this->kek);
        $newVaultOpenWithOldKek->open($rotated);
    }

    public function testFieldVault(): void
    {
        $fieldVault = new FieldVault($this->vault);
        $record = [
            'pan' => '4111111111111111',
            'cvv' => '123',
            'name' => 'Ahmed'
        ];

        $sealed = $fieldVault->sealFields(['pan', 'cvv'], $record);

        $this->assertStringStartsWith('v1:', $sealed['pan']);
        $this->assertStringStartsWith('v1:', $sealed['cvv']);
        $this->assertEquals('Ahmed', $sealed['name']);

        $opened = $fieldVault->openFields($sealed);
        $this->assertEquals($record, $opened);
    }
}
