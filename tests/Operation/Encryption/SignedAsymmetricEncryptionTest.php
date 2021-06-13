<?php

declare(strict_types=1);

namespace CoStack\ReversibleHaliteTests\Operation\Encryption;

use CoStack\ReversibleHalite\Operation\Encryption\SignedAsymmetricEncryption;
use ParagonIE\Halite\KeyFactory;
use PHPUnit\Framework\TestCase;

/**
 * @covers \CoStack\ReversibleHalite\Operation\Encryption\SignedAsymmetricEncryption
 */
class SignedAsymmetricEncryptionTest extends TestCase
{
    public function testSignedAsymmetricEncryptionCanBeReversed(): void
    {
        $ourKeyPair = KeyFactory::generateSignatureKeyPair();
        $theirKeyPair = KeyFactory::generateSignatureKeyPair();

        $signedAsymmetricEncryption = new SignedAsymmetricEncryption(
            $ourKeyPair->getSecretKey()->getRawKeyMaterial(),
            $theirKeyPair->getPublicKey()->getRawKeyMaterial()
        );

        $string = 'My super secret string';

        $intermediate = $signedAsymmetricEncryption->execute($string);

        $signedAsymmetricEncryption = new SignedAsymmetricEncryption(
            $theirKeyPair->getSecretKey()->getRawKeyMaterial(),
            $ourKeyPair->getPublicKey()->getRawKeyMaterial()
        );

        $actual = $signedAsymmetricEncryption->reverse($intermediate);

        $this->assertSame($string, $actual);
    }
}
