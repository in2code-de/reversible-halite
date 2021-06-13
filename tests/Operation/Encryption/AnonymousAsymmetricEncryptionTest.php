<?php

declare(strict_types=1);

namespace CoStack\ReversibleHaliteTests\Operation\Encryption;

use CoStack\Reversible\Exception\MissingPrivateKeyException;
use CoStack\Reversible\Exception\MissingPublicKeyException;
use CoStack\ReversibleHalite\Operation\Encryption\AnonymousAsymmetricEncryption;
use ParagonIE\Halite\KeyFactory;
use PHPUnit\Framework\TestCase;

/**
 * @coversDefaultClass \CoStack\ReversibleHalite\Operation\Encryption\AnonymousAsymmetricEncryption
 */
class AnonymousAsymmetricEncryptionTest extends TestCase
{
    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testAnonymousAsymmetricEncryptionCanBeReversed(): void
    {
        $receiverKeyPair = KeyFactory::generateEncryptionKeyPair();

        $string = 'My super secret message';

        $anonymousAsymmetricEncryption = new AnonymousAsymmetricEncryption(
            null,
            $receiverKeyPair->getPublicKey()->getRawKeyMaterial()
        );

        $intermediate = $anonymousAsymmetricEncryption->execute($string);

        $receiverReversible = new AnonymousAsymmetricEncryption(
            $receiverKeyPair->getSecretKey()->getRawKeyMaterial(),
            null
        );

        $actual = $receiverReversible->reverse($intermediate);

        $this->assertSame($string, $actual);
    }

    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     */
    public function testAnonymousAsymmetricEncryptionThrowsExceptionIsThePublicKeyForEncryptionIsMissing(): void
    {
        $anonymousAsymmetricEncryption = new AnonymousAsymmetricEncryption();

        $this->expectException(MissingPublicKeyException::class);

        $anonymousAsymmetricEncryption->execute('foo');
    }

    /**
     * @covers ::__construct
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testAnonymousAsymmetricEncryptionThrowsExceptionIsThePrivateKeyForDecryptionIsMissing(): void
    {
        $anonymousAsymmetricEncryption = new AnonymousAsymmetricEncryption();

        $this->expectException(MissingPrivateKeyException::class);

        $anonymousAsymmetricEncryption->reverse('foo');
    }
}
