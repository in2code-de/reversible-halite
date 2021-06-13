<?php

declare(strict_types=1);

namespace CoStack\ReversibleHaliteTests\Operation\Security;

use CoStack\Reversible\Exception\DecryptionFailedException;
use CoStack\Reversible\Exception\MissingPrivateKeyException;
use CoStack\Reversible\Exception\MissingPublicKeyException;
use CoStack\ReversibleHalite\Operation\Security\AsymmetricSignatureAssertion;
use ParagonIE\ConstantTime\Base64UrlSafe;
use ParagonIE\Halite\KeyFactory;
use PHPUnit\Framework\TestCase;

use function CoStack\Reversible\json_decode_assoc;
use function CoStack\Reversible\json_encode_strict;

/**
 * @coversDefaultClass \CoStack\ReversibleHalite\Operation\Security\AsymmetricSignatureAssertion
 */
class AsymmetricSignatureAssertionTest extends TestCase
{
    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testAsymmetricSignatureAssertionCanBeReversed(): void
    {
        $signatureKeyPair = KeyFactory::generateSignatureKeyPair();

        $assertion = new AsymmetricSignatureAssertion(
            $signatureKeyPair->getPublicKey()->getRawKeyMaterial(),
            $signatureKeyPair->getSecretKey()->getRawKeyMaterial()
        );

        $string = 'My super secret string';

        $intermediate = $assertion->execute($string);

        $actual = $assertion->reverse($intermediate);

        $this->assertSame($string, $actual);
    }

    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testSymmetricSignatureAssertionThrowsExceptionIfTheMessageWasAltered(): void
    {
        $signatureKeyPair = KeyFactory::generateSignatureKeyPair();

        $assertion = new AsymmetricSignatureAssertion(
            $signatureKeyPair->getPublicKey()->getRawKeyMaterial(),
            $signatureKeyPair->getSecretKey()->getRawKeyMaterial()
        );

        $message = 'This message must not be altered';

        $intermediate = $assertion->execute($message);

        [$mac, $message] = json_decode_assoc($intermediate);
        $message .= ', not!';
        $intermediate = json_encode_strict([$mac, $message]);

        $this->expectException(DecryptionFailedException::class);
        $this->expectExceptionMessage('The signature is invalid');

        $assertion->reverse($intermediate);
    }

    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testSymmetricSignatureAssertionThrowsExceptionIfTheMacIsInvalid(): void
    {
        $signatureKeyPair = KeyFactory::generateSignatureKeyPair();

        $assertion = new AsymmetricSignatureAssertion(
            $signatureKeyPair->getPublicKey()->getRawKeyMaterial(),
            $signatureKeyPair->getSecretKey()->getRawKeyMaterial()
        );

        $message = 'This message must not be altered';

        $intermediate = $assertion->execute($message);

        [$mac, $message] = json_decode_assoc($intermediate);
        $mac .= ', not!';
        $intermediate = json_encode_strict([$mac, $message]);

        $this->expectException(DecryptionFailedException::class);
        $this->expectExceptionMessage('The signature is malformed');

        $assertion->reverse($intermediate);
    }

    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testSymmetricSignatureAssertionThrowsExceptionIfTheMacWasAltered(): void
    {
        $signatureKeyPair = KeyFactory::generateSignatureKeyPair();

        $assertion = new AsymmetricSignatureAssertion(
            $signatureKeyPair->getPublicKey()->getRawKeyMaterial(),
            $signatureKeyPair->getSecretKey()->getRawKeyMaterial()
        );

        $message = 'This message must not be altered';

        $intermediate = $assertion->execute($message);

        [$mac, $message] = json_decode_assoc($intermediate);
        $mac = Base64UrlSafe::encode(random_bytes(SODIUM_CRYPTO_GENERICHASH_BYTES_MAX));
        $intermediate = json_encode_strict([$mac, $message]);

        $this->expectException(DecryptionFailedException::class);
        $this->expectExceptionMessage('The signature is invalid');

        $assertion->reverse($intermediate);
    }

    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testSymmetricSignatureAssertionThrowsExceptionIfTheMessageIsNoValidJson(): void
    {
        $signatureKeyPair = KeyFactory::generateSignatureKeyPair();

        $assertion = new AsymmetricSignatureAssertion(
            $signatureKeyPair->getPublicKey()->getRawKeyMaterial(),
            $signatureKeyPair->getSecretKey()->getRawKeyMaterial()
        );

        $malformedInput = 'foo';

        $this->expectException(DecryptionFailedException::class);
        $this->expectExceptionMessage('The message is invalid');

        $assertion->reverse($malformedInput);
    }

    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testSymmetricSignatureAssertionThrowsExceptionIfTheMessageDoesNotContainTwoElements(): void
    {
        $signatureKeyPair = KeyFactory::generateSignatureKeyPair();

        $assertion = new AsymmetricSignatureAssertion(
            $signatureKeyPair->getPublicKey()->getRawKeyMaterial(),
            $signatureKeyPair->getSecretKey()->getRawKeyMaterial()
        );

        $malformedInput = json_encode_strict('foo');

        $this->expectException(DecryptionFailedException::class);
        $this->expectExceptionMessage('The message is invalid');

        $assertion->reverse($malformedInput);
    }

    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testSymmetricSignatureAssertionThrowsExceptionIfTheMessageDoesNotContainThreeElements(): void
    {
        $signatureKeyPair = KeyFactory::generateSignatureKeyPair();

        $assertion = new AsymmetricSignatureAssertion(
            $signatureKeyPair->getPublicKey()->getRawKeyMaterial(),
            $signatureKeyPair->getSecretKey()->getRawKeyMaterial()
        );

        $malformedInput = json_encode_strict(['foo', 'bar', 'baz']);

        $this->expectException(DecryptionFailedException::class);
        $this->expectExceptionMessage('The message is invalid');

        $assertion->reverse($malformedInput);
    }

    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testSymmetricSignatureAssertionThrowsExceptionIfTheMessageDoesNotContainTwoStrings(): void
    {
        $signatureKeyPair = KeyFactory::generateSignatureKeyPair();

        $assertion = new AsymmetricSignatureAssertion(
            $signatureKeyPair->getPublicKey()->getRawKeyMaterial(),
            $signatureKeyPair->getSecretKey()->getRawKeyMaterial()
        );

        $malformedInput = json_encode_strict([123, 'foo']);

        $this->expectException(DecryptionFailedException::class);
        $this->expectExceptionMessage('The message is invalid');

        $assertion->reverse($malformedInput);
    }

    /**
     * @covers ::__construct
     * @covers ::execute
     * @covers ::getExecutionClosure
     */
    public function testAsymmetricSignatureAssertionThrowsExceptionIsThePublicKeyForEncryptionIsMissing(): void
    {
        $asymmetricSignatureAssertion = new AsymmetricSignatureAssertion();

        $this->expectException(MissingPrivateKeyException::class);

        $asymmetricSignatureAssertion->execute('foo');
    }

    /**
     * @covers ::__construct
     * @covers ::reverse
     * @covers ::getReversionClosure
     */
    public function testAsymmetricSignatureAssertionThrowsExceptionIsThePrivateKeyForDecryptionIsMissing(): void
    {
        $asymmetricSignatureAssertion = new AsymmetricSignatureAssertion();

        $this->expectException(MissingPublicKeyException::class);

        $asymmetricSignatureAssertion->reverse('foo');
    }
}
