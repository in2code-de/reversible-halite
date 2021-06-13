<?php

declare(strict_types=1);

namespace CoStack\ReversibleHalite\Operation\Encryption;

use Closure;
use CoStack\Reversible\AbstractReversible;
use CoStack\Reversible\Exception\MissingPrivateKeyException;
use CoStack\Reversible\Exception\MissingPublicKeyException;
use Exception;
use ParagonIE\Halite\Asymmetric\Crypto;
use ParagonIE\Halite\Asymmetric\EncryptionPublicKey;
use ParagonIE\Halite\Asymmetric\EncryptionSecretKey;
use ParagonIE\HiddenString\HiddenString;

class AnonymousAsymmetricEncryption extends AbstractReversible
{
    /** @var null|EncryptionSecretKey */
    private $ourPrivateKey;

    /** @var null|EncryptionPublicKey */
    private $theirPublicKey;

    public function __construct(?string $ourPrivateKey = null, ?string $theirPublicKey = null)
    {
        if (null !== $ourPrivateKey) {
            $this->ourPrivateKey = new EncryptionSecretKey(new HiddenString($ourPrivateKey));
        }
        if (null !== $theirPublicKey) {
            $this->theirPublicKey = new EncryptionPublicKey(new HiddenString($theirPublicKey));
        }
    }

    public function getExecutionClosure(): Closure
    {
        if (null === $this->theirPublicKey) {
            throw new MissingPublicKeyException();
        }
        return function (string $input): string {
            return Crypto::seal(new HiddenString($input), $this->theirPublicKey);
        };
    }

    public function getReversionClosure(): Closure
    {
        if (null === $this->ourPrivateKey) {
            throw new MissingPrivateKeyException();
        }
        return function (string $input): string {
            return Crypto::unseal($input, $this->ourPrivateKey)->getString();
        };
    }
}
