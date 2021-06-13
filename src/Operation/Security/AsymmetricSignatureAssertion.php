<?php

declare(strict_types=1);

namespace CoStack\ReversibleHalite\Operation\Security;

use Closure;
use CoStack\Reversible\AbstractReversible;
use CoStack\Reversible\Exception\DecryptionFailedException;
use CoStack\Reversible\Exception\JsonDecodeException;
use CoStack\Reversible\Exception\MissingPrivateKeyException;
use CoStack\Reversible\Exception\MissingPublicKeyException;
use ParagonIE\Halite\Asymmetric\Crypto;
use ParagonIE\Halite\Asymmetric\SignaturePublicKey;
use ParagonIE\Halite\Asymmetric\SignatureSecretKey;
use ParagonIE\HiddenString\HiddenString;
use RangeException;

use function CoStack\Reversible\json_decode_assoc;
use function CoStack\Reversible\json_encode_strict;

class AsymmetricSignatureAssertion extends AbstractReversible
{
    /** @var null|SignaturePublicKey */
    private $publicKey;

    /** @var null|SignatureSecretKey */
    private $privateKey;

    public function __construct(?string $publicKey = null, ?string $privateKey = null)
    {
        if (null !== $publicKey) {
            $this->publicKey = new SignaturePublicKey(new HiddenString($publicKey));
        }
        if (null !== $privateKey) {
            $this->privateKey = new SignatureSecretKey(new HiddenString($privateKey));
        }
    }

    public function getExecutionClosure(): Closure
    {
        return function (string $input): string {
            if (null === $this->privateKey) {
                throw new MissingPrivateKeyException();
            }
            $signature = Crypto::sign($input, $this->privateKey);
            return json_encode_strict([$signature, $input]);
        };
    }

    public function getReversionClosure(): Closure
    {
        return function (string $input): string {
            if (null === $this->publicKey) {
                throw new MissingPublicKeyException();
            }
            try {
                $decoded = json_decode_assoc($input);
            } catch (JsonDecodeException $exception) {
                throw new DecryptionFailedException(['The message is invalid'], $exception);
            }
            if (!is_array($decoded) || 2 !== count($decoded)) {
                throw new DecryptionFailedException(['The message is invalid']);
            }
            [$signature, $message] = $decoded;
            if (!is_string($signature) || !is_string($message)) {
                throw new DecryptionFailedException(['The message is invalid']);
            }
            try {
                $verify = Crypto::verify($message, $this->publicKey, $signature);
            } catch (RangeException $exception) {
                throw new DecryptionFailedException(['The signature is malformed'], $exception);
            }
            if (!$verify) {
                throw new DecryptionFailedException(['The signature is invalid']);
            }
            return $message;
        };
    }
}
