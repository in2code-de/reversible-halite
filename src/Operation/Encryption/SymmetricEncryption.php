<?php

declare(strict_types=1);

namespace CoStack\ReversibleHalite\Operation\Encryption;

use Closure;
use CoStack\Reversible\AbstractReversible;
use ParagonIE\Halite\Symmetric\Crypto;
use ParagonIE\Halite\Symmetric\EncryptionKey;
use ParagonIE\HiddenString\HiddenString;

class SymmetricEncryption extends AbstractReversible
{
    /** @var EncryptionKey */
    private $encryptionKey;

    public function __construct(string $secret)
    {
        $this->encryptionKey = new EncryptionKey(new HiddenString($secret));
    }

    public function getExecutionClosure(): Closure
    {
        return function (string $input): string {
            return Crypto::encrypt(new HiddenString($input), $this->encryptionKey);
        };
    }

    public function getReversionClosure(): Closure
    {
        return function (string $input): string {
            return Crypto::decrypt($input, $this->encryptionKey)->getString();
        };
    }
}
