<?php

declare(strict_types=1);

namespace CoStack\ReversibleHalite\Operation\Security;

use Closure;
use CoStack\Reversible\AbstractReversible;
use CoStack\Reversible\Exception\DecryptionFailedException;
use CoStack\Reversible\Exception\JsonDecodeException;
use ParagonIE\Halite\Alerts\InvalidSignature;
use ParagonIE\Halite\Symmetric\AuthenticationKey;
use ParagonIE\Halite\Symmetric\Crypto;
use ParagonIE\HiddenString\HiddenString;
use RangeException;

use function CoStack\Reversible\json_decode_assoc;
use function CoStack\Reversible\json_encode_strict;

class SymmetricSignatureAssertion extends AbstractReversible
{
    /** @var AuthenticationKey */
    private $authenticationKey;

    public function __construct(string $secret)
    {
        $this->authenticationKey = new AuthenticationKey(new HiddenString($secret));
    }

    public function getExecutionClosure(): Closure
    {
        return function (string $input): string {
            $mac = Crypto::authenticate($input, $this->authenticationKey);
            return json_encode_strict([$mac, $input]);
        };
    }

    public function getReversionClosure(): Closure
    {
        return function (string $input): string {
            try {
                $decoded = json_decode_assoc($input);
            } catch (JsonDecodeException $exception) {
                throw new DecryptionFailedException(['The message is invalid'], $exception);
            }
            if (!is_array($decoded) || 2 !== count($decoded)) {
                throw new DecryptionFailedException(['The message is invalid']);
            }
            [$mac, $message] = array_values($decoded);
            if (!is_string($mac) || !is_string($message)) {
                throw new DecryptionFailedException(['The message is invalid']);
            }
            try {
                $verify = Crypto::verify($message, $this->authenticationKey, $mac);
            } catch (RangeException | InvalidSignature $exception) {
                throw new DecryptionFailedException(['The signature is malformed'], $exception);
            }
            if (!$verify) {
                throw new DecryptionFailedException(['The signature is invalid']);
            }
            return $message;
        };
    }
}
