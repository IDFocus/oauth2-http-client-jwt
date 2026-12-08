<?php

declare(strict_types=1);

namespace IDFocus\OAuthHttpClientJwt\ClientAuthentication;

use BenjaminFavre\OAuthHttpClient\Exception\OAuthException;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use Lcobucci\JWT\Encoding\ChainedFormatter;
use Lcobucci\JWT\Encoding\JoseEncoder;
use Lcobucci\JWT\Signer;
use Lcobucci\JWT\Signer\Ecdsa;
use Lcobucci\JWT\Signer\Key\InMemory;
use Lcobucci\JWT\Signer\Rsa;
use Lcobucci\JWT\Token\Builder;
use Psr\Clock\ClockInterface;
use SensitiveParameter;
use Throwable;

/** Creates RFC 7523 client assertions using lcobucci/jwt for JWS signing and encoding. */
class PrivateKeyJwtAssertion
{
    private InMemory $privateKey;

    private Signer $signer;

    private ?string $keyId;

    private int $lifetime;

    private ?ClockInterface $clock;

    /**
     * @param string $privateKey The PEM-encoded private key contents, not a file path.
     * @param string $passphrase The private key passphrase, or an empty string for an unencrypted key.
     * @param string|null $keyId An optional key ID registered with the OAuth server.
     * @param int $lifetime The assertion lifetime in seconds.
     * @param string $algorithm The JWS signing algorithm; defaults to RS256.
     * @param ClockInterface|null $clock An optional clock; defaults to the current system time.
     *
     * @throws InvalidArgumentException When the key, algorithm or lifetime is invalid.
     */
    public function __construct(
        #[SensitiveParameter] string $privateKey,
        #[SensitiveParameter] string $passphrase = '',
        ?string $keyId = null,
        int $lifetime = 60,
        string $algorithm = 'RS256',
        ?ClockInterface $clock = null,
    ) {
        if ($lifetime < 1) {
            throw new InvalidArgumentException('The JWT assertion lifetime must be positive.');
        }

        [$signer, $keyType, $curveName] = match ($algorithm) {
            'RS256' => [new Rsa\Sha256(), \OPENSSL_KEYTYPE_RSA, null],
            'RS384' => [new Rsa\Sha384(), \OPENSSL_KEYTYPE_RSA, null],
            'RS512' => [new Rsa\Sha512(), \OPENSSL_KEYTYPE_RSA, null],
            'ES256' => [new Ecdsa\Sha256(), \OPENSSL_KEYTYPE_EC, 'prime256v1'],
            'ES384' => [new Ecdsa\Sha384(), \OPENSSL_KEYTYPE_EC, 'secp384r1'],
            'ES512' => [new Ecdsa\Sha512(), \OPENSSL_KEYTYPE_EC, 'secp521r1'],
            default => throw new InvalidArgumentException('Unsupported JWT signing algorithm.'),
        };

        $key = @openssl_pkey_get_private($privateKey, $passphrase);
        if ($privateKey === '' || $key === false) {
            throw new InvalidArgumentException('Unable to load the JWT private key.');
        }

        $details = openssl_pkey_get_details($key);
        if ($details === false || $details['type'] !== $keyType) {
            throw new InvalidArgumentException('The private key type does not match the JWT signing algorithm.');
        }
        if ($keyType === \OPENSSL_KEYTYPE_RSA && $details['bits'] < 2048) {
            throw new InvalidArgumentException('JWT assertions require an RSA private key of at least 2048 bits.');
        }
        if ($curveName !== null) {
            $ec = $details['ec'] ?? null;
            if (!is_array($ec) || ($ec['curve_name'] ?? null) !== $curveName) {
                throw new InvalidArgumentException('The EC private key curve does not match the JWT signing algorithm.');
            }
        }

        $this->privateKey = InMemory::plainText($privateKey, $passphrase);
        $this->signer = $signer;
        $this->keyId = $keyId;
        $this->lifetime = $lifetime;
        $this->clock = $clock;
    }

    /**
     * Creates a fresh, signed assertion for one token request.
     *
     * @param string $clientId The OAuth client ID, used as both issuer and subject.
     * @param string $audience The audience agreed with the OAuth server, usually its token URL.
     *
     * @throws InvalidArgumentException When the client ID or audience is empty.
     * @throws OAuthException When the assertion cannot be created.
     */
    public function create(string $clientId, string $audience): string
    {
        if ($clientId === '' || $audience === '') {
            throw new InvalidArgumentException('The JWT client ID and audience must not be empty.');
        }

        try {
            $issuedAt = $this->clock?->now() ?? new DateTimeImmutable('now', new DateTimeZone('UTC'));
            $timestamp = $issuedAt->getTimestamp();
            if ($timestamp > \PHP_INT_MAX - $this->lifetime) {
                throw new OAuthException('The JWT assertion lifetime is too large.');
            }

            $builder = Builder::new(new JoseEncoder(), ChainedFormatter::withUnixTimestampDates())
                ->issuedBy($clientId)
                ->relatedTo($clientId)
                ->permittedFor($audience)
                ->identifiedBy(bin2hex(random_bytes(16)))
                ->issuedAt($issuedAt)
                ->expiresAt($issuedAt->setTimestamp($timestamp + $this->lifetime));

            if ($this->keyId !== null && $this->keyId !== '') {
                $builder = $builder->withHeader('kid', $this->keyId);
            }

            return $builder->getToken($this->signer, $this->privateKey)->toString();
        } catch (Throwable) {
            // Third-party exceptions are not chained: their context can contain key material.
            throw new OAuthException('Unable to create the JWT client assertion.');
        }
    }
}
