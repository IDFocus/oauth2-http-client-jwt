# Private key JWT for OAuth2 HTTP Client

Private key JWT client authentication for
[benjaminfavre/oauth2-http-client](https://github.com/BenjaminFavre/oauth2-http-client),
implemented through its existing `GrantTypeInterface` extension point.
[lcobucci/jwt](https://github.com/lcobucci/jwt) handles JWS signing, ECDSA signature
conversion and JWT encoding.

## Requirements

- PHP 8.2 or later.
- The JSON, OpenSSL and Sodium PHP extensions (Sodium is required by lcobucci/jwt).
- `benjaminfavre/oauth2-http-client` 3.0.2 or later within version 3.

The upstream library keeps its own PHP requirement. Installing this integration
requires PHP 8.2 or later; it does not change the upstream package.

## Installation

The package is available on GitHub and has not been registered on Packagist yet.
Add a VCS repository to the consuming application's `composer.json`:

```json
{
    "repositories": [
        {
            "type": "vcs",
            "url": "https://github.com/IDFocus/oauth2-http-client-jwt"
        }
    ]
}
```

Then install the main development branch:

```shell
composer require idfocus/oauth2-http-client-jwt:dev-main
```

### Local checkout

For local development, use a path repository instead of the VCS repository:

```json
{
    "repositories": [
        {
            "type": "path",
            "url": "../oauth2-http-client-jwt",
            "options": {
                "versions": {
                    "idfocus/oauth2-http-client-jwt": "dev-main"
                }
            }
        }
    ]
}
```

Adjust the path to the checkout, then run:

```shell
composer require idfocus/oauth2-http-client-jwt:dev-main
```

## Usage

```php
use BenjaminFavre\OAuthHttpClient\OAuthHttpClient;
use IDFocus\OAuthHttpClientJwt\ClientAuthentication\PrivateKeyJwtAssertion;
use IDFocus\OAuthHttpClientJwt\GrantType\PrivateKeyJwtClientCredentialsGrantType;
use Symfony\Component\HttpClient\HttpClient;

$httpClient = HttpClient::create();
$privateKey = file_get_contents('/secure/path/private_key.pem');
if ($privateKey === false) {
    throw new RuntimeException('Unable to read the private key.');
}

$assertion = new PrivateKeyJwtAssertion(
    $privateKey,                  // PEM contents, not a file path
    'the-private-key-passphrase', // Empty string for an unencrypted key
    'the-registered-key-id',      // Optional; no fingerprint is calculated
    60,                          // Assertion lifetime in seconds
    'RS256',                     // Default signing algorithm
);

$grant = new PrivateKeyJwtClientCredentialsGrantType(
    $httpClient,
    'https://oauth.example.com/token',
    'the-client-id',
    $assertion,
);

$oauthClient = new OAuthHttpClient($httpClient, $grant);
$response = $oauthClient->request('GET', 'https://api.example.com/resource');
```

Register the corresponding public key or certificate with the OAuth server using
that server's registration procedure. Use an HTTPS token endpoint and a token HTTP
client without preconfigured Basic authentication or client-secret credentials.

The grant sends `grant_type=client_credentials`, `client_id`,
`client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and
`client_assertion` as a form-encoded POST body. It adds no client secret or Basic
authentication.

## Assertion settings

The constructor accepts the private key PEM, optional passphrase, optional key ID,
lifetime, algorithm and optional `Psr\Clock\ClockInterface`, in that order. The
classes and public methods remain extensible; the signer can also be used from a
custom `GrantTypeInterface` implementation.

Each assertion contains:

- `iss` and `sub`: the OAuth client ID.
- `aud`: the token URL, or the grant's optional fifth `$audience` argument.
- `iat` and `exp`: integer Unix timestamps, with a default lifetime of 60 seconds.
- `jti`: a fresh random 128-bit identifier for every token request.
- `typ: JWT`, the selected `alg` and an optional `kid` header.

An absent or empty key ID omits `kid`. Key IDs are opaque values: provider-specific
thumbprints or registration rules belong in the consuming application.
The lifetime must be positive; the OAuth server may impose a shorter maximum.
An injected clock is read for each assertion. Without one, the system clock is used.

```php
$assertion = new PrivateKeyJwtAssertion(
    $privateKey,
    algorithm: 'ES256',
    clock: $clock, // Any PSR-20 ClockInterface implementation
);

$grant = new PrivateKeyJwtClientCredentialsGrantType(
    $httpClient,
    'https://oauth.example.com/token',
    'the-client-id',
    $assertion,
    'https://oauth.example.com/', // Audience agreed with the OAuth server
);
```

The algorithm must be supported by the OAuth server and match the supplied key:

| Algorithm | Private key requirement |
| --- | --- |
| `RS256`, `RS384`, `RS512` | RSA with at least 2048 bits |
| `ES256` | EC P-256 (`prime256v1`) |
| `ES384` | EC P-384 (`secp384r1`) |
| `ES512` | EC P-521 (`secp521r1`) |

RS256 is the default. The algorithm is explicit because a key can support multiple
signing algorithms. Key type, RSA size and EC curve are checked when the signer is
constructed. Both encrypted and unencrypted PEM keys are supported.

## Protocol scope

This package implements the client authentication profile from the original
[RFC 7523, sections 2.2 and 3](https://www.rfc-editor.org/rfc/rfc7523.html#section-2.2)
with a `client_credentials` grant. The assertion authenticates the client; the OAuth
server issues the access token. The JWT bearer authorization grant from section
2.1 and the updated profile from RFC 10070 are outside this package's scope.

Token extraction uses the upstream `TokensExtractor` trait. Token caching, refresh
and retries remain controlled by the upstream decorator and its extension points.
In particular, this package does not add expiry tracking based on `expires_in`;
the decorator's default behavior renews tokens after a 401 response. The assertion
lifetime controls the client assertion, not the returned access token.

Provider-specific certificate registration, configuration, file loading and token
response rules stay in the application or its own grant implementation.

## Development

```shell
composer install
composer test
composer analyse
composer validate --strict
composer normalize --dry-run
```

The tests generate synthetic RSA and EC key pairs in memory, independently verify
the signatures with OpenSSL, and exercise token requests and the upstream decorator
through Symfony's mock HTTP client. They do not read application keys or contact an
OAuth server. PHPStan checks production code at its maximum level against PHP 8.2.
The GitHub Actions workflow covers PHP 8.2 through 8.6.

## License

Apache-2.0; see [LICENSE](LICENSE).
