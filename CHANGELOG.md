# Changelog

## 0.1.0 - 2026-12-08

- Add RFC 7523 private key JWT client authentication for the client credentials
  grant using the upstream `GrantTypeInterface` extension point.
- Delegate signing and JWT encoding to lcobucci/jwt, supporting RS256, RS384,
  RS512, ES256, ES384 and ES512 with encrypted or unencrypted PEM private keys.
- Allow an optional key ID, audience, assertion lifetime and PSR-20 clock.
- Require PHP 8.2 or later without modifying the upstream library's requirements.
