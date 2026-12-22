<?php

/**
 * This file is part of ModernAuth Plugin for ILIAS,
 * developed by OC Open Consulting to bring modern authentication to ILIAS:
 * OAuth2 (XOAUTH2) mail transport and OpenID Connect login with ECDSA tokens.
 *
 * @author Dienifer Mendonca <dienifer@oc-group.eu>
 * @copyright 2026 OC Open Consulting SB Srl
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

declare(strict_types=1);

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Jumbojett\OpenIDConnectClient;
use Jumbojett\OpenIDConnectClientException;

/**
 * OpenID Connect client that also accepts ECDSA signed tokens. Every
 * other algorithm is handed back to the library unchanged. The key always
 * comes from the provider JWKS, never from the token itself.
 */
class ilModernAuthEcdsaOidcClient extends OpenIDConnectClient
{
    /** @var array<string, array{crv: string, size: int}> */
    private const ALGORITHMS = [
        "ES256" => ["crv" => "P-256", "size" => 32],
        "ES384" => ["crv" => "P-384", "size" => 48],
        "ES512" => ["crv" => "P-521", "size" => 66],
    ];

    /** @var string DER prefix of a P-521 SubjectPublicKeyInfo, up to the 0x04 point marker */
    private const P521_SPKI_PREFIX = "30819b301006072a8648ce3d020106052b810400230381860004";

    /**
     * @param string $jwt encoded JWT
     * @throws OpenIDConnectClientException
     * @return bool
     */
    public function verifyJWTSignature(string $jwt): bool
    {
        $parts = explode(".", $jwt);
        $header = count($parts) === 3 ? self::decodeJson($parts[0]) : null;
        $alg = is_array($header) ? ($header["alg"] ?? null) : null;

        if (!is_string($alg) || !isset(self::ALGORITHMS[$alg])) {
            return parent::verifyJWTSignature($jwt);
        }

        try {
            $jwk = $this->selectKey($this->fetchJwks(), $header, $alg);

            if ($alg === "ES512") {
                return $this->verifyEs512($parts, $jwk);
            }

            return $this->verifyWithPhpJwt($jwt, $jwk, $alg);
        } catch (OpenIDConnectClientException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new OpenIDConnectClientException("Unable to verify ECDSA signature");
        }
    }

    /**
     * @throws OpenIDConnectClientException
     * @return array<mixed>
     */
    protected function fetchJwks(): array
    {
        $jwks_uri = $this->getProviderConfigValue("jwks_uri");
        if (!is_string($jwks_uri) || $jwks_uri === "") {
            throw new OpenIDConnectClientException("No jwks_uri defined by the provider");
        }

        $response = $this->fetchURL($jwks_uri);
        if (!is_string($response)) {
            throw new OpenIDConnectClientException("Unable to fetch the provider JWKS");
        }

        $jwks = json_decode($response, true);
        if (!is_array($jwks)) {
            throw new OpenIDConnectClientException("Error decoding JSON from jwks_uri");
        }

        return $jwks;
    }

    /**
     * Exactly one EC key must match the token header, so an ambiguous
     * key set fails instead of guessing.
     *
     * @param array<mixed> $jwks
     * @param array<mixed> $header
     * @param string $alg
     * @throws OpenIDConnectClientException
     * @return array<mixed>
     */
    private function selectKey(array $jwks, array $header, string $alg): array
    {
        $kid = $header["kid"] ?? null;
        $candidates = [];

        foreach (is_array($jwks["keys"] ?? null) ? $jwks["keys"] : [] as $jwk) {
            if (!is_array($jwk) || ($jwk["kty"] ?? null) !== "EC" || isset($jwk["d"])) {
                continue;
            }
            if (($jwk["crv"] ?? null) !== self::ALGORITHMS[$alg]["crv"]) {
                continue;
            }
            if (isset($jwk["alg"]) && $jwk["alg"] !== $alg) {
                continue;
            }
            if (isset($jwk["use"]) && $jwk["use"] !== "sig") {
                continue;
            }
            if ($kid !== null && ($jwk["kid"] ?? null) !== $kid) {
                continue;
            }
            $candidates[] = $jwk;
        }

        if (count($candidates) !== 1) {
            throw new OpenIDConnectClientException("Unable to find a unique key for " . $alg);
        }

        return $candidates[0];
    }

    /**
     * php-jwt checks exp, nbf and iat as well. Its leeway is aligned with
     * the library's for the duration of the call, so a few seconds of
     * clock skew do not reject a token the library itself would accept.
     *
     * @param string $jwt
     * @param array<mixed> $jwk
     * @param string $alg
     * @return bool
     */
    private function verifyWithPhpJwt(string $jwt, array $jwk, string $alg): bool
    {
        $keys = JWK::parseKeySet(["keys" => [$jwk]], $alg);
        $previous_leeway = JWT::$leeway;
        JWT::$leeway = $this->getLeeway();

        try {
            JWT::decode($jwt, array_values($keys)[0]);
        } catch (\Throwable $e) {
            return false;
        } finally {
            JWT::$leeway = $previous_leeway;
        }

        return true;
    }

    /**
     * php-jwt has no P-521 support, so ES512 goes to OpenSSL directly.
     *
     * @param string[] $parts
     * @param array<mixed> $jwk
     * @return bool
     */
    private function verifyEs512(array $parts, array $jwk): bool
    {
        $size = self::ALGORITHMS["ES512"]["size"];
        $point_x = self::decodeBase64Url((string) ($jwk["x"] ?? ""));
        $point_y = self::decodeBase64Url((string) ($jwk["y"] ?? ""));
        $raw_signature = self::decodeBase64Url($parts[2]);

        if (
            $point_x === null || $point_y === null || $raw_signature === null
            || strlen($point_x) !== $size || strlen($point_y) !== $size
            || strlen($raw_signature) !== 2 * $size
        ) {
            return false;
        }

        $pem = "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode((string) hex2bin(self::P521_SPKI_PREFIX) . $point_x . $point_y), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
        $key = openssl_pkey_get_public($pem);
        if ($key === false) {
            return false;
        }

        $der_signature = self::derSequence(
            self::derInteger(substr($raw_signature, 0, $size))
            . self::derInteger(substr($raw_signature, $size))
        );

        return openssl_verify($parts[0] . "." . $parts[1], $der_signature, $key, OPENSSL_ALGO_SHA512) === 1;
    }

    /**
     * @param string $bytes unsigned big-endian integer
     * @return string
     */
    private static function derInteger(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === "" || ord($bytes[0]) > 0x7f) {
            $bytes = "\x00" . $bytes;
        }

        return "\x02" . self::derLength(strlen($bytes)) . $bytes;
    }

    /**
     * @param string $content
     * @return string
     */
    private static function derSequence(string $content): string
    {
        return "\x30" . self::derLength(strlen($content)) . $content;
    }

    /**
     * @param int $length
     * @return string
     */
    private static function derLength(int $length): string
    {
        return $length < 128 ? chr($length) : "\x81" . chr($length);
    }

    /**
     * @param string $value
     * @return string|null null when the input is not valid base64url
     */
    private static function decodeBase64Url(string $value): ?string
    {
        $standard = strtr($value, "-_", "+/");
        $decoded = base64_decode($standard . str_repeat("=", (4 - strlen($standard) % 4) % 4), true);

        return $decoded === false ? null : $decoded;
    }

    /**
     * @param string $value base64url encoded JSON object
     * @return array<mixed>|null
     */
    private static function decodeJson(string $value): ?array
    {
        $decoded = self::decodeBase64Url($value);
        $data = $decoded === null ? null : json_decode($decoded, true);

        return is_array($data) ? $data : null;
    }
}
