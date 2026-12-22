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

namespace ModernAuth\Tests\Oidc;

use Firebase\JWT\JWT;
use Jumbojett\OpenIDConnectClientException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Signs tokens with freshly generated keys and checks what the ECDSA
 * client accepts and rejects.
 */
class EcdsaOidcClientTest extends TestCase
{
    /** @var array<string, array{curve: string, hash: int, size: int}> */
    private const PARAMS = [
        "ES256" => ["curve" => "prime256v1", "hash" => OPENSSL_ALGO_SHA256, "size" => 32],
        "ES384" => ["curve" => "secp384r1", "hash" => OPENSSL_ALGO_SHA384, "size" => 48],
        "ES512" => ["curve" => "secp521r1", "hash" => OPENSSL_ALGO_SHA512, "size" => 66],
    ];

    /**
     * @return array<string, array{string}>
     */
    public static function algorithms(): array
    {
        return ["ES256" => ["ES256"], "ES384" => ["ES384"], "ES512" => ["ES512"]];
    }

    /**
     * @param string $alg
     * @return void
     */
    #[DataProvider("algorithms")]
    public function testAcceptsValidSignature(string $alg): void
    {
        $key = $this->makeEcKey($alg);
        $jwt = $this->sign($key, $alg, ["alg" => $alg, "kid" => "k1"], ["sub" => "u"]);

        $this->assertTrue($this->makeClient([$this->toJwk($key, $alg, "k1")])->verifyJWTSignature($jwt));
    }

    /**
     * @param string $alg
     * @return void
     */
    #[DataProvider("algorithms")]
    public function testRejectsAlteredPayload(string $alg): void
    {
        $key = $this->makeEcKey($alg);
        $jwt = $this->sign($key, $alg, ["alg" => $alg, "kid" => "k1"], ["sub" => "u"]);
        $parts = explode(".", $jwt);
        $parts[1] = $this->b64(json_encode(["sub" => "admin"]));

        $client = $this->makeClient([$this->toJwk($key, $alg, "k1")]);

        $this->assertFalse($client->verifyJWTSignature(implode(".", $parts)));
    }

    /**
     * @param string $alg
     * @return void
     */
    #[DataProvider("algorithms")]
    public function testRejectsAlteredSignature(string $alg): void
    {
        $key = $this->makeEcKey($alg);
        $jwt = $this->sign($key, $alg, ["alg" => $alg, "kid" => "k1"], ["sub" => "u"]);
        $parts = explode(".", $jwt);
        $signature = (string) base64_decode(strtr($parts[2], "-_", "+/") . "==");
        $signature[10] = chr(ord($signature[10]) ^ 0x01);
        $parts[2] = $this->b64($signature);

        $client = $this->makeClient([$this->toJwk($key, $alg, "k1")]);

        $this->assertFalse($client->verifyJWTSignature(implode(".", $parts)));
    }

    /**
     * @param string $alg
     * @return void
     */
    #[DataProvider("algorithms")]
    public function testRejectsSignatureFromAnotherKey(string $alg): void
    {
        $trusted = $this->makeEcKey($alg);
        $other = $this->makeEcKey($alg);
        $jwt = $this->sign($other, $alg, ["alg" => $alg, "kid" => "k1"], ["sub" => "u"]);

        $client = $this->makeClient([$this->toJwk($trusted, $alg, "k1")]);

        $this->assertFalse($client->verifyJWTSignature($jwt));
    }

    /**
     * @param string $alg
     * @return void
     */
    #[DataProvider("algorithms")]
    public function testRejectsUnknownKid(string $alg): void
    {
        $key = $this->makeEcKey($alg);
        $jwt = $this->sign($key, $alg, ["alg" => $alg, "kid" => "unknown"], ["sub" => "u"]);

        $this->expectException(OpenIDConnectClientException::class);

        $this->makeClient([$this->toJwk($key, $alg, "k1")])->verifyJWTSignature($jwt);
    }

    /**
     * @return void
     */
    public function testIgnoresKeyEmbeddedInTokenHeader(): void
    {
        $trusted = $this->makeEcKey("ES256");
        $attacker = $this->makeEcKey("ES256");
        $header = ["alg" => "ES256", "kid" => "k1", "jwk" => $this->toJwk($attacker, "ES256", "k1")];
        $jwt = $this->sign($attacker, "ES256", $header, ["sub" => "admin"]);

        $client = $this->makeClient([$this->toJwk($trusted, "ES256", "k1")]);

        $this->assertFalse($client->verifyJWTSignature($jwt));
    }

    /**
     * @return void
     */
    public function testRejectsKeyOnWrongCurveForAlgorithm(): void
    {
        $p384 = $this->makeEcKey("ES384");
        $jwt = $this->sign($p384, "ES384", ["alg" => "ES256", "kid" => "k1"], ["sub" => "u"]);

        $this->expectException(OpenIDConnectClientException::class);

        $this->makeClient([$this->toJwk($p384, "ES384", "k1")])->verifyJWTSignature($jwt);
    }

    /**
     * @return void
     */
    public function testRejectsKeyDeclaredForAnotherAlgorithm(): void
    {
        $key = $this->makeEcKey("ES256");
        $jwk = $this->toJwk($key, "ES256", "k1");
        $jwk["alg"] = "ES384";
        $jwt = $this->sign($key, "ES256", ["alg" => "ES256", "kid" => "k1"], ["sub" => "u"]);

        $this->expectException(OpenIDConnectClientException::class);

        $this->makeClient([$jwk])->verifyJWTSignature($jwt);
    }

    /**
     * @return void
     */
    public function testRejectsAmbiguousKeysWithoutKid(): void
    {
        $first = $this->makeEcKey("ES256");
        $second = $this->makeEcKey("ES256");
        $jwt = $this->sign($first, "ES256", ["alg" => "ES256"], ["sub" => "u"]);

        $this->expectException(OpenIDConnectClientException::class);

        $this->makeClient([
            $this->toJwk($first, "ES256", "a"),
            $this->toJwk($second, "ES256", "b"),
        ])->verifyJWTSignature($jwt);
    }

    /**
     * @return void
     */
    public function testAcceptsTokenWithoutKidWhenOneKeyMatches(): void
    {
        $key = $this->makeEcKey("ES384");
        $jwt = $this->sign($key, "ES384", ["alg" => "ES384"], ["sub" => "u"]);

        $this->assertTrue($this->makeClient([$this->toJwk($key, "ES384", "k1")])->verifyJWTSignature($jwt));
    }

    /**
     * @return void
     */
    public function testSkipsUnsupportedKeysInTheSameKeySet(): void
    {
        $es384 = $this->makeEcKey("ES384");
        $es512 = $this->makeEcKey("ES512");
        $jwt = $this->sign($es384, "ES384", ["alg" => "ES384", "kid" => "a"], ["sub" => "u"]);

        $client = $this->makeClient([$this->toJwk($es512, "ES512", "b"), $this->toJwk($es384, "ES384", "a")]);

        $this->assertTrue($client->verifyJWTSignature($jwt));
    }

    /**
     * @return void
     */
    public function testRejectsExpiredToken(): void
    {
        $key = $this->makeEcKey("ES256");
        $jwt = $this->sign($key, "ES256", ["alg" => "ES256", "kid" => "k1"], ["sub" => "u", "exp" => time() - 3600]);

        $this->assertFalse($this->makeClient([$this->toJwk($key, "ES256", "k1")])->verifyJWTSignature($jwt));
    }

    /**
     * @return void
     */
    public function testToleratesSmallClockSkewAndRestoresLeeway(): void
    {
        $key = $this->makeEcKey("ES256");
        $jwt = $this->sign($key, "ES256", ["alg" => "ES256", "kid" => "k1"], ["sub" => "u", "iat" => time() + 30]);
        $before = JWT::$leeway;

        $accepted = $this->makeClient([$this->toJwk($key, "ES256", "k1")])->verifyJWTSignature($jwt);

        $this->assertTrue($accepted);
        $this->assertSame($before, JWT::$leeway);
    }

    /**
     * @return void
     */
    public function testRejectsEs512SignatureOfWrongLength(): void
    {
        $key = $this->makeEcKey("ES512");
        $jwt = $this->sign($key, "ES512", ["alg" => "ES512", "kid" => "k1"], ["sub" => "u"]);
        $parts = explode(".", $jwt);
        $parts[2] = $this->b64(str_repeat("\x01", 64));

        $client = $this->makeClient([$this->toJwk($key, "ES512", "k1")]);

        $this->assertFalse($client->verifyJWTSignature(implode(".", $parts)));
    }

    /**
     * @return void
     */
    public function testRs256FallsBackToTheLibrary(): void
    {
        $rsa = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_RSA, "private_key_bits" => 2048]);
        $details = openssl_pkey_get_details($rsa);
        $jwk = [
            "kty" => "RSA",
            "kid" => "r1",
            "alg" => "RS256",
            "n" => $this->b64($details["rsa"]["n"]),
            "e" => $this->b64($details["rsa"]["e"]),
        ];
        $jwt = $this->sign($rsa, "RS256", ["alg" => "RS256", "kid" => "r1"], ["sub" => "u"], OPENSSL_ALGO_SHA256);

        $client = new class ("https://idp.test", "id", "secret") extends \ilModernAuthEcdsaOidcClient {
            /** @var string */
            public string $jwks_json = "";

            /** Returns a fixed JWKS URI instead of reading the discovery document. */
            protected function getProviderConfigValue(string $param, $default = null)
            {
                return "https://idp.test/jwks";
            }

            /** Returns the prepared key set JSON instead of calling the network. */
            protected function fetchURL(string $url, ?string $post_body = null, array $headers = []): string
            {
                return $this->jwks_json;
            }
        };
        $client->jwks_json = json_encode(["keys" => [$jwk]]);

        $this->assertTrue($client->verifyJWTSignature($jwt));

        $parts = explode(".", $jwt);
        $parts[1] = $this->b64(json_encode(["sub" => "admin"]));
        $this->assertFalse($client->verifyJWTSignature(implode(".", $parts)));
    }

    /**
     * @return void
     */
    public function testUnsupportedAlgorithmStillFailsInTheLibrary(): void
    {
        $jwt = $this->b64(json_encode(["alg" => "none"])) . "." . $this->b64("{}") . "." . $this->b64("x");

        $this->expectException(OpenIDConnectClientException::class);

        $this->makeClient([])->verifyJWTSignature($jwt);
    }

    /**
     * @param array<int, array<string, mixed>> $keys
     * @return \ilModernAuthEcdsaOidcClient
     */
    private function makeClient(array $keys): \ilModernAuthEcdsaOidcClient
    {
        $client = new class ("https://idp.test", "id", "secret") extends \ilModernAuthEcdsaOidcClient {
            /** @var array<mixed> */
            public array $jwks = [];

            /** Returns the canned key set instead of fetching it. */
            protected function fetchJwks(): array
            {
                return $this->jwks;
            }
        };
        $client->jwks = ["keys" => $keys];

        return $client;
    }

    /**
     * @param string $alg
     * @return \OpenSSLAsymmetricKey
     */
    private function makeEcKey(string $alg): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new([
            "private_key_type" => OPENSSL_KEYTYPE_EC,
            "curve_name" => self::PARAMS[$alg]["curve"],
        ]);
        $this->assertNotFalse($key);

        return $key;
    }

    /**
     * @param \OpenSSLAsymmetricKey $key
     * @param string $alg
     * @param string $kid
     * @return array<string, string>
     */
    private function toJwk(\OpenSSLAsymmetricKey $key, string $alg, string $kid): array
    {
        $ec = openssl_pkey_get_details($key)["ec"];
        $size = self::PARAMS[$alg]["size"];
        $curves = ["ES256" => "P-256", "ES384" => "P-384", "ES512" => "P-521"];

        return [
            "kty" => "EC",
            "kid" => $kid,
            "use" => "sig",
            "crv" => $curves[$alg],
            "x" => $this->b64(str_pad($ec["x"], $size, "\x00", STR_PAD_LEFT)),
            "y" => $this->b64(str_pad($ec["y"], $size, "\x00", STR_PAD_LEFT)),
        ];
    }

    /**
     * @param \OpenSSLAsymmetricKey $key
     * @param string $alg
     * @param array<string, mixed> $header
     * @param array<string, mixed> $claims
     * @param int|null $rsa_hash set for RSA keys, which keep the DER signature unchanged
     * @return string
     */
    private function sign(
        \OpenSSLAsymmetricKey $key,
        string $alg,
        array $header,
        array $claims,
        ?int $rsa_hash = null
    ): string {
        $header["typ"] = "JWT";
        $input = $this->b64(json_encode($header)) . "." . $this->b64(json_encode($claims));
        $hash = $rsa_hash ?? self::PARAMS[$alg]["hash"];
        $signature = "";
        $this->assertTrue(openssl_sign($input, $signature, $key, $hash));

        if ($rsa_hash === null) {
            $signature = $this->derToRaw($signature, self::PARAMS[$alg]["size"]);
        }

        return $input . "." . $this->b64($signature);
    }

    /**
     * @param string $der
     * @param int $size
     * @return string
     */
    private function derToRaw(string $der, int $size): string
    {
        $offset = ord($der[1]) & 0x80 ? 3 : 2;
        $r_length = ord($der[$offset + 1]);
        $r = substr($der, $offset + 2, $r_length);
        $offset += 2 + $r_length;
        $s_length = ord($der[$offset + 1]);
        $s = substr($der, $offset + 2, $s_length);

        return str_pad(ltrim($r, "\x00"), $size, "\x00", STR_PAD_LEFT)
            . str_pad(ltrim($s, "\x00"), $size, "\x00", STR_PAD_LEFT);
    }

    /**
     * @param string $value
     * @return string
     */
    private function b64(string $value): string
    {
        return rtrim(strtr(base64_encode($value), "+/", "-_"), "=");
    }
}
