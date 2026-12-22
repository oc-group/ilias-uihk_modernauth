<?php

/**
 * This file is part of ModernAuth Plugin for ILIAS,
 * developed by OC Open Consulting to bring modern authentication to ILIAS:
 * OAuth2 (XOAUTH2) mail transport and OpenID Connect login with ECDSA tokens.
 *
 * @author Vincenzo Padula <vincenzo@oc-group.eu>
 * @copyright 2026 OC Open Consulting SB Srl
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

declare(strict_types=1);

namespace ModernAuth\Tests\Oidc;

use Jumbojett\OpenIDConnectClientException;
use PHPUnit\Framework\TestCase;

/**
 * Negative cases: tokens that must never verify, whichever code path
 * (the plugin client or the library behind it) handles them.
 */
class EcdsaOidcClientRejectionTest extends TestCase
{
    /**
     * An unsigned token (alg none, empty signature segment) is handed to the
     * library, which refuses an empty signature before looking at the algorithm.
     *
     * @return void
     */
    public function testRejectsUnsignedAlgNoneToken(): void
    {
        $jwt = $this->b64(json_encode(["alg" => "none", "typ" => "JWT"]))
            . "." . $this->b64(json_encode(["sub" => "admin"])) . ".";

        $client = $this->makeClient([]);

        try {
            $verified = $client->verifyJWTSignature($jwt);
            $this->fail("An unsigned token must not verify, got " . var_export($verified, true));
        } catch (OpenIDConnectClientException $e) {
            $this->assertStringContainsString("signature", $e->getMessage());
        }
    }

    /**
     * An ES256 token against a key set that holds only RSA keys finds no
     * usable key and fails closed instead of falling back to another key.
     *
     * @return void
     */
    public function testRejectsEcdsaTokenWhenKeySetHoldsOnlyRsaKeys(): void
    {
        $ec = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"]);
        $this->assertNotFalse($ec);
        $rsa = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_RSA, "private_key_bits" => 2048]);
        $this->assertNotFalse($rsa);
        $details = openssl_pkey_get_details($rsa);
        $rsa_jwk = [
            "kty" => "RSA",
            "kid" => "k1",
            "use" => "sig",
            "alg" => "RS256",
            "n" => $this->b64($details["rsa"]["n"]),
            "e" => $this->b64($details["rsa"]["e"]),
        ];

        $input = $this->b64(json_encode(["alg" => "ES256", "kid" => "k1", "typ" => "JWT"]))
            . "." . $this->b64(json_encode(["sub" => "admin"]));
        $signature = "";
        $this->assertTrue(openssl_sign($input, $signature, $ec, OPENSSL_ALGO_SHA256));
        $jwt = $input . "." . $this->b64($this->derToRaw($signature, 32));

        $this->expectException(OpenIDConnectClientException::class);
        $this->expectExceptionMessage("Unable to find a unique key for ES256");

        $this->makeClient([$rsa_jwk])->verifyJWTSignature($jwt);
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
