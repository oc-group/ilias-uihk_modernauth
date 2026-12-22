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

use Jumbojett\OpenIDConnectClient;
use PHPUnit\Framework\TestCase;

/**
 * Gate for every ILIAS update: fails when the OpenID Connect client
 * bundled with ILIAS no longer matches what the plugin relies on.
 */
class JumbojettContractTest extends TestCase
{
    /**
     * @return void
     */
    public function testInstalledClientMatchesTheContract(): void
    {
        $this->assertSame(
            [],
            \ilModernAuthJumbojettContract::check(OpenIDConnectClient::class),
            "The OpenID Connect client bundled with this ILIAS no longer matches what ModernAuth relies on. "
            . "Update ModernAuth (ilModernAuthEcdsaOidcClient) before updating ILIAS."
        );
    }

    /**
     * @return void
     */
    public function testCachedResultMatchesTheInstalledClient(): void
    {
        $this->assertSame(
            \ilModernAuthJumbojettContract::check(OpenIDConnectClient::class),
            \ilModernAuthJumbojettContract::getProblems()
        );
    }

    /**
     * @return void
     */
    public function testAcceptsACompatibleClient(): void
    {
        $client = new class () {
            /** Stub with the expected signature check method. */
            public function verifyJWTSignature(string $jwt): bool
            {
                return $jwt !== "";
            }

            /** Stub with the expected provider configuration accessor. */
            protected function getProviderConfigValue(string $param, $default = null)
            {
                return $default ?? $param;
            }

            /** Stub with the expected network fetch method. */
            protected function fetchURL(string $url, ?string $post_body = null, array $headers = [])
            {
                return $url . (string) $post_body . count($headers);
            }

            /** Stub with the expected leeway accessor. */
            public function getLeeway(): int
            {
                return 0;
            }
        };

        $this->assertSame([], \ilModernAuthJumbojettContract::check($client::class));
    }

    /**
     * @return void
     */
    public function testReportsAMissingMethod(): void
    {
        $client = new class () {
            /** Stub with the expected signature check method. */
            public function verifyJWTSignature(string $jwt): bool
            {
                return $jwt !== "";
            }
        };

        $problems = \ilModernAuthJumbojettContract::check($client::class);

        $this->assertContains("getProviderConfigValue() not found", $problems);
        $this->assertContains("fetchURL() not found", $problems);
        $this->assertContains("getLeeway() not found", $problems);
        $this->assertCount(3, $problems);
    }

    /**
     * @return void
     */
    public function testReportsChangedVisibilityAndReturnType(): void
    {
        $client = new class () {
            /** Stub whose signature check has a changed return type. */
            protected function verifyJWTSignature(string $jwt): int
            {
                return strlen($jwt);
            }

            /** Stub with the expected provider configuration accessor. */
            protected function getProviderConfigValue(string $param, $default = null)
            {
                return $default ?? $param;
            }

            /** Stub with the expected network fetch method. */
            protected function fetchURL(string $url, ?string $post_body = null, array $headers = [])
            {
                return $url . (string) $post_body . count($headers);
            }

            /** Stub whose leeway accessor has a changed return type. */
            public function getLeeway(): string
            {
                return "0";
            }
        };

        $problems = \ilModernAuthJumbojettContract::check($client::class);

        $this->assertSame(
            [
                "verifyJWTSignature() is protected, expected public",
                "getLeeway() returns string, expected int",
            ],
            $problems
        );
    }

    /**
     * @return void
     */
    public function testReportsChangedParameters(): void
    {
        $client = new class () {
            /** Stub whose signature check takes an array instead of a string. */
            public function verifyJWTSignature(array $jwt): bool
            {
                return $jwt !== [];
            }

            /** Stub whose configuration accessor lost its default value. */
            protected function getProviderConfigValue(string $param, string $default)
            {
                return $default . $param;
            }

            /** Stub with the expected network fetch method. */
            protected function fetchURL(string $url, ?string $post_body = null, array $headers = [])
            {
                return $url . (string) $post_body . count($headers);
            }

            /** Stub whose leeway accessor takes an extra parameter. */
            public function getLeeway(int $extra = 0): int
            {
                return $extra;
            }
        };

        $problems = \ilModernAuthJumbojettContract::check($client::class);

        $this->assertSame(
            [
                "verifyJWTSignature() parameter 1 is of type array, expected string",
                "getProviderConfigValue() has 2 parameters (2 required), expected 1 (1 required)",
                "getLeeway() has 1 parameters (0 required), expected 0 (0 required)",
            ],
            $problems
        );
    }

    /**
     * @return void
     */
    public function testReportsAMissingClass(): void
    {
        $this->assertSame(
            ["Missing\\Client not found"],
            \ilModernAuthJumbojettContract::check("Missing\\Client")
        );
    }
}
