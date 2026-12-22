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

use ModernAuth\Tests\PluginTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

require_once __DIR__ . "/../PluginTestCase.php";

/**
 * The plugin switch of the OpenID Connect login: the shape accepted for a
 * redirect target, the endpoint addresses and the on/off setting.
 */
class OidcSettingsTest extends PluginTestCase
{
    /**
     * @return array<string, array{string}>
     */
    public static function validTargets(): array
    {
        return [
            "repository root" => ["root_1"],
            "course" => ["crs_123"],
            "file download" => ["file_9_download"],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidTargets(): array
    {
        return [
            "empty" => [""],
            "trailing newline" => ["abc\n"],
            "path traversal" => ["../x"],
            "absolute url" => ["http://evil"],
            "space" => ["a b"],
            "encoded newline" => ["a%0A"],
        ];
    }

    /**
     * @param string $target
     * @return void
     */
    #[DataProvider("validTargets")]
    public function testTargetPatternAcceptsRepositoryTargets(string $target): void
    {
        $this->assertSame(1, preg_match(\ilModernAuthOidcSettings::TARGET_PATTERN, $target));
    }

    /**
     * @param string $target
     * @return void
     */
    #[DataProvider("invalidTargets")]
    public function testTargetPatternRejectsAnythingElse(string $target): void
    {
        $this->assertSame(0, preg_match(\ilModernAuthOidcSettings::TARGET_PATTERN, $target));
    }

    /**
     * @return void
     */
    public function testEndpointPathIsRelativeToTheIliasRoot(): void
    {
        $this->installPlugin();

        $this->assertSame("./" . self::PLUGIN_DIRECTORY . "/oidclogin.php", \ilModernAuthOidcSettings::getEndpointPath());
        $this->assertStringEndsWith("/ModernAuth/oidclogin.php", \ilModernAuthOidcSettings::getEndpointPath());
    }

    /**
     * @return void
     */
    public function testEndpointUrlIsTheHttpPathPlusThePluginDirectory(): void
    {
        $this->installPlugin();

        $url = \ilModernAuthOidcSettings::getEndpointUrl();

        $this->assertSame(ILIAS_HTTP_PATH . "/" . self::PLUGIN_DIRECTORY . "/oidclogin.php", $url);
        $this->assertStringEndsWith("/ModernAuth/oidclogin.php", $url);
        $this->assertStringNotContainsString("/public/", $url);
    }

    /**
     * @return array<string, array{string, bool, string}>
     */
    public static function baseAddresses(): array
    {
        return [
            "http, not forced" => ["http://ilias.example.org/ilias", false, "http://ilias.example.org/ilias"],
            "http, forced" => ["http://ilias.example.org/ilias", true, "https://ilias.example.org/ilias"],
            "http upper case, forced" => ["HTTP://ilias.example.org", true, "https://ilias.example.org"],
            "https, forced" => ["https://ilias.example.org", true, "https://ilias.example.org"],
            "https, not forced" => ["https://ilias.example.org", false, "https://ilias.example.org"],
            "port kept" => ["http://ilias.example.org:8080", true, "https://ilias.example.org:8080"],
            "http inside the path" => ["https://x.example/http://y", true, "https://x.example/http://y"],
        ];
    }

    /**
     * @param string $base
     * @param bool $force
     * @param string $expected_base
     * @return void
     */
    #[DataProvider("baseAddresses")]
    public function testBuildEndpointUrlForcesOnlyTheLeadingScheme(string $base, bool $force, string $expected_base): void
    {
        $this->assertSame(
            $expected_base . "/" . self::PLUGIN_DIRECTORY . "/oidclogin.php",
            \ilModernAuthOidcSettings::buildEndpointUrl($base, self::PLUGIN_DIRECTORY, $force)
        );
    }

    /**
     * @return void
     */
    public function testForceHttpsIsOffByDefaultAndStoresOneOrZero(): void
    {
        $store = $this->makeSettings([]);
        $settings = new \ilModernAuthOidcSettings($store);

        $this->assertFalse($settings->isForceHttps());
        $settings->setForceHttps(true);
        $this->assertSame("1", $store->get(\ilModernAuthOidcSettings::KEY_FORCE_HTTPS));
        $this->assertTrue($settings->isForceHttps());
        $settings->setForceHttps(false);
        $this->assertSame("0", $store->get("oidc_force_https"));
        $this->assertFalse($settings->isForceHttps());
    }

    /**
     * @return void
     */
    public function testEndpointUrlFollowsTheStoredForceSetting(): void
    {
        $this->installPlugin(["oidc_force_https" => "1"]);

        $this->assertStringStartsWith("https://", \ilModernAuthOidcSettings::getEndpointUrl());
        $this->assertStringEndsWith("/ModernAuth/oidclogin.php", \ilModernAuthOidcSettings::getEndpointUrl());
    }

    /**
     * @return array<string, array{string|null, bool}>
     */
    public static function storedValues(): array
    {
        return [
            "one" => ["1", true],
            "zero" => ["0", false],
            "unset" => [null, false],
            "empty" => ["", false],
            "true word" => ["true", false],
            "yes" => ["yes", false],
            "two" => ["2", false],
        ];
    }

    /**
     * @param string|null $stored
     * @param bool $expected
     * @return void
     */
    #[DataProvider("storedValues")]
    public function testOnlyOneSwitchesTheLoginOn(?string $stored, bool $expected): void
    {
        $values = $stored === null ? [] : [\ilModernAuthOidcSettings::KEY_ENABLED => $stored];

        $this->assertSame($expected, (new \ilModernAuthOidcSettings($this->makeSettings($values)))->isEnabled());
    }

    /**
     * @return void
     */
    public function testSetEnabledStoresOneOrZero(): void
    {
        $store = $this->makeSettings([]);
        $settings = new \ilModernAuthOidcSettings($store);

        $settings->setEnabled(true);
        $this->assertSame("1", $store->get(\ilModernAuthOidcSettings::KEY_ENABLED));
        $this->assertTrue($settings->isEnabled());

        $settings->setEnabled(false);
        $this->assertSame("0", $store->get(\ilModernAuthOidcSettings::KEY_ENABLED));
        $this->assertFalse($settings->isEnabled());
    }
}
