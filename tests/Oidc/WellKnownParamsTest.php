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
 * Parsing and validation of the extra discovery parameters, their stored
 * form, the one time import from the core settings, and the scope list.
 */
class WellKnownParamsTest extends PluginTestCase
{
    /**
     * @return void
     */
    public function testParsesOneParameterPerLine(): void
    {
        $result = \ilModernAuthWellKnownParams::parse("authLogin=aad\r\n\n  ui_locales = it \nstate=a=b");

        $this->assertSame([], $result["errors"]);
        $this->assertSame(["authLogin" => "aad", "ui_locales" => "it", "state" => "a=b"], $result["params"]);
    }

    /**
     * @return void
     */
    public function testAnEmptyTextIsAnEmptySet(): void
    {
        $this->assertSame(
            ["params" => [], "errors" => [], "warnings" => []],
            \ilModernAuthWellKnownParams::parse("  \n\n")
        );
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function invalidText(): array
    {
        return [
            "no equals sign" => ["abc", "err_wkp_format", "1"],
            "empty key" => ["=x", "err_wkp_key", "1"],
            "space in key" => ["a b=x", "err_wkp_key", "1"],
            "slash in key" => ["a/b=x", "err_wkp_key", "1"],
            "ampersand in key" => ["a&b=x", "err_wkp_key", "1"],
            "empty value" => ["a=", "err_wkp_value_empty", "1"],
            "blank value" => ["a=   ", "err_wkp_value_empty", "1"],
            "control character" => ["ok=1\na=b\x07c", "err_wkp_value_chars", "2"],
            "duplicate" => ["a=1\nb=2\na=3", "err_wkp_duplicate", "3"],
        ];
    }

    /**
     * @param string $text
     * @param string $key
     * @param string $line
     * @return void
     */
    #[DataProvider("invalidText")]
    public function testRejectsInvalidLines(string $text, string $key, string $line): void
    {
        $result = \ilModernAuthWellKnownParams::parse($text);

        $this->assertSame([["key" => $key, "args" => [$line]]], $result["errors"]);
    }

    /**
     * @return void
     */
    public function testRejectsAValueOverTheLimit(): void
    {
        $max = \ilModernAuthWellKnownParams::MAX_VALUE_LENGTH;

        $this->assertSame([], \ilModernAuthWellKnownParams::parse("a=" . str_repeat("x", $max))["errors"]);
        $this->assertSame(
            [["key" => "err_wkp_value_long", "args" => ["1"]]],
            \ilModernAuthWellKnownParams::parse("a=" . str_repeat("x", $max + 1))["errors"]
        );
    }

    /**
     * @return void
     */
    public function testRejectsAKeyOverTheLimit(): void
    {
        $result = \ilModernAuthWellKnownParams::parse(str_repeat("k", 65) . "=1");

        $this->assertSame("err_wkp_key", $result["errors"][0]["key"]);
    }

    /**
     * @return void
     */
    public function testRejectsMoreParametersThanTheLimit(): void
    {
        $lines = [];
        for ($i = 0; $i <= \ilModernAuthWellKnownParams::MAX_PARAMS; $i++) {
            $lines[] = "k" . $i . "=v";
        }

        $result = \ilModernAuthWellKnownParams::parse(implode("\n", $lines));

        $this->assertSame([["key" => "err_wkp_too_many", "args" => ["20"]]], $result["errors"]);
    }

    /**
     * @return void
     */
    public function testWarnsAboutTheAzurePolicyKeyButKeepsIt(): void
    {
        $result = \ilModernAuthWellKnownParams::parse("p=B2C_1_signin");

        $this->assertSame(["p" => "B2C_1_signin"], $result["params"]);
        $this->assertSame([], $result["errors"]);
        $this->assertSame(["warn_wkp_policy_key"], $result["warnings"]);
    }

    /**
     * @return void
     */
    public function testRoundTripsThroughJsonAndText(): void
    {
        $params = ["authLogin" => "aad", "7" => "x", "url" => "https://a.example/b?c=d"];

        $this->assertSame($params, \ilModernAuthWellKnownParams::fromJson(\ilModernAuthWellKnownParams::toJson($params)));
        $this->assertSame($params, \ilModernAuthWellKnownParams::parse(\ilModernAuthWellKnownParams::toText($params))["params"]);
        $this->assertSame("{}", \ilModernAuthWellKnownParams::toJson([]));
    }

    /**
     * @return array<string, array{string|null}>
     */
    public static function invalidJson(): array
    {
        return [
            "null" => [null],
            "empty" => [""],
            "not json" => ["{oops"],
            "a list" => ['["a"]'],
            "a number" => ["5"],
            "a number value" => ['{"a":1}'],
            "a nested value" => ['{"a":{"b":"c"}}'],
            "a bad key" => ['{"a b":"c"}'],
        ];
    }

    /**
     * @param string|null $json
     * @return void
     */
    #[DataProvider("invalidJson")]
    public function testFromJsonRefusesAnythingButACompleteSetOfStrings(?string $json): void
    {
        $this->assertNull(\ilModernAuthWellKnownParams::fromJson($json));
    }

    // ---- storage and the one time import ---------------------------------------------------

    /**
     * @return void
     */
    public function testImportsTheCoreParametersOnce(): void
    {
        $plugin = $this->makeSettings([]);
        $core = $this->makeSettings(["wellknown_params" => '{"authLogin":"aad","prompt":"login"}']);
        $settings = new \ilModernAuthOidcSettings($plugin, $core);

        $this->assertSame(["authLogin" => "aad", "prompt" => "login"], $settings->getWellKnownParams());
        $this->assertSame("1", $plugin->get("oidc_wellknown_imported"));
        $this->assertSame('{"authLogin":"aad","prompt":"login"}', $plugin->get("oidc_wellknown_params"));
        $this->assertSame('{"authLogin":"aad","prompt":"login"}', $core->get("wellknown_params"), "core key stays");
    }

    /**
     * @return void
     */
    public function testAnEmptiedSetIsNotImportedAgain(): void
    {
        $plugin = $this->makeSettings([]);
        $core = $this->makeSettings(["wellknown_params" => '{"authLogin":"aad"}']);
        $settings = new \ilModernAuthOidcSettings($plugin, $core);
        $settings->getWellKnownParams();

        $settings->setWellKnownParams([]);

        $this->assertSame([], $settings->getWellKnownParams());
        $this->assertFalse($settings->importCoreParamsOnce());
    }

    /**
     * @return void
     */
    public function testAnImportRecordedAsDoneIsNotRepeatedEvenWithoutStoredParameters(): void
    {
        $plugin = $this->makeSettings(["oidc_wellknown_imported" => "1"]);
        $core = $this->makeSettings(["wellknown_params" => '{"authLogin":"aad"}']);

        $this->assertSame([], (new \ilModernAuthOidcSettings($plugin, $core))->getWellKnownParams());
    }

    /**
     * @return void
     */
    public function testStoredParametersAreNotOverwrittenByTheImport(): void
    {
        $plugin = $this->makeSettings(["oidc_wellknown_params" => '{"mine":"1"}']);
        $core = $this->makeSettings(["wellknown_params" => '{"authLogin":"aad"}']);

        $this->assertSame(["mine" => "1"], (new \ilModernAuthOidcSettings($plugin, $core))->getWellKnownParams());
        $this->assertNull($plugin->get("oidc_wellknown_imported"));
    }

    /**
     * @return array<string, array{string|null}>
     */
    public static function unusableCoreValues(): array
    {
        return [
            "missing" => [null],
            "not json" => ["{oops"],
            "empty object" => ["{}"],
            "number values" => ['{"a":1}'],
            "bad key" => ['{"a b":"c"}'],
        ];
    }

    /**
     * @param string|null $value
     * @return void
     */
    #[DataProvider("unusableCoreValues")]
    public function testNothingIsImportedFromAnUnusableCoreValue(?string $value): void
    {
        $plugin = $this->makeSettings([]);
        $core = $this->makeSettings($value === null ? [] : ["wellknown_params" => $value]);

        $this->assertSame([], (new \ilModernAuthOidcSettings($plugin, $core))->getWellKnownParams());
        $this->assertNull($plugin->get("oidc_wellknown_params"));
        $this->assertNull($plugin->get("oidc_wellknown_imported"));
    }

    // ---- client id scope -------------------------------------------------------------------

    /**
     * @return void
     */
    public function testTheClientIdFlagIsOffByDefault(): void
    {
        $settings = new \ilModernAuthOidcSettings($this->makeSettings([]));

        $this->assertFalse($settings->isClientIdScope());
        $settings->setClientIdScope(true);
        $this->assertTrue($settings->isClientIdScope());
    }

    /**
     * @return array<string, array{list<string>, string, bool, list<string>}>
     */
    public static function scopeCases(): array
    {
        return [
            "off" => [["openid", "email", "profile"], "c1", false, ["email", "profile"]],
            "on" => [["openid", "email", "profile"], "c1", true, ["email", "profile", "c1"]],
            "already listed" => [["openid", "c1", "email"], "c1", true, ["c1", "email"]],
            "listed twice, flag off" => [["openid", "email", "email"], "c1", false, ["email"]],
            "openid never twice" => [["openid", "openid"], "c1", true, ["c1"]],
            "client id is openid" => [["openid"], "openid", true, []],
            "blank client id" => [["openid", "email"], "  ", true, ["email"]],
        ];
    }

    /**
     * @param list<string> $scopes
     * @param string $client_id
     * @param bool $add
     * @param list<string> $expected
     * @return void
     */
    #[DataProvider("scopeCases")]
    public function testBuildsTheExactScopeSet(array $scopes, string $client_id, bool $add, array $expected): void
    {
        $this->assertSame($expected, \ilModernAuthOidcSettings::buildScopes($scopes, $client_id, $add));
    }

    /**
     * The library appends "openid" itself, so the request carries it
     * exactly once.
     *
     * @return void
     */
    public function testTheClientLibraryAppendsOpenidItself(): void
    {
        $client = new \ilModernAuthEcdsaOidcClient("https://idp.example", "c1", "s");
        $client->addScope(\ilModernAuthOidcSettings::buildScopes(["openid", "email"], "c1", true));

        $this->assertSame(["email", "c1"], $client->getScopes());
    }

    /**
     * The address built for the self check is the one the library builds.
     *
     * @return void
     */
    public function testTheDiscoveryAddressMatchesTheClientLibrary(): void
    {
        $client = new class ("https://idp.example/t/p/", "c1", "s") extends \ilModernAuthEcdsaOidcClient {
            /** @var list<string> */
            public array $urls = [];

            /** Records the address instead of fetching it. */
            protected function fetchURL(string $url, ?string $post_body = null, array $headers = []): string
            {
                $this->urls[] = $url;

                return '{"jwks_uri":"https://idp.example/keys"}';
            }

            /** Triggers the discovery request. */
            public function discover(): void
            {
                $this->getProviderConfigValue("jwks_uri");
            }
        };
        $params = ["p" => "B2C 1", "authLogin" => "a&b"];
        $client->setWellKnownConfigParameters($params);
        $client->discover();

        $this->assertSame(
            [\ilModernAuthOidcSelfCheck::buildDiscoveryUrl("https://idp.example/t/p/", $params)],
            $client->urls
        );
        $this->assertSame(
            "https://idp.example/.well-known/openid-configuration",
            \ilModernAuthOidcSelfCheck::buildDiscoveryUrl("https://idp.example", [])
        );
    }
}
