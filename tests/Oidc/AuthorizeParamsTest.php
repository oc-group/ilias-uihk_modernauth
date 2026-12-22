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
 * The extra authorization parameters: parsing and validation (the refused
 * protocol names, the prompt and policy warnings), the stored form, and
 * the settings accessors.
 */
class AuthorizeParamsTest extends PluginTestCase
{
    /**
     * @return void
     */
    public function testParsesTheSameLineFormatAsTheDiscoveryList(): void
    {
        $result = \ilModernAuthWellKnownParams::parse("authLogin=aad\r\n\n  domain_hint = x.org ", true);

        $this->assertSame([], $result["errors"]);
        $this->assertSame([], $result["warnings"]);
        $this->assertSame(["authLogin" => "aad", "domain_hint" => "x.org"], $result["params"]);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function refusedNames(): array
    {
        $cases = [];
        foreach (\ilModernAuthWellKnownParams::REFUSED_AUTHORIZATION_KEYS as $key) {
            $cases[$key] = [$key];
            $cases[strtoupper($key)] = [strtoupper($key)];
        }
        $cases["mixed case"] = ["Redirect_Uri"];

        return $cases;
    }

    /**
     * @param string $name
     * @return void
     */
    #[DataProvider("refusedNames")]
    public function testRefusesTheProtocolNamesWhateverTheCase(string $name): void
    {
        $result = \ilModernAuthWellKnownParams::parse("authLogin=aad\n" . $name . "=x", true);

        $this->assertSame([["key" => "err_awp_refused", "args" => ["2", strtolower($name)]]], $result["errors"]);
        $this->assertSame(["authLogin" => "aad"], $result["params"]);
    }

    /**
     * @return void
     */
    public function testTheDiscoveryListStillAcceptsProtocolNames(): void
    {
        $result = \ilModernAuthWellKnownParams::parse("state=a\nscope=b");

        $this->assertSame([], $result["errors"]);
        $this->assertSame(["state" => "a", "scope" => "b"], $result["params"]);
    }

    /**
     * @return void
     */
    public function testAPromptIsSavedWithAWarning(): void
    {
        $result = \ilModernAuthWellKnownParams::parse("Prompt=select_account", true);

        $this->assertSame([], $result["errors"]);
        $this->assertSame(["Prompt" => "select_account"], $result["params"]);
        $this->assertSame(["warn_awp_prompt"], $result["warnings"]);
    }

    /**
     * @return void
     */
    public function testTheDiscoveryListDoesNotWarnAboutAPrompt(): void
    {
        $this->assertSame([], \ilModernAuthWellKnownParams::parse("prompt=login")["warnings"]);
    }

    /**
     * @return void
     */
    public function testAPolicyKeyIsSavedWithTheDiscoveryWarning(): void
    {
        $result = \ilModernAuthWellKnownParams::parse("p=B2C_1_signin", true);

        $this->assertSame([], $result["errors"]);
        $this->assertSame(["warn_wkp_policy_key"], $result["warnings"]);
    }

    /**
     * @return void
     */
    public function testSharedRulesApplyToTheAuthorizationList(): void
    {
        $this->assertSame("err_wkp_format", \ilModernAuthWellKnownParams::parse("abc", true)["errors"][0]["key"]);
        $this->assertSame("err_wkp_duplicate", \ilModernAuthWellKnownParams::parse("a=1\na=2", true)["errors"][0]["key"]);
        $this->assertSame("err_wkp_value_empty", \ilModernAuthWellKnownParams::parse("a=", true)["errors"][0]["key"]);
    }

    /**
     * @return void
     */
    public function testTheStoredFormRefusesProtocolNamesOnlyForTheAuthorizationList(): void
    {
        $json = \ilModernAuthWellKnownParams::toJson(["authLogin" => "aad", "STATE" => "x"]);

        $this->assertNull(\ilModernAuthWellKnownParams::fromJson($json, true));
        $this->assertSame(["authLogin" => "aad", "STATE" => "x"], \ilModernAuthWellKnownParams::fromJson($json));
    }

    /**
     * @return void
     */
    public function testTheSettingsKeepTheTwoListsInSeparateKeys(): void
    {
        $store = $this->makeSettings([]);
        $settings = new \ilModernAuthOidcSettings($store, $this->makeSettings([]));

        $settings->setWellKnownParams(["ui_locales" => "it"]);
        $settings->setAuthorizeParams(["authLogin" => "aad"]);

        $this->assertSame('{"ui_locales":"it"}', $store->get("oidc_wellknown_params"));
        $this->assertSame('{"authLogin":"aad"}', $store->get("oidc_authorize_params"));
        $this->assertSame(["authLogin" => "aad"], $settings->getAuthorizeParams());
        $this->assertSame(["ui_locales" => "it"], $settings->getWellKnownParams());
    }

    /**
     * @return void
     */
    public function testTheImportNeverFillsTheAuthorizationList(): void
    {
        $store = $this->makeSettings([]);
        $core = $this->makeSettings(["wellknown_params" => '{"authLogin":"aad"}']);
        $settings = new \ilModernAuthOidcSettings($store, $core);

        $this->assertSame(["authLogin" => "aad"], $settings->getWellKnownParams());
        $this->assertSame([], $settings->getAuthorizeParams());
        $this->assertNull($store->get("oidc_authorize_params"));
    }

    /**
     * @return void
     */
    public function testNothingStoredIsAnEmptyList(): void
    {
        $this->assertSame([], (new \ilModernAuthOidcSettings($this->makeSettings([])))->getAuthorizeParams());
    }
}
