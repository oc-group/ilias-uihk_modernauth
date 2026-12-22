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
 * The verdict and the facts of the redirect URI scheme diagnosis.
 */
class HttpsDiagnosisTest extends PluginTestCase
{
    /**
     * @return array<string, array{bool, bool, string|null, string|null, string, string}>
     *     detected, forced, forwarded proto, http_path, level, key
     */
    public static function verdicts(): array
    {
        $ok = [\ilModernAuthHttpsDiagnosis::LEVEL_OK, "https_verdict_ok"];
        $warn = [\ilModernAuthHttpsDiagnosis::LEVEL_WARNING, "https_verdict_warning"];
        $header = [\ilModernAuthHttpsDiagnosis::LEVEL_WARNING, "https_verdict_header_ignored"];
        $path = [\ilModernAuthHttpsDiagnosis::LEVEL_WARNING, "https_verdict_http_path"];
        $forced = [\ilModernAuthHttpsDiagnosis::LEVEL_INFO, "https_verdict_forced"];
        $forced_detected = [\ilModernAuthHttpsDiagnosis::LEVEL_INFO, "https_verdict_forced_detected"];

        return [
            "detected" => [true, false, null, "https://ilias.example.org", ...$ok],
            "nothing known" => [false, false, null, null, ...$warn],
            "header ignored" => [false, false, "https", "http://ilias.example.org", ...$header],
            "header ignored, other case" => [false, false, "HTTPS", null, ...$header],
            "header says http" => [false, false, "http", null, ...$warn],
            "http_path is https" => [false, false, null, "https://ilias.example.org", ...$path],
            "header wins over http_path" => [false, false, "https", "https://ilias.example.org", ...$header],
            "forced, not detected" => [false, true, "https", "https://ilias.example.org", ...$forced],
            "forced, detected" => [true, true, null, null, ...$forced_detected],
        ];
    }

    /**
     * @param bool $detected
     * @param bool $forced
     * @param string|null $proto
     * @param string|null $http_path
     * @param string $level
     * @param string $key
     * @return void
     */
    #[DataProvider("verdicts")]
    public function testVerdict(
        bool $detected,
        bool $forced,
        ?string $proto,
        ?string $http_path,
        string $level,
        string $key
    ): void {
        $diagnosis = new \ilModernAuthHttpsDiagnosis(
            "http://ilias.example.org/x",
            $detected,
            null,
            $proto,
            false,
            "",
            "",
            $http_path,
            $forced
        );

        $this->assertSame(["level" => $level, "key" => $key], $diagnosis->getVerdict());
    }

    /**
     * @return void
     */
    public function testFactsListEveryInputAndMapEmptyIniValuesToNull(): void
    {
        $diagnosis = new \ilModernAuthHttpsDiagnosis(
            "https://a.example/x",
            true,
            "on",
            "https",
            true,
            "X-Forwarded-Proto",
            "",
            null,
            false
        );

        $facts = array_column($diagnosis->getFacts(), "value", "key");

        $this->assertSame([
            "https_fact_redirect_uri" => "https://a.example/x",
            "https_fact_forced" => false,
            "https_fact_detected" => true,
            "https_fact_server_https" => "on",
            "https_fact_forwarded_proto" => "https",
            "https_fact_ini_enabled" => true,
            "https_fact_ini_header_name" => "X-Forwarded-Proto",
            "https_fact_ini_header_value" => null,
            "https_fact_http_path" => null,
        ], $facts);
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function uris(): array
    {
        return [
            "http" => ["http://a.example/x", true],
            "http upper case" => ["HTTP://a.example/x", true],
            "https" => ["https://a.example/x", false],
            "http inside" => ["https://a.example/http://", false],
            "empty" => ["", false],
        ];
    }

    /**
     * @param string $uri
     * @param bool $expected
     * @return void
     */
    #[DataProvider("uris")]
    public function testIsInsecureUri(string $uri, bool $expected): void
    {
        $this->assertSame($expected, \ilModernAuthHttpsDiagnosis::isInsecureUri($uri));
    }

    /**
     * @return void
     */
    public function testTheIniSnippetNamesTheThreeEntries(): void
    {
        $snippet = \ilModernAuthHttpsDiagnosis::getIniSnippet();

        $this->assertStringStartsWith("[https]\n", $snippet);
        $this->assertStringContainsString("auto_https_detect_enabled = \"1\"", $snippet);
        $this->assertStringContainsString("auto_https_detect_header_name = \"X-Forwarded-Proto\"", $snippet);
        $this->assertStringContainsString("auto_https_detect_header_value = \"https\"", $snippet);
    }
}
