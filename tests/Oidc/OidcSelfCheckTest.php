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

use PHPUnit\Framework\TestCase;

/**
 * The self check of the login, with the network replaced by canned
 * responses: what each answer is judged as.
 */
class OidcSelfCheckTest extends TestCase
{
    /** @var string */
    private const ENDPOINT = "./Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/ModernAuth/oidclogin.php";

    /** @var string */
    private const LOGIN = "https://ilias.example/login.php?client_id=c";

    /** @var string */
    private const PROVIDER = "https://idp.example/t/";

    /** @var string */
    private const DISCOVERY = "https://idp.example/t/.well-known/openid-configuration?p=x";

    /** @var string */
    private const JWKS = "https://idp.example/keys";

    /**
     * @return void
     */
    public function testAHealthySetupPassesEveryCheck(): void
    {
        $results = $this->runWith([
            self::LOGIN => $this->ok($this->page(self::ENDPOINT . "?target=root_1")),
            self::DISCOVERY => $this->ok($this->discovery()),
            self::JWKS => $this->ok('{"keys":[{"kty":"EC"},{"kty":"RSA"}]}'),
        ]);

        $this->assertSame(
            [
                "login_element" => "ok",
                "login_link" => "ok",
                "login_no_core_link" => "ok",
                "discovery" => "ok",
                "jwks" => "ok",
            ],
            $this->statuses($results)
        );
        $this->assertSame(["2"], $results[4]["args"]);
    }

    /**
     * @return void
     */
    public function testAnUnreachableLoginPageIsNotVerifiableNotFailed(): void
    {
        $results = $this->runWith([
            self::LOGIN => ["status" => 0, "body" => "", "error" => "Could not resolve host"],
            self::DISCOVERY => $this->ok($this->discovery()),
            self::JWKS => $this->ok('{"keys":[{"kty":"EC"}]}'),
        ]);

        $this->assertSame("login_page", $results[0]["check"]);
        $this->assertSame("unverifiable", $results[0]["status"]);
        $this->assertSame(["Could not resolve host"], $results[0]["args"]);
        $this->assertSame("ok", $results[1]["status"], "the provider checks still run");
    }

    /**
     * @return void
     */
    public function testALoginPageAnswering403IsNotVerifiable(): void
    {
        $results = $this->runWith([self::LOGIN => ["status" => 403, "body" => "no", "error" => ""]]);

        $this->assertSame("unverifiable", $results[0]["status"]);
        $this->assertSame(["HTTP 403"], $results[0]["args"]);
    }

    /**
     * @return void
     */
    public function testSkinLinkToTheCoreEndpointFails(): void
    {
        $html = $this->page(self::ENDPOINT) . '<a href="./openidconnect.php?target=x">SSO</a>';

        $statuses = $this->statuses($this->check()->judgeLoginPage($html));

        $this->assertSame("ok", $statuses["login_link"]);
        $this->assertSame("fail", $statuses["login_no_core_link"]);
    }

    /**
     * @return void
     */
    public function testAnElementStillPointingAtTheCoreEndpointFails(): void
    {
        $statuses = $this->statuses($this->check()->judgeLoginPage($this->page("./openidconnect.php")));

        $this->assertSame("ok", $statuses["login_element"]);
        $this->assertSame("fail", $statuses["login_link"]);
        $this->assertSame("fail", $statuses["login_no_core_link"]);
    }

    /**
     * @return void
     */
    public function testAMissingElementFailsAndLeavesTheLinkNotVerifiable(): void
    {
        $statuses = $this->statuses($this->check()->judgeLoginPage("<html><a href=\"login.php\">x</a></html>"));

        $this->assertSame(
            ["login_element" => "fail", "login_link" => "unverifiable", "login_no_core_link" => "unverifiable"],
            $statuses
        );
    }

    /**
     * @return void
     */
    public function testALoginPageWithoutElementNeverGivesAnOkOnTheCoreLink(): void
    {
        $statuses = $this->statuses($this->check()->judgeLoginPage("<html><body>repository root</body></html>"));

        $this->assertNotSame("ok", $statuses["login_no_core_link"]);
    }

    /**
     * @return void
     */
    public function testTheLoginUrlForcesTheLoginForm(): void
    {
        $this->assertSame(
            "https://ilias.example/ilias/login.php?client_id=my%20client&cmd=force_login",
            \ilModernAuthOidcSelfCheck::buildLoginUrl("https://ilias.example/ilias/", "my client")
        );
    }

    /**
     * @return void
     */
    public function testAnAbsolutePathAndSingleQuotesAreRecognised(): void
    {
        $html = "<a class='btn il-openid-login-button' href='/ilias/"
            . "Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/ModernAuth/oidclogin.php'>x</a>";

        $this->assertSame("ok", $this->statuses($this->check()->judgeLoginPage($html))["login_link"]);
    }

    /**
     * @return void
     */
    public function testAnotherFileWithTheSameNameElsewhereDoesNotCount(): void
    {
        $html = '<a class="il-openid-login-button" href="./Other/oidclogin.php">x</a>';

        $this->assertSame("fail", $this->statuses($this->check()->judgeLoginPage($html))["login_link"]);
    }

    /**
     * @return void
     */
    public function testNoLoginChecksWhileTheInterceptionIsOff(): void
    {
        $check = $this->check([], ["enabled" => false]);

        $results = $check->run();

        $this->assertSame("login_page", $results[0]["check"]);
        $this->assertSame("unverifiable", $results[0]["status"]);
        $this->assertNotContains(self::LOGIN, $check->requested);
    }

    /**
     * @return array<string, array{array{status: int, body: string, error: string}, string, string}>
     */
    public static function badDiscovery(): array
    {
        return [
            "timeout" => [["status" => 0, "body" => "", "error" => "timed out"], "fail", "selfcheck_request_failed"],
            "404" => [["status" => 404, "body" => "x", "error" => ""], "fail", "selfcheck_request_failed"],
            "html" => [["status" => 200, "body" => "<html>", "error" => ""], "fail", "selfcheck_not_json"],
            "list" => [["status" => 200, "body" => "[1]", "error" => ""], "fail", "selfcheck_not_json"],
            "missing fields" => [
                ["status" => 200, "body" => '{"issuer":"i","jwks_uri":"https://idp.example/keys"}', "error" => ""],
                "fail",
                "selfcheck_discovery_missing",
            ],
            "empty field" => [
                ["status" => 200, "body" => '{"issuer":"","authorization_endpoint":"a","token_endpoint":"t","jwks_uri":"j"}', "error" => ""],
                "fail",
                "selfcheck_discovery_missing",
            ],
        ];
    }

    /**
     * @param array{status: int, body: string, error: string} $response
     * @param string $status
     * @param string $detail
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\DataProvider("badDiscovery")]
    public function testABadDiscoveryAnswerFailsAndSkipsTheKeys(array $response, string $status, string $detail): void
    {
        $check = $this->check([self::DISCOVERY => $response], ["enabled" => false]);
        $results = $check->run();

        $discovery = $results[1];
        $this->assertSame("discovery", $discovery["check"]);
        $this->assertSame($status, $discovery["status"]);
        $this->assertSame($detail, $discovery["detail"]);
        $this->assertSame("unverifiable", $results[2]["status"]);
        $this->assertNotContains(self::JWKS, $check->requested);
    }

    /**
     * @return void
     */
    public function testTheMissingFieldsAreNamed(): void
    {
        $results = $this->runWith([
            self::LOGIN => $this->ok($this->page(self::ENDPOINT)),
            self::DISCOVERY => $this->ok('{"issuer":"i","jwks_uri":"https://idp.example/keys"}'),
        ]);

        $this->assertSame(["authorization_endpoint, token_endpoint"], $results[3]["args"]);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function badKeys(): array
    {
        return [
            "no keys member" => ['{"a":1}'],
            "empty set" => ['{"keys":[]}'],
            "not objects" => ['{"keys":["x"]}'],
            "not json" => ["<html>"],
        ];
    }

    /**
     * @param string $body
     * @return void
     */
    #[\PHPUnit\Framework\Attributes\DataProvider("badKeys")]
    public function testAnEmptyOrBrokenKeySetFails(string $body): void
    {
        $results = $this->runWith([
            self::LOGIN => $this->ok($this->page(self::ENDPOINT)),
            self::DISCOVERY => $this->ok($this->discovery()),
            self::JWKS => $this->ok($body),
        ]);

        $this->assertSame("jwks", $results[4]["check"]);
        $this->assertSame("fail", $results[4]["status"]);
    }

    /**
     * @return void
     */
    public function testWithoutAProviderTheProviderChecksAreNotVerifiable(): void
    {
        $check = $this->check([], ["provider" => ""]);

        $statuses = $this->statuses($check->run());

        $this->assertSame("unverifiable", $statuses["discovery"]);
        $this->assertSame("unverifiable", $statuses["jwks"]);
    }

    /**
     * The result carries no body, whatever the provider sent.
     *
     * @return void
     */
    public function testNoResponseBodyReachesTheResult(): void
    {
        $results = $this->runWith([
            self::LOGIN => $this->ok($this->page(self::ENDPOINT)),
            self::DISCOVERY => $this->ok('{"issuer":"SECRET-BODY-MARKER","client_secret":"SECRET-BODY-MARKER"}'),
        ]);

        $this->assertStringNotContainsString("SECRET-BODY-MARKER", json_encode($results) ?: "");
    }

    // ---- helpers ---------------------------------------------------------------------------

    /**
     * @param array<string, array{status: int, body: string, error: string}> $responses by URL
     * @return list<array{check: string, status: string, detail: string, args: list<string>}>
     */
    private function runWith(array $responses): array
    {
        return $this->check($responses)->run();
    }

    /**
     * @param array<string, array{status: int, body: string, error: string}> $responses by URL
     * @param array{provider?: string, enabled?: bool} $options
     * @return \ilModernAuthOidcSelfCheck&object{requested: list<string>}
     */
    private function check(array $responses = [], array $options = []): \ilModernAuthOidcSelfCheck
    {
        // the login page answers a healthy page unless the test says otherwise
        $responses[self::LOGIN] ??= $this->ok($this->page(self::ENDPOINT));

        return new class (
            self::LOGIN,
            self::ENDPOINT,
            $options["provider"] ?? self::PROVIDER,
            ["p" => "x"],
            "",
            $options["enabled"] ?? true,
            $responses
        ) extends \ilModernAuthOidcSelfCheck {
            /** @var list<string> addresses asked for */
            public array $requested = [];

            /**
             * @param array<string, array{status: int, body: string, error: string}> $responses
             */
            public function __construct(
                string $login_url,
                string $endpoint_path,
                string $provider_url,
                array $params,
                string $proxy,
                bool $interception_enabled,
                private array $responses
            ) {
                parent::__construct($login_url, $endpoint_path, $provider_url, $params, $proxy, $interception_enabled);
            }

            /** Answers from the canned responses, never from the network. */
            protected function fetch(string $url): array
            {
                $this->requested[] = $url;

                return $this->responses[$url] ?? ["status" => 0, "body" => "", "error" => "not canned: " . $url];
            }
        };
    }

    /**
     * @param list<array{check: string, status: string, detail: string, args: list<string>}> $results
     * @return array<string, string> status by check
     */
    private function statuses(array $results): array
    {
        $statuses = [];
        foreach ($results as $result) {
            $statuses[$result["check"]] = $result["status"];
        }

        return $statuses;
    }

    /**
     * @param string $body
     * @return array{status: int, body: string, error: string}
     */
    private function ok(string $body): array
    {
        return ["status" => 200, "body" => $body, "error" => ""];
    }

    /**
     * @param string $href link of the core login element
     * @return string
     */
    private function page(string $href): string
    {
        return '<html><body><form action="login.php"></form>'
            . '<a href="' . $href . '" class="btn btn-default btn-bulky il-openid-login-button preventDoubleSubmission">'
            . "SSO</a></body></html>";
    }

    /**
     * @return string
     */
    private function discovery(): string
    {
        return json_encode([
            "issuer" => "https://idp.example/t/",
            "authorization_endpoint" => "https://idp.example/auth",
            "token_endpoint" => "https://idp.example/token",
            "jwks_uri" => self::JWKS,
        ]) ?: "";
    }
}
