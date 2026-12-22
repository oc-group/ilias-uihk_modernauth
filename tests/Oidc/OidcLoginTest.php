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
 * The entry point of the plugin login: which conditions refuse a login
 * and what a refusal looks like, and where an authenticated user is sent.
 */
class OidcLoginTest extends PluginTestCase
{
    /** @var \ilCtrlInterface&\PHPUnit\Framework\MockObject\MockObject */
    private \ilCtrlInterface $ctrl;

    /** @var \ilGlobalTemplateInterface&\PHPUnit\Framework\MockObject\MockObject */
    private \ilGlobalTemplateInterface $template;

    /**
     * @return void
     */
    protected function setUp(): void
    {
        parent::setUp();

        $this->ctrl = $this->createMock(\ilCtrlInterface::class);
        $this->ctrl->expects($this->once())->method("setTargetScript")->with("ilias.php");
        $this->setService("ilCtrl", $this->ctrl);

        $this->template = $this->createMock(\ilGlobalTemplateInterface::class);
        $this->setService("tpl", $this->template);
    }

    // ---- the four refusals -----------------------------------------------------------------

    /**
     * @return void
     */
    public function testRefusesWhenThePluginIsNotActive(): void
    {
        $login = $this->makeLogin(plugin: $this->installPlugin(["oidc_enabled" => "1"], false));

        $this->assertRefusal($login, "the plugin is not active");
        $this->assertSame([], $login->calls);
    }

    /**
     * @return void
     */
    public function testRefusesWhenTheCheckboxIsOff(): void
    {
        $login = $this->makeLogin(plugin: $this->installPlugin(["oidc_enabled" => "0"]));

        $this->assertRefusal($login, "the interception is not enabled");
        $this->assertSame([], $login->calls);
    }

    /**
     * @return void
     */
    public function testRefusesWhenCoreOpenIdConnectIsNotActive(): void
    {
        $login = $this->makeLogin(plugin: $this->installPlugin(["oidc_enabled" => "1"]), core_active: false);

        $this->assertRefusal($login, "core OpenID Connect is not active");
        $this->assertSame(["core_active"], $login->calls);
    }

    /**
     * @return void
     */
    public function testRefusesWhenTheJumbojettContractIsBroken(): void
    {
        $login = $this->makeLogin(
            plugin: $this->installPlugin(["oidc_enabled" => "1"]),
            problems: ["verifyJWTSignature() is final", "getLeeway() not found"]
        );

        $this->assertRefusal(
            $login,
            "client (jumbojett) is incompatible: verifyJWTSignature() is final; getLeeway() not found",
            true
        );
        $this->assertSame(["core_active", "contract"], $login->calls);
    }

    /**
     * @return void
     */
    public function testTheFirstFailingConditionWinsWhenAllFail(): void
    {
        $login = $this->makeLogin(
            plugin: $this->installPlugin(["oidc_enabled" => "0"], false),
            core_active: false,
            problems: ["broken"]
        );

        $this->assertRefusal($login, "the plugin is not active");
        $this->assertFalse($this->log->hasWarningThatContains("not enabled"));
        $this->assertFalse($this->log->hasWarningThatContains("core OpenID Connect"));
        $this->assertFalse($this->log->hasErrorRecords());
        $this->assertSame([], $login->calls);
    }

    /**
     * @return void
     */
    public function testRefusesWithoutAFatalWhenThePluginCannotBeResolved(): void
    {
        $login = $this->makeLogin(resolve_error: new \RuntimeException("no component factory"));

        $this->assertRefusal($login, "plugin state could not be read - no component factory");
        $this->assertTrue($this->log->hasWarningThatContains("the plugin is not active"));
        $this->assertSame([], $login->calls);
    }

    // ---- the login itself ------------------------------------------------------------------

    /**
     * @return array<string, array{string}>
     */
    public static function acceptedTargets(): array
    {
        return ["course" => ["crs_5"], "root" => ["root_1"], "file" => ["file_9_download"]];
    }

    /**
     * @param string $target
     * @return void
     */
    #[DataProvider("acceptedTargets")]
    public function testRedirectsToTheStartingPageWithAValidTarget(string $target): void
    {
        $this->expectNoLoginPageFailure();
        $login = $this->makeLogin(
            plugin: $this->installPlugin(["oidc_enabled" => "1"]),
            status: \ilAuthStatus::STATUS_AUTHENTICATED,
            target: $target
        );

        $login->run();

        $this->assertSame([$target], $login->redirects);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function droppedTargets(): array
    {
        return [
            "none" => [""],
            "path traversal" => ["../x"],
            "absolute url" => ["http://evil.example"],
            "trailing newline" => ["crs_5\n"],
            "query" => ["crs_5?x=1"],
            "encoded newline" => ["a%0A"],
        ];
    }

    /**
     * @param string $target
     * @return void
     */
    #[DataProvider("droppedTargets")]
    public function testDropsATargetThatDoesNotMatchThePattern(string $target): void
    {
        $this->expectNoLoginPageFailure();
        $login = $this->makeLogin(
            plugin: $this->installPlugin(["oidc_enabled" => "1"]),
            status: \ilAuthStatus::STATUS_AUTHENTICATED,
            target: $target
        );

        $login->run();

        $this->assertSame([""], $login->redirects);
    }

    /**
     * @return void
     */
    public function testChecksEveryConditionBeforeTheProviderIsCreated(): void
    {
        $this->expectNoLoginPageFailure();
        $login = $this->makeLogin(
            plugin: $this->installPlugin(["oidc_enabled" => "1"]),
            status: \ilAuthStatus::STATUS_AUTHENTICATED
        );

        $login->run();

        $this->assertSame(["core_active", "contract", "authenticate"], $login->calls);
    }

    /**
     * @return void
     */
    public function testShowsTheTranslatedReasonOfAFailedAuthentication(): void
    {
        $this->expectLoginPageFailure("OpenID Connect login failed");
        $login = $this->makeLogin(
            plugin: $this->installPlugin(["oidc_enabled" => "1"]),
            status: \ilAuthStatus::STATUS_AUTHENTICATION_FAILED,
            translated_reason: "OpenID Connect login failed"
        );

        $login->run();

        $this->assertSame([], $login->redirects);
    }

    /**
     * @return void
     */
    public function testTranslatesTheReasonKeyOfAFailedAuthentication(): void
    {
        $this->expectLoginPageFailure("txt:err_wrong_login");
        $login = $this->makeLogin(
            plugin: $this->installPlugin(["oidc_enabled" => "1"]),
            status: \ilAuthStatus::STATUS_AUTHENTICATION_FAILED,
            reason: "err_wrong_login"
        );

        $login->run();

        $this->assertSame([], $login->redirects);
    }

    // ---- helpers ---------------------------------------------------------------------------

    /**
     * Builds the entry point as a subclass that overrides every protected
     * method touching the static core and plugin calls. The subclass records
     * what it was asked in $calls and $redirects, so a test can tell what ran
     * before a refusal.
     *
     * @param \ilModernAuthPlugin|null $plugin what resolvePlugin() returns
     * @param \Throwable|null $resolve_error thrown by resolvePlugin() instead
     * @param bool $core_active
     * @param string[] $problems what the contract check returns
     * @param int $status the authentication status the frontend leaves behind
     * @param string $target the redirection target the credentials hold
     * @param string $translated_reason
     * @param string $reason
     * @return \ilModernAuthOidcLogin&object{calls: list<string>, redirects: list<string>}
     */
    private function makeLogin(
        ?\ilModernAuthPlugin $plugin = null,
        ?\Throwable $resolve_error = null,
        bool $core_active = true,
        array $problems = [],
        int $status = \ilAuthStatus::STATUS_UNDEFINED,
        string $target = "",
        string $translated_reason = "",
        string $reason = ""
    ): \ilModernAuthOidcLogin {
        $result = $this->makeStatus();
        $result->setStatus($status);
        $result->setTranslatedReason($translated_reason);
        $result->setReason($reason);

        return new class (
            $this->dic,
            $plugin,
            $resolve_error,
            $core_active,
            $problems,
            [$result, $target]
        ) extends \ilModernAuthOidcLogin {
            /** @var list<string> */
            public array $calls = [];

            /** @var list<string> */
            public array $redirects = [];

            /**
             * @param \ILIAS\DI\Container $dic
             * @param \ilModernAuthPlugin|null $plugin
             * @param \Throwable|null $resolve_error
             * @param bool $core_active
             * @param string[] $problems
             * @param array{0: \ilAuthStatus, 1: string} $authentication
             */
            public function __construct(
                \ILIAS\DI\Container $dic,
                private ?\ilModernAuthPlugin $plugin,
                private ?\Throwable $resolve_error,
                private bool $core_active,
                private array $problems,
                private array $authentication
            ) {
                parent::__construct($dic);
            }

            /** Returns the plugin instance prepared by the test. */
            protected function resolvePlugin(): \ilModernAuthPlugin
            {
                return $this->resolve_error === null && $this->plugin !== null
                    ? $this->plugin
                    : throw ($this->resolve_error ?? new \LogicException("no plugin given"));
            }

            /** Returns the core login state prepared by the test. */
            protected function isCoreActive(): bool
            {
                $this->calls[] = "core_active";

                return $this->core_active;
            }

            /** Returns the contract problems prepared by the test. */
            protected function contractProblems(): array
            {
                $this->calls[] = "contract";

                return $this->problems;
            }

            /** Returns the prepared authentication result instead of calling the provider. */
            protected function authenticateAtProvider(): array
            {
                $this->calls[] = "authenticate";

                return $this->authentication;
            }

            /** Records the redirect target instead of redirecting. */
            protected function redirectToStart(string $target): void
            {
                $this->redirects[] = $target;
            }
        };
    }

    /**
     * A refused login logs its specific reason, shows the generic failure
     * once, goes back to the login page and reaches neither the provider
     * nor the start page.
     *
     * @param \ilModernAuthOidcLogin $login
     * @param string $log_text
     * @param bool $as_error the contract problem is logged as an error, the rest as warnings
     * @return void
     */
    private function assertRefusal(\ilModernAuthOidcLogin $login, string $log_text, bool $as_error = false): void
    {
        $this->expectLoginPageFailure("txt:err_wrong_login");

        $login->run();

        $this->assertTrue(
            $as_error ? $this->log->hasErrorThatContains($log_text) : $this->log->hasWarningThatContains($log_text),
            "Expected the log to contain: " . $log_text
        );
        $this->assertSame([], $login->redirects);
        $this->assertNotContains("authenticate", $login->calls);
    }

    /**
     * @param string $text the message the login page is to show
     * @return void
     */
    private function expectLoginPageFailure(string $text): void
    {
        $this->template->expects($this->once())->method("setOnScreenMessage")->with("failure", $text, true);
        $this->ctrl->expects($this->once())->method("redirectByClass")->with(\ilStartUpGUI::class, "showLoginPage");
    }

    /**
     * @return void
     */
    private function expectNoLoginPageFailure(): void
    {
        $this->template->expects($this->never())->method("setOnScreenMessage");
        $this->ctrl->expects($this->never())->method("redirectByClass");
    }
}
