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

namespace ModernAuth\Tests;

use ILIAS\HTTP\Services;
use ILIAS\HTTP\Wrapper\WrapperFactory;
use ILIAS\Refinery\Factory as Refinery;
use Psr\Http\Message\ServerRequestInterface;

require_once __DIR__ . "/PluginTestCase.php";

/**
 * The CSRF guard that every state-changing command of the configuration
 * screen runs before any side effect.
 */
class ConfigGUITest extends PluginTestCase
{
    /** @var \ilSetting the plugin store of the screen under test */
    private \ilSetting $store;

    /**
     * @return void
     */
    public function testAcceptsTheTokenOfTheSession(): void
    {
        $token = (new \ilCtrlTokenRepository())->getToken()->getToken();
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => $token]);

        $this->assertTrue(\ilModernAuthConfigGUI::hasValidToken());
    }

    /**
     * @return void
     */
    public function testRejectsARequestWithoutToken(): void
    {
        (new \ilCtrlTokenRepository())->getToken();
        $this->setQuery([]);

        $this->assertFalse(\ilModernAuthConfigGUI::hasValidToken());
    }

    /**
     * @return void
     */
    public function testRejectsAWrongToken(): void
    {
        (new \ilCtrlTokenRepository())->getToken();
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => "wrong"]);

        $this->assertFalse(\ilModernAuthConfigGUI::hasValidToken());
    }

    /**
     * @return void
     */
    public function testRejectsAMalformedToken(): void
    {
        (new \ilCtrlTokenRepository())->getToken();
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => ["a", "b"]]);

        $this->assertFalse(\ilModernAuthConfigGUI::hasValidToken());
    }

    // ---- the commands that write or start outbound requests -------------------------------

    /**
     * @return void
     */
    public function testEveryWriteCommandIsListedAsUnsafeWithoutAToken(): void
    {
        $gui = $this->makeGui();

        $this->assertEqualsCanonicalizing(["save", "testSend", "selfCheck"], $gui->getUnsafeGetCommands());
        $this->assertSame([], $gui->getSafePostCommands());
    }

    /**
     * @return void
     */
    public function testSaveWithoutTokenChangesNothing(): void
    {
        $this->setQuery([]);
        $gui = $this->makeGui(true);

        $gui->save();

        $this->assertNull($this->store->get("oidc_enabled"));
        $this->assertNull($this->store->get("oidc_wellknown_params"));
        $this->assertNull($this->store->get("oidc_scope_client_id"));
    }

    /**
     * @return void
     */
    public function testSaveWithAWrongTokenChangesNothing(): void
    {
        (new \ilCtrlTokenRepository())->getToken();
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => "wrong"]);
        $gui = $this->makeGui(true);

        $gui->save();

        $this->assertNull($this->store->get("oidc_wellknown_params"));
    }

    /**
     * @return void
     */
    public function testSaveAsGetRequestWithATokenChangesNothing(): void
    {
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => (new \ilCtrlTokenRepository())->getToken()->getToken()], "GET");
        $gui = $this->makeGui(true);

        $gui->save();

        $this->assertNull($this->store->get("oidc_wellknown_params"));
    }

    /**
     * @return void
     */
    public function testSelfCheckWithoutTokenStartsNoRequest(): void
    {
        $this->setQuery([]);
        $gui = $this->makeGui(true);

        $gui->selfCheck();

        $this->assertFalse($gui->check_created);
    }

    /**
     * @return void
     */
    public function testSelfCheckAsGetRequestStartsNoRequest(): void
    {
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => (new \ilCtrlTokenRepository())->getToken()->getToken()], "GET");
        $gui = $this->makeGui(true);

        $gui->selfCheck();

        $this->assertFalse($gui->check_created);
    }

    /**
     * @return void
     */
    public function testSelfCheckRunsForAPostWithTheToken(): void
    {
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => (new \ilCtrlTokenRepository())->getToken()->getToken()]);
        $gui = $this->makeGui(false);

        $this->expectExceptionMessage("check created");
        try {
            $gui->selfCheck();
        } finally {
            $this->assertTrue($gui->check_created);
        }
    }

    /**
     * @return void
     */
    public function testTestSendWithoutTokenSendsNothing(): void
    {
        $this->setQuery([]);
        $gui = $this->makeGui(true);

        $gui->testSend();

        $this->assertFalse($gui->send_reached);
    }

    /**
     * @return void
     */
    public function testTestSendWithAWrongTokenSendsNothing(): void
    {
        (new \ilCtrlTokenRepository())->getToken();
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => "wrong"]);
        $gui = $this->makeGui(true);

        $gui->testSend();

        $this->assertFalse($gui->send_reached);
    }

    /**
     * @return void
     */
    public function testTestSendAsGetRequestWithATokenSendsNothing(): void
    {
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => (new \ilCtrlTokenRepository())->getToken()->getToken()], "GET");
        $gui = $this->makeGui(true);

        $gui->testSend();

        $this->assertFalse($gui->send_reached);
    }

    /**
     * @return void
     */
    public function testTestSendRunsForAPostWithTheToken(): void
    {
        $this->setService("ilSetting", $this->makeSettings(["mail_allow_external" => "1"]));
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => (new \ilCtrlTokenRepository())->getToken()->getToken()]);
        $gui = $this->makeGui(false);

        $this->expectExceptionMessage("send reached");
        try {
            $gui->testSend();
        } finally {
            $this->assertTrue($gui->send_reached);
        }
    }

    /**
     * @return void
     */
    public function testTestSendIsRefusedWhileExternalMailIsOff(): void
    {
        $this->setService("ilSetting", $this->makeSettings(["mail_allow_external" => "0"]));
        $this->setQuery([\ilCtrlInterface::PARAM_CSRF_TOKEN => (new \ilCtrlTokenRepository())->getToken()->getToken()]);
        $gui = $this->makeGui(false, "test_send_external_off", true);

        $gui->testSend();

        $this->assertTrue($gui->form_shown);
        $this->assertFalse($gui->send_reached);
    }

    /**
     * A screen of the plugin without the container services its
     * constructor would fetch.
     *
     * @param bool $expect_refusal whether the request must be refused with a message and a redirect
     * @param string $message_key language key of the expected message
     * @param bool $expect_inline_message whether the message must be shown on the screen itself, without a redirect
     * @return \ilModernAuthConfigGUI&object{check_created: bool, send_reached: bool, form_shown: bool}
     */
    private function makeGui(bool $expect_refusal = false, string $message_key = "err_invalid_token", bool $expect_inline_message = false): \ilModernAuthConfigGUI
    {
        $plugin = $this->installPlugin();
        $this->store = $plugin->getSettings();

        $tpl = $this->createMock(\ilGlobalTemplateInterface::class);
        $ctrl = $this->createMock(\ilCtrlInterface::class);
        if ($expect_inline_message) {
            $tpl->expects($this->once())->method("setOnScreenMessage")->with("failure", "txt:" . $message_key . " %s", false);
            $ctrl->expects($this->never())->method("redirect");
        } elseif ($expect_refusal) {
            $tpl->expects($this->once())->method("setOnScreenMessage")->with("failure", "txt:" . $message_key . " %s", true);
            $ctrl->expects($this->once())->method("redirect");
        }

        return new class ($plugin, $tpl, $ctrl) extends \ilModernAuthConfigGUI {
            /** @var bool */
            public bool $check_created = false;

            /** @var bool */
            public bool $send_reached = false;

            /** @var bool */
            public bool $form_shown = false;

            /** Takes the services the constructor would fetch from the container. */
            public function __construct(\ilModernAuthPlugin $plugin, \ilGlobalTemplateInterface $tpl, \ilCtrlInterface $ctrl)
            {
                $this->plugin = $plugin;
                $this->settings = $plugin->getSettings();
                $this->oidc_settings = new \ilModernAuthOidcSettings($this->settings);
                $this->tpl = $tpl;
                $this->ctrl = $ctrl;
            }

            /** Records that the send path was reached and stops, so no mail is sent. */
            protected function loadRecipient(): string
            {
                $this->send_reached = true;

                throw new \RuntimeException("send reached");
            }

            /** Records that the screen was shown instead of building the form. */
            protected function showConfigure(string $before): void
            {
                $this->form_shown = true;
            }

            /** Records the call and stops, so no request is made. */
            protected function createSelfCheck(): \ilModernAuthOidcSelfCheck
            {
                $this->check_created = true;

                throw new \RuntimeException("check created");
            }
        };
    }

    /**
     * Makes the container answer with a request that has the given query.
     *
     * @param array<string, mixed> $query
     * @param string $method
     * @return void
     */
    private function setQuery(array $query, string $method = "POST"): void
    {
        $request = $this->createStub(ServerRequestInterface::class);
        $request->method("getQueryParams")->willReturn($query);
        $request->method("getMethod")->willReturn($method);

        $http = $this->createStub(Services::class);
        $http->method("wrapper")->willReturn(new WrapperFactory($request));
        $http->method("request")->willReturn($request);

        $this->setService("http", $http);
        $this->setService("refinery", new Refinery(new \ILIAS\Data\Factory(), $this->makeLanguage()));
    }
}
