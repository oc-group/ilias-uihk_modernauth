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
 * The save command stores both parameter lists, and an invalid line of
 * either blocks the whole save.
 */
class ConfigGUISaveTest extends PluginTestCase
{
    /** @var \ilSetting */
    private \ilSetting $store;

    /** @var list<array{0: string, 1: string}> on screen messages: type, text */
    private array $messages = [];

    /** @var array<string, string> alerts set on the form items, by post variable */
    private array $alerts = [];

    /**
     * @return void
     */
    public function testSaveStoresBothLists(): void
    {
        $gui = $this->makeGui([
            "oidc_wellknown_params" => "ui_locales=it",
            "oidc_authorize_params" => "authLogin=aad\nprompt=login",
        ]);

        $gui->save();

        $this->assertSame('{"ui_locales":"it"}', $this->store->get("oidc_wellknown_params"));
        $this->assertSame('{"authLogin":"aad","prompt":"login"}', $this->store->get("oidc_authorize_params"));
        $this->assertSame([], $this->alerts);
        $this->assertSame(["success", "info"], array_column($this->messages, 0));
        $this->assertStringContainsString("warn_awp_prompt", $this->messages[1][1]);
    }

    /**
     * @return void
     */
    public function testSaveStoresEmptyListsOnPurpose(): void
    {
        $this->makeGui(["oidc_wellknown_params" => "", "oidc_authorize_params" => ""])->save();

        $this->assertSame("{}", $this->store->get("oidc_wellknown_params"));
        $this->assertSame("{}", $this->store->get("oidc_authorize_params"));
    }

    /**
     * @return void
     */
    public function testSaveStoresTheForceHttpsOption(): void
    {
        $this->makeGui(["oidc_force_https" => "1"])->save();
        $this->assertSame("1", $this->store->get("oidc_force_https"));

        $this->makeGui([])->save();
        $this->assertSame("0", $this->store->get("oidc_force_https"));
    }

    /**
     * @return void
     */
    public function testARefusedLineBlocksTheWholeSaveAndNamesItsLine(): void
    {
        $gui = $this->makeGui([
            "oidc_wellknown_params" => "ui_locales=it",
            "oidc_authorize_params" => "authLogin=aad\n\nredirect_uri=https://evil.example",
        ]);

        $gui->save();

        $this->assertNull($this->store->get("oidc_wellknown_params"));
        $this->assertNull($this->store->get("oidc_authorize_params"));
        $this->assertSame(["oidc_authorize_params" => "err_awp_refused:3"], $this->alerts);
        $this->assertSame([], $this->messages);
    }

    /**
     * @return void
     */
    public function testAnInvalidAuthorizationLineBlocksTheValidDiscoveryList(): void
    {
        $this->makeGui([
            "oidc_wellknown_params" => "ui_locales=it",
            "oidc_authorize_params" => "no equals sign",
        ])->save();

        $this->assertNull($this->store->get("oidc_wellknown_params"));
        $this->assertSame(["oidc_authorize_params" => "err_wkp_format:1"], $this->alerts);
    }

    /**
     * @return void
     */
    public function testAnInvalidDiscoveryLineBlocksTheValidAuthorizationList(): void
    {
        $this->makeGui([
            "oidc_wellknown_params" => "a=1\nbad line",
            "oidc_authorize_params" => "authLogin=aad",
        ])->save();

        $this->assertNull($this->store->get("oidc_authorize_params"));
        $this->assertSame(["oidc_wellknown_params" => "err_wkp_format:2"], $this->alerts);
    }

    /**
     * @param array<string, string> $input form values by post variable
     * @return \ilModernAuthConfigGUI
     */
    private function makeGui(array $input): \ilModernAuthConfigGUI
    {
        $plugin = $this->createStub(\ilModernAuthPlugin::class);
        $plugin->method("getSettings")->willReturn($this->makeSettings([]));
        $plugin->method("txt")->willReturnCallback(static fn (string $key): string => $key . ":%s");
        $this->setPluginInstance($plugin);
        $this->store = $plugin->getSettings();

        $user = $this->createStub(\ilObjUser::class);
        $user->method("getLogin")->willReturn("root");
        $user->method("getId")->willReturn(6);
        $this->setService("ilUser", $user);

        $request = $this->createStub(ServerRequestInterface::class);
        $request->method("getQueryParams")->willReturn(
            [\ilCtrlInterface::PARAM_CSRF_TOKEN => (new \ilCtrlTokenRepository())->getToken()->getToken()]
        );
        $request->method("getMethod")->willReturn("POST");
        $http = $this->createStub(Services::class);
        $http->method("wrapper")->willReturn(new WrapperFactory($request));
        $http->method("request")->willReturn($request);
        $this->setService("http", $http);
        $this->setService("refinery", new Refinery(new \ILIAS\Data\Factory(), $this->makeLanguage()));

        $form = $this->createMock(\ilPropertyFormGUI::class);
        $form->method("checkInput")->willReturn(true);
        $form->method("getInput")->willReturnCallback(static fn (string $key): string => $input[$key] ?? "");
        $form->method("getItemByPostVar")->willReturnCallback(function (string $post_var): object {
            $item = $this->createMock(\ilTextAreaInputGUI::class);
            $item->method("setAlert")->willReturnCallback(function (string $text) use ($post_var): void {
                $this->alerts[$post_var] = $text;
            });

            return $item;
        });

        $tpl = $this->createStub(\ilGlobalTemplateInterface::class);
        $tpl->method("setOnScreenMessage")->willReturnCallback(function (string $type, string $text): void {
            $this->messages[] = [$type, $text];
        });

        return new class ($plugin, $tpl, $this->createStub(\ilCtrlInterface::class), $this->makeLanguage(), $form) extends \ilModernAuthConfigGUI {
            /** @var \ilPropertyFormGUI */
            private \ilPropertyFormGUI $test_form;

            /** Takes the services the constructor would fetch from the container. */
            public function __construct(
                \ilModernAuthPlugin $plugin,
                \ilGlobalTemplateInterface $tpl,
                \ilCtrlInterface $ctrl,
                \ilLanguage $lng,
                \ilPropertyFormGUI $form
            ) {
                global $DIC;

                $this->plugin = $plugin;
                $this->settings = $plugin->getSettings();
                $this->oidc_settings = new \ilModernAuthOidcSettings($this->settings);
                $this->tpl = $tpl;
                $this->ctrl = $ctrl;
                $this->lng = $lng;
                $this->logger = $DIC->logger()->root();
                $this->test_form = $form;
            }

            /** Returns the prepared form instead of building the real one. */
            public function initConfigForm(): \ilPropertyFormGUI
            {
                return $this->test_form;
            }
        };
    }
}
