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

use ILIAS\UI\Component\MessageBox\Factory as MessageBoxFactory;
use ILIAS\UI\Component\MessageBox\MessageBox;
use ILIAS\UI\Factory as UiFactory;
use ILIAS\UI\Renderer;
use PHPUnit\Framework\Attributes\DataProvider;

require_once __DIR__ . "/PluginTestCase.php";

/**
 * The login link rewrite, the redirect URI banner and the guarantees the
 * hook gives for every other template: it keeps the output and never throws.
 */
class UIHookGUITest extends PluginTestCase
{
    /** @var string */
    private const LOGIN_TEMPLATE = "components/ILIAS/OpenIdConnect/tpl.login_element.html";

    /** @var string */
    private const FORM_TEMPLATE = "components/ILIAS/Form/tpl.form.html";

    /** @var string */
    private const ENDPOINT = "./" . self::PLUGIN_DIRECTORY . "/oidclogin.php";

    /** @var string */
    private const TEXT_ELEMENT = '<h2>Sign in</h2><a href="./openidconnect.php" class="btn">Login with SSO</a>';

    /** @var string */
    private const IMAGE_ELEMENT = '<a href="./openidconnect.php" class="btn"><img alt="SSO" src="sso.png" /></a>';

    /** @var array<string, string> what a hook returns to leave the output alone */
    private const KEEP = ["mode" => "", "html" => ""];

    /** @var string|null the text the hook put into the message box, null if none was built */
    private ?string $banner_message = null;

    // ---- rewriteLoginLink() ----------------------------------------------------------------

    /**
     * @return void
     */
    public function testRewritesTheLinkOfTheTextElement(): void
    {
        $this->assertSame(
            '<h2>Sign in</h2><a href="' . self::ENDPOINT . '" class="btn">Login with SSO</a>',
            \ilModernAuthLoginLinkRewriter::rewrite(self::TEXT_ELEMENT, self::ENDPOINT)
        );
    }

    /**
     * @return void
     */
    public function testRewritesTheLinkOfTheImageElementAndKeepsTheImage(): void
    {
        $this->assertSame(
            '<a href="' . self::ENDPOINT . '" class="btn"><img alt="SSO" src="sso.png" /></a>',
            \ilModernAuthLoginLinkRewriter::rewrite(self::IMAGE_ELEMENT, self::ENDPOINT)
        );
    }

    /**
     * @return void
     */
    public function testKeepsTheTargetQueryOfTheCoreLink(): void
    {
        $html = '<a href="./openidconnect.php?target=crs_5" class="btn">SSO</a>';

        $this->assertSame(
            '<a href="' . self::ENDPOINT . '?target=crs_5" class="btn">SSO</a>',
            \ilModernAuthLoginLinkRewriter::rewrite($html, self::ENDPOINT)
        );
    }

    /**
     * @return void
     */
    public function testRewritesEveryCoreLinkOfTheMarkup(): void
    {
        $rewritten = \ilModernAuthLoginLinkRewriter::rewrite(
            self::TEXT_ELEMENT . self::IMAGE_ELEMENT,
            self::ENDPOINT
        );

        $this->assertSame(2, substr_count((string) $rewritten, 'href="' . self::ENDPOINT . '"'));
        $this->assertStringNotContainsString("openidconnect.php", (string) $rewritten);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function markupWithoutCoreLink(): array
    {
        return [
            "empty" => [""],
            "backup file" => ['<a href="./openidconnect.php.bak">SSO</a>'],
            "other host" => ['<a href="https://other.example/openidconnect.php">SSO</a>'],
            "absolute core url" => ['<a href="https://ilias.example/openidconnect.php">SSO</a>'],
            "word in plain text" => ["<p>Use openidconnect.php to sign in</p>"],
            "word in another attribute" => ['<a href="./login.php" title="./openidconnect.php">SSO</a>'],
            "other href" => ['<a href="./login.php?target=crs_5">Login</a>'],
            "other script" => ['<a href="./openidconnect_other.php">SSO</a>'],
        ];
    }

    /**
     * @param string $html
     * @return void
     */
    #[DataProvider("markupWithoutCoreLink")]
    public function testReturnsNullForMarkupWithoutACoreLink(string $html): void
    {
        $this->assertNull(\ilModernAuthLoginLinkRewriter::rewrite($html, self::ENDPOINT));
    }

    /**
     * @return void
     */
    public function testRewritesOnlyTheCoreLinkNextToLookalikes(): void
    {
        $html = '<a href="./openidconnect.php.bak">old</a>' . self::TEXT_ELEMENT
            . '<a href="https://other.example/openidconnect.php">other</a>';

        $this->assertSame(
            '<a href="./openidconnect.php.bak">old</a>'
            . '<h2>Sign in</h2><a href="' . self::ENDPOINT . '" class="btn">Login with SSO</a>'
            . '<a href="https://other.example/openidconnect.php">other</a>',
            \ilModernAuthLoginLinkRewriter::rewrite($html, self::ENDPOINT)
        );
    }

    /**
     * @return void
     */
    public function testEscapesTheEndpointPath(): void
    {
        $rewritten = (string) \ilModernAuthLoginLinkRewriter::rewrite(self::TEXT_ELEMENT, './a"b&c<d>/oidclogin.php');

        $this->assertStringContainsString('<a href="./a&quot;b&amp;c&lt;d&gt;/oidclogin.php" class="btn">', $rewritten);
        $this->assertStringNotContainsString('a"b', $rewritten);
    }

    // ---- getHTML(): what it keeps ----------------------------------------------------------

    /**
     * @return void
     */
    public function testKeepsEveryPartOtherThanTemplateGet(): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "1"]);

        $result = (new \ilModernAuthUIHookGUI())->getHTML(
            "components/ILIAS/UIComponent",
            "init_gui",
            ["tpl_id" => self::LOGIN_TEMPLATE, "html" => self::TEXT_ELEMENT]
        );

        $this->assertSame(self::KEEP, $result);
    }

    /**
     * @return void
     */
    public function testKeepsOtherTemplatesWithoutReadingAnySetting(): void
    {
        // No plugin installed: an attempt to read a setting would throw and be logged.
        $result = $this->templateGet("components/ILIAS/Other/tpl.other.html", self::TEXT_ELEMENT);

        $this->assertSame(self::KEEP, $result);
        $this->assertFalse($this->log->hasWarningRecords());
    }

    /**
     * @return void
     */
    public function testKeepsTheLoginElementWhileTheSwitchIsOff(): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "0"]);

        $this->assertSame(self::KEEP, $this->templateGet(self::LOGIN_TEMPLATE, self::TEXT_ELEMENT));
        $this->assertFalse($this->log->hasWarningRecords());
    }

    /**
     * @return void
     */
    public function testKeepsTheFormWhileTheSwitchIsOff(): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "0"]);
        $this->setCoreSettingsScreen("settings");

        $this->assertSame(self::KEEP, $this->templateGet(self::FORM_TEMPLATE));
    }

    /**
     * @return void
     */
    public function testKeepsTheLoginElementAndWarnsWhenItHoldsNoCoreLink(): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "1"]);

        $result = $this->templateGet(self::LOGIN_TEMPLATE, '<a href="./login.php">Login</a>');

        $this->assertSame(self::KEEP, $result);
        $this->assertTrue($this->log->hasWarningThatContains("no core login link found"));
    }

    /**
     * @return void
     */
    public function testKeepsTheOutputAndWarnsWhenSomethingThrows(): void
    {
        $plugin = $this->createStub(\ilModernAuthPlugin::class);
        $plugin->method("getSettings")->willThrowException(new \RuntimeException("boom"));
        $this->setPluginInstance($plugin);

        $result = $this->templateGet(self::LOGIN_TEMPLATE, self::TEXT_ELEMENT);

        $this->assertSame(self::KEEP, $result);
        $this->assertTrue($this->log->hasWarningThatContains("hook skipped - boom"));
    }

    /**
     * @return void
     */
    public function testKeepsTheFormAndWarnsWhenTheControlServiceIsMissing(): void
    {
        // The form template is rendered on pages where nothing may be assumed about the container.
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "1"]);

        $result = $this->templateGet(self::FORM_TEMPLATE);

        $this->assertSame(self::KEEP, $result);
        $this->assertTrue($this->log->hasWarningThatContains("hook skipped"));
    }

    // ---- getHTML(): the rewrite ------------------------------------------------------------

    /**
     * @return void
     */
    public function testReplacesTheLoginElementWhileTheSwitchIsOn(): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "1"]);

        $result = $this->templateGet(self::LOGIN_TEMPLATE, self::TEXT_ELEMENT);

        $this->assertSame("r", $result["mode"]);
        $this->assertSame(
            '<h2>Sign in</h2><a href="' . self::ENDPOINT . '" class="btn">Login with SSO</a>',
            $result["html"]
        );
    }

    // ---- getHTML(): the banner -------------------------------------------------------------

    /**
     * @return array<string, array{string}>
     */
    public static function bannerCommands(): array
    {
        return ["empty" => [""], "settings" => ["settings"], "saveSettings" => ["saveSettings"]];
    }

    /**
     * @param string $cmd
     * @return void
     */
    #[DataProvider("bannerCommands")]
    public function testPrependsTheRedirectUriOnTheCoreSettingsScreen(string $cmd): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "1"]);
        $this->setCoreSettingsScreen($cmd);

        $result = $this->templateGet(self::FORM_TEMPLATE);

        $this->assertSame(["mode" => "p", "html" => "<rendered box>"], $result);
        $this->assertSame(
            "txt:info_oidc_redirect_uri " . ILIAS_HTTP_PATH . "/" . self::PLUGIN_DIRECTORY
            . "/oidclogin.php",
            $this->banner_message
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function otherScreens(): array
    {
        return [
            "other gui" => ["ilobjusergui", "settings"],
            "no gui" => ["", ""],
            "other command of the core gui" => ["ilopenidconnectsettingsgui", "saveScopes"],
            "right command, no gui" => ["", "settings"],
        ];
    }

    /**
     * @param string $cmd_class
     * @param string $cmd
     * @return void
     */
    #[DataProvider("otherScreens")]
    public function testNoBannerOnAnyOtherScreen(string $cmd_class, string $cmd): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "1"]);
        $this->setCoreSettingsScreen($cmd, $cmd_class);

        $this->assertSame(self::KEEP, $this->templateGet(self::FORM_TEMPLATE));
        $this->assertNull($this->banner_message);
    }

    /**
     * @return void
     */
    public function testTheBannerAppearsOnlyOncePerRequest(): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "1"]);
        $this->setCoreSettingsScreen("settings");

        $first = $this->templateGet(self::FORM_TEMPLATE);
        $second = $this->templateGet(self::FORM_TEMPLATE);

        $this->assertSame("p", $first["mode"]);
        $this->assertSame(self::KEEP, $second);
    }

    /**
     * @return void
     */
    public function testNoBannerWhileTheSwitchIsOffAndNoneIsHeldBackForLater(): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "0"]);
        $this->setCoreSettingsScreen("settings");

        $this->assertSame(self::KEEP, $this->templateGet(self::FORM_TEMPLATE));

        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "1"]);

        $this->assertSame("p", $this->templateGet(self::FORM_TEMPLATE)["mode"]);
    }

    /**
     * @return void
     */
    public function testTheRedirectUriInTheBannerIsEscaped(): void
    {
        $this->installPlugin([\ilModernAuthOidcSettings::KEY_ENABLED => "1"], true, 'Custom"<b>&dir');
        $this->setCoreSettingsScreen("settings");

        $this->templateGet(self::FORM_TEMPLATE);

        $this->assertStringContainsString(
            "Custom&quot;&lt;b&gt;&amp;dir/oidclogin.php",
            (string) $this->banner_message
        );
        $this->assertStringNotContainsString("<b>", (string) $this->banner_message);
    }

    // ---- helpers ---------------------------------------------------------------------------

    /**
     * @param string $template
     * @param string $html
     * @return array<string, string>
     */
    private function templateGet(string $template, string $html = ""): array
    {
        return (new \ilModernAuthUIHookGUI())->getHTML(
            "components/ILIAS/UIComponent",
            "template_get",
            ["tpl_id" => $template, "html" => $html]
        );
    }

    /**
     * Makes the container answer as it does while the core OpenID Connect
     * settings screen is built, and records the message box text.
     *
     * @param string $cmd
     * @param string $cmd_class
     * @return void
     */
    private function setCoreSettingsScreen(string $cmd, string $cmd_class = "ilopenidconnectsettingsgui"): void
    {
        $ctrl = $this->createStub(\ilCtrlInterface::class);
        $ctrl->method("getCmdClass")->willReturn($cmd_class);
        $ctrl->method("getCmd")->willReturn($cmd);
        $this->setService("ilCtrl", $ctrl);

        $this->banner_message = null;
        $box = $this->createStub(MessageBox::class);
        $boxes = $this->createStub(MessageBoxFactory::class);
        $boxes->method("info")->willReturnCallback(function (string $message) use ($box): MessageBox {
            $this->banner_message = $message;

            return $box;
        });
        $factory = $this->createStub(UiFactory::class);
        $factory->method("messageBox")->willReturn($boxes);
        $renderer = $this->createStub(Renderer::class);
        $renderer->method("render")->willReturn("<rendered box>");

        $this->setService("ui.factory", $factory);
        $this->setService("ui.renderer", $renderer);
    }
}
