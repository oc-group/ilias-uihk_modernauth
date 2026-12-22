<?php

/**
 * This file is part of ModernAuth Plugin for ILIAS,
 * developed by OC Open Consulting to bring modern authentication to ILIAS:
 * OAuth2 (XOAUTH2) mail transport and OpenID Connect login with ECDSA tokens.
 *
 * @author Dienifer Mendonca <dienifer@oc-group.eu>
 * @author Vincenzo Padula <vincenzo@oc-group.eu>
 * @copyright 2026 OC Open Consulting SB Srl
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

declare(strict_types=1);

/**
 * Core builds this class unconditionally by name, with no
 * class_exists() guard, so it must exist. The mail transport is installed
 * in ilModernAuthPlugin::init(). Here the link of the core OpenID Connect
 * login element is pointed at the plugin while that login is enabled, and
 * the redirect URI is announced on the core OpenID Connect screen.
 */
class ilModernAuthUIHookGUI extends ilUIHookPluginGUI
{
    /** @var string */
    private const LOGIN_ELEMENT_TEMPLATE = "components/ILIAS/OpenIdConnect/tpl.login_element.html";

    /** @var string */
    private const FORM_TEMPLATE = "components/ILIAS/Form/tpl.form.html";

    /** @var string */
    private const CORE_SETTINGS_CMD_CLASS = "ilopenidconnectsettingsgui";

    /** @var bool */
    private static bool $banner_added = false;

    /**
     * Runs for every template of every request, so each branch returns
     * on a template id before any setting is read, and nothing may throw.
     *
     * @param string $a_comp
     * @param string $a_part
     * @param array<mixed> $a_par
     * @return array<string, string>
     */
    public function getHTML(string $a_comp, string $a_part, array $a_par = []): array
    {
        if ($a_part !== "template_get") {
            return parent::getHTML($a_comp, $a_part, $a_par);
        }

        $template_id = $a_par["tpl_id"] ?? "";
        $html = (string) ($a_par["html"] ?? "");
        $result = null;

        try {
            if ($template_id === self::LOGIN_ELEMENT_TEMPLATE) {
                $result = $this->redirectLoginElement($html);
            } elseif ($template_id === self::FORM_TEMPLATE) {
                $result = $this->announceRedirectUri();
            }
        } catch (\Throwable $e) {
            ilLoggerFactory::getRootLogger()->warning("ModernAuth: hook skipped - " . $e->getMessage());
        }

        return $result ?? parent::getHTML($a_comp, $a_part, $a_par);
    }

    /**
     * Points the link of the core login element at the plugin endpoint,
     * keeping the target query of the original link.
     *
     * @param string $html compiled login element
     * @return array<string, string>|null null leaves the element unchanged
     */
    private function redirectLoginElement(string $html): ?array
    {
        $settings = new ilModernAuthOidcSettings(ilModernAuthPlugin::getInstance()->getSettings());
        if (!$settings->isEnabled()) {
            return null;
        }

        $replaced = ilModernAuthLoginLinkRewriter::rewrite($html, ilModernAuthOidcSettings::getEndpointPath());

        if ($replaced === null) {
            ilLoggerFactory::getRootLogger()->warning("ModernAuth OIDC: no core login link found to redirect");

            return null;
        }

        return ["mode" => self::REPLACE, "html" => $replaced];
    }

    /**
     * Prepends an info message with the redirect URI to the form of the
     * core OpenID Connect settings screen, the one place an administrator
     * looks when registering the client at the identity provider.
     *
     * @return array<string, string>|null null when this is another form
     */
    private function announceRedirectUri(): ?array
    {
        global $DIC;

        if (self::$banner_added || $DIC->ctrl()->getCmdClass() !== self::CORE_SETTINGS_CMD_CLASS) {
            return null;
        }
        if (!in_array($DIC->ctrl()->getCmd(), ["", "settings", "saveSettings"], true)) {
            return null;
        }

        $plugin = ilModernAuthPlugin::getInstance();
        if (!(new ilModernAuthOidcSettings($plugin->getSettings()))->isEnabled()) {
            return null;
        }

        self::$banner_added = true;
        $raw_uri = ilModernAuthOidcSettings::getEndpointUrl();
        $uri = self::escape($raw_uri);
        $box = $DIC->ui()->factory()->messageBox()->info(
            sprintf($plugin->txt("info_oidc_redirect_uri"), $uri)
        );

        $html = $DIC->ui()->renderer()->render($box);

        return ["mode" => self::PREPEND, "html" => $html . $this->explainHttpRedirectUri($raw_uri)];
    }

    /**
     * A compact note under the banner when the redirect URI is plain http:
     * the verdict of the diagnosis and where to look further. Empty for an
     * https address, and when the facts cannot be read.
     *
     * @param string $uri the redirect URI as shown in the banner
     * @return string
     */
    private function explainHttpRedirectUri(string $uri): string
    {
        global $DIC;

        if (!ilModernAuthHttpsDiagnosis::isInsecureUri($uri)) {
            return "";
        }

        try {
            $plugin = ilModernAuthPlugin::getInstance();
            $verdict = ilModernAuthHttpsDiagnosis::fromEnvironment($uri, false)->getVerdict();
            $box = $DIC->ui()->factory()->messageBox()->info(
                self::escape($plugin->txt($verdict["key"])) . " "
                . self::escape($plugin->txt("info_oidc_redirect_http"))
            );

            return $DIC->ui()->renderer()->render($box);
        } catch (\Throwable $e) {
            return "";
        }
    }

    /**
     * @param string $value
     * @return string
     */
    private static function escape(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8");
    }
}
