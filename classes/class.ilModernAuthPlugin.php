<?php

/**
 * This file is part of ModernAuth Plugin for ILIAS,
 * developed by OC Open Consulting to bring modern authentication to ILIAS:
 * OAuth2 (XOAUTH2) mail transport and OpenID Connect login with ECDSA tokens.
 *
 * @author Dienifer Mendonca <dienifer@oc-group.eu>
 * @copyright 2026 OC Open Consulting SB Srl
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

declare(strict_types=1);

/**
 * Plugin main class.
 * @see ilUserInterfaceHookPlugin for more standard methods.
 */
class ilModernAuthPlugin extends ilUserInterfaceHookPlugin
{
    /** @var string */
    public const PLUGIN_ID = "modauth";

    /** @var string */
    public const PLUGIN_NAME = "ModernAuth";

    /** @var self|null */
    protected static ?self $instance = null;

    /** @var ilSetting|null */
    protected ?ilSetting $settings = null;

    /**
     * Lazy-init singleton for this plugin's own key/value configuration
     * store. Module name is "plugin_" . PLUGIN_ID, never a free-form
     * string.
     *
     * @return ilSetting
     */
    public function getSettings(): ilSetting
    {
        if ($this->settings === null) {
            $this->settings = new ilSetting("plugin_" . self::PLUGIN_ID);
        }
        return $this->settings;
    }

    /**
     * Initialize plugin.
     * @return void
     */
    protected function init(): void
    {
        global $DIC;

        if (self::$instance == null) {
            self::$instance = $this;
        }

        $this->installTransport($DIC);
    }

    /**
     * Installs the OAuth2 transport as ILIAS's default mail transport when
     * a provider is configured and ILIAS allows external e-mail
     * ("External E-Mails"); otherwise core's own transport choice applies.
     * Runs on every web request and cron run, so nothing
     * here may throw: a misconfigured provider is logged instead.
     *
     * @param \ILIAS\DI\Container $dic
     * @return void
     */
    private function installTransport(\ILIAS\DI\Container $dic): void
    {
        try {
            $providers = new ilModernAuthProviderFactory();

            if ($providers->getConfiguredProvider() === null) {
                return;
            }

            if (!$dic->settings()->get("mail_allow_external", "0")) {
                return;
            }

            ilMimeMail::setDefaultTransport(new ilModernAuthTransport(
                $dic->settings(),
                $dic->event(),
                $providers
            ));
        } catch (\Throwable $e) {
            ilLoggerFactory::getLogger("mail")->warning(
                "ModernAuth: transport not installed - {reason}",
                ["reason" => $e->getMessage()]
            );
        }
    }

    /**
     * This method prevent the plugin constructor to be called several times.
     * @return self
     */
    public static function getInstance(): self
    {
        global $DIC;

        if (self::$instance == null) {
            /** @var ilComponentFactory */
            $component_factory = $DIC['component.factory'];

            /** @var ilModernAuthPlugin $plugin */
            $plugin = $component_factory->getPlugin(self::PLUGIN_ID);
            self::$instance = $plugin;
        }

        return self::$instance;
    }

    /**
     * Must correspond to the plugin subdirectory.
     * @return string
     */
    public function getPluginName(): string
    {
        return self::PLUGIN_NAME;
    }

    /**
     * Called on uninstall. Clears all plugin_modauth settings via
     * deleteAll() and removes the private storage directory that holds the
     * encryption key file (<plugin_id>/encryption.sec).
     *
     * @return void
     */
    protected function afterUninstall(): void
    {
        global $DIC;

        $this->getSettings()->deleteAll();

        $storage = $DIC->filesystem()->storage();
        if ($storage->has(self::PLUGIN_ID)) {
            $storage->deleteDir(self::PLUGIN_ID);
        }
    }
}
