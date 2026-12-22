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
 * Reads the configured OAuth2 mail provider from ilSetting and builds
 * the matching adapter. Null means "not configured yet" (plugin stays
 * inert); throws when a provider id is set but misconfigured.
 */
class ilModernAuthProviderFactory
{
    /** @var string */
    public const PROVIDER_MICROSOFT = "microsoft";

    /** @var ilSetting */
    private ilSetting $settings;

    /**
     * @param ilSetting|null $settings injected for testing; defaults to
     *        the plugin's own module
     * @return void
     */
    public function __construct(?ilSetting $settings = null)
    {
        $this->settings = $settings ?? new ilSetting("plugin_" . ilModernAuthPlugin::PLUGIN_ID);
    }

    /**
     * @throws ilModernAuthProviderException if a provider id is set but
     *         misconfigured or unrecognized
     * @return ilModernAuthProvider|null null when no provider id is configured
     */
    public function getConfiguredProvider(): ?ilModernAuthProvider
    {
        $provider_id = trim($this->settings->get("provider", ""));

        if ($provider_id === "") {
            return null;
        }

        switch ($provider_id) {
            case self::PROVIDER_MICROSOFT:
                return $this->buildMicrosoftProvider();

            default:
                throw new ilModernAuthProviderException("Unrecognized ModernAuth provider id.");
        }
    }

    /**
     * @throws ilModernAuthProviderException if a required Microsoft setting
     *         is missing
     * @return ilModernAuthMicrosoftProvider
     */
    private function buildMicrosoftProvider(): ilModernAuthMicrosoftProvider
    {
        $tenant_id = trim($this->settings->get("ms_tenant_id", ""));
        $client_id = trim($this->settings->get("ms_client_id", ""));
        $client_secret = $this->decryptSecret($this->settings->get("ms_client_secret", ""));
        $sender_upn = trim($this->settings->get("ms_sender_upn", ""));

        if ($tenant_id === "" || $client_id === "" || $client_secret === "" || $sender_upn === "") {
            throw new ilModernAuthProviderException(
                "Microsoft ModernAuth provider is missing one or more required settings."
            );
        }

        return new ilModernAuthMicrosoftProvider($tenant_id, $client_id, $client_secret, $sender_upn);
    }

    /**
     * Decrypts a secret stored under the "v1:" convention; a value with
     * no prefix is legacy plaintext, returned as-is. See
     * ilModernAuthSecretCipher for the cipher itself.
     *
     * @param string $stored
     * @throws ilModernAuthProviderException if the encryption key or the
     *         stored value is unreadable
     * @return string
     */
    private function decryptSecret(string $stored): string
    {
        global $DIC;

        return ilModernAuthSecretCipher::decrypt($stored, $DIC->filesystem()->storage());
    }
}
