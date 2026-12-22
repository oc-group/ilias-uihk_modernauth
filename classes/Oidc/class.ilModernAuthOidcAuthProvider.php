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
 * Login with the core OpenID Connect settings and user synchronisation,
 * using the ECDSA capable client. Accounts keep the "oidc" auth mode.
 * Global logout is handled by the core listener, which reads the ID token
 * stored in the same session key.
 */
class ilModernAuthOidcAuthProvider extends ilAuthProvider
{
    /** @var string */
    private const SESSION_ID_TOKEN = "oidc_auth_idtoken";

    /** @var string */
    private const ERR_AUTH_FAILED = "auth_oidc_failed";

    /** @var string */
    private const ERR_WRONG_LOGIN = "err_wrong_login";

    /** @var ilOpenIdConnectSettings */
    private ilOpenIdConnectSettings $settings;

    /** @var ilLanguage */
    private ilLanguage $lng;

    /**
     * @param ilAuthCredentials $credentials
     * @return void
     */
    public function __construct(ilAuthCredentials $credentials)
    {
        global $DIC;

        parent::__construct($credentials);

        $this->settings = ilOpenIdConnectSettings::getInstance();
        $this->lng = $DIC->language();
        $this->lng->loadLanguageModule("auth");
    }

    /**
     * @param ilAuthStatus $status
     * @return bool
     */
    public function doAuthentication(ilAuthStatus $status): bool
    {
        try {
            $oidc = $this->initClient();
            $oidc->authenticate();

            $this->handleUpdate($status, $oidc->getVerifiedClaims());

            if (
                $status->getStatus() === ilAuthStatus::STATUS_AUTHENTICATED
                && $this->settings->getLogoutScope() === ilOpenIdConnectSettings::LOGOUT_SCOPE_GLOBAL
            ) {
                ilSession::set(self::SESSION_ID_TOKEN, $oidc->getIdToken());
            }

            return $status->getStatus() === ilAuthStatus::STATUS_AUTHENTICATED;
        } catch (\Throwable $e) {
            $this->getLogger()->warning("ModernAuth OIDC login failed: " . $e->getMessage());
            $status->setStatus(ilAuthStatus::STATUS_AUTHENTICATION_FAILED);
            $status->setTranslatedReason($this->lng->txt(self::ERR_AUTH_FAILED));

            return false;
        }
    }

    /**
     * Same steps as the core ilAuthProviderOpenIdConnect::handleUpdate().
     *
     * @param ilAuthStatus $status
     * @param mixed $user_info verified ID token claims
     * @return void
     */
    private function handleUpdate(ilAuthStatus $status, mixed $user_info): void
    {
        if (!$user_info instanceof \stdClass) {
            $this->getLogger()->error("ModernAuth OIDC: received invalid user credentials");
            $status->setStatus(ilAuthStatus::STATUS_AUTHENTICATION_FAILED);
            $status->setReason(self::ERR_WRONG_LOGIN);
            return;
        }

        $uid_field = $this->settings->getUidField();
        $ext_account = $user_info->{$uid_field} ?? "";

        if (!is_string($ext_account) || $ext_account === "") {
            $this->getLogger()->error("ModernAuth OIDC: no usable external account in the claims");
            $status->setStatus(ilAuthStatus::STATUS_AUTHENTICATION_FAILED);
            $status->setReason(self::ERR_WRONG_LOGIN);
            return;
        }

        $int_account = $this->findAccount($ext_account);

        try {
            $sync = $this->createUserSync($user_info);
            $sync->setExternalAccount($ext_account);
            $sync->setInternalAccount((string) $int_account);
            $sync->updateUser();

            ilSession::set("used_external_auth_mode", ilAuthUtils::AUTH_OPENID_CONNECT);
            $status->setAuthenticatedUserId($sync->getUserId());
            $status->setStatus(ilAuthStatus::STATUS_AUTHENTICATED);
        } catch (ilOpenIdConnectSyncForbiddenException $e) {
            $status->setStatus(ilAuthStatus::STATUS_AUTHENTICATION_FAILED);
            $status->setReason(self::ERR_WRONG_LOGIN);
        }
    }

    /**
     * @return ilModernAuthEcdsaOidcClient
     */
    private function initClient(): ilModernAuthEcdsaOidcClient
    {
        $oidc = $this->createClient(
            $this->settings->getProvider(),
            $this->settings->getClientId(),
            $this->settings->getSecret()
        );
        $oidc->setCodeChallengeMethod("S256");
        $oidc->setRedirectURL(ilModernAuthOidcSettings::getEndpointUrl());

        $proxy = ilModernAuthOidcSettings::getHttpProxy();
        if ($proxy !== "") {
            $oidc->setHttpProxy($proxy);
        }

        $plugin_settings = $this->createPluginSettings();

        // Runtime only, on this client: the core settings are never changed.
        $oidc->addScope(ilModernAuthOidcSettings::buildScopes(
            $this->settings->getAllScopes(),
            $this->settings->getClientId(),
            $plugin_settings->isClientIdScope()
        ));

        // The discovery bucket: never forwarded to addAuthParam(), and the
        // authorization list below never reaches it.
        $well_known_params = $plugin_settings->getWellKnownParams();
        if ($well_known_params !== []) {
            $oidc->setWellKnownConfigParameters($well_known_params);
        }

        if ($this->settings->getLoginPromptType() === ilOpenIdConnectSettings::LOGIN_ENFORCE) {
            $oidc->addAuthParam(["prompt" => "login"]);
        }

        // After the core prompt: array_merge() lets the later call win, so a
        // "prompt" of this list overrides it.
        $authorize_params = $plugin_settings->getAuthorizeParams();
        if ($authorize_params !== []) {
            $oidc->addAuthParam($authorize_params);
        }

        return $oidc;
    }

    /**
     * @return ilModernAuthOidcSettings
     */
    protected function createPluginSettings(): ilModernAuthOidcSettings
    {
        return new ilModernAuthOidcSettings(ilModernAuthPlugin::getInstance()->getSettings());
    }

    /**
     * @param string $provider provider URL
     * @param string $client_id
     * @param string $secret
     * @return ilModernAuthEcdsaOidcClient
     */
    protected function createClient(string $provider, string $client_id, string $secret): ilModernAuthEcdsaOidcClient
    {
        return new ilModernAuthEcdsaOidcClient($provider, $client_id, $secret);
    }

    /**
     * @param string $external external account
     * @return string|null internal login, null when there is no such account
     */
    protected function findAccount(string $external): ?string
    {
        return ilObjUser::_checkExternalAuthAccount(ilOpenIdConnectUserSync::AUTH_MODE, $external);
    }

    /**
     * @param \stdClass $user_info verified ID token claims
     * @return ilOpenIdConnectUserSync
     */
    protected function createUserSync(\stdClass $user_info): ilOpenIdConnectUserSync
    {
        return new ilOpenIdConnectUserSync($this->settings, $user_info);
    }
}
