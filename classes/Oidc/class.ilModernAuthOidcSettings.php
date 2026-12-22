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
 * Plugin-side settings of the OpenID Connect login: the switch, the extra
 * discovery and authorization parameters and the client id scope flag.
 * Provider, client and claim mapping stay in the core OpenID Connect
 * settings, which this class only ever reads.
 */
class ilModernAuthOidcSettings
{
    /** @var string */
    public const KEY_ENABLED = "oidc_enabled";

    /** @var string */
    public const ENDPOINT_FILE = "oidclogin.php";

    /** @var string accepted shape of a redirect target after login */
    public const TARGET_PATTERN = "/^[A-Za-z0-9_\\-]+\\z/";

    /** @var string JSON object of the extra discovery parameters */
    public const KEY_WELLKNOWN_PARAMS = "oidc_wellknown_params";

    /** @var string JSON object of the extra authorization parameters */
    public const KEY_AUTHORIZE_PARAMS = "oidc_authorize_params";

    /** @var string "1" once the parameters were imported from the core settings */
    public const KEY_WELLKNOWN_IMPORTED = "oidc_wellknown_imported";

    /** @var string */
    public const KEY_SCOPE_CLIENT_ID = "oidc_scope_client_id";

    /** @var string "1" when the redirect URI is sent with the https scheme whatever ILIAS detected */
    public const KEY_FORCE_HTTPS = "oidc_force_https";

    /** @var string settings module an external plugin stored the parameters in */
    public const CORE_MODULE = "oidc";

    /** @var string */
    public const CORE_KEY_WELLKNOWN_PARAMS = "wellknown_params";

    /** @var ilSetting */
    private ilSetting $settings;

    /** @var ilSetting|null the core store, created when an import needs it */
    private ?ilSetting $core_settings;

    /**
     * @param ilSetting $settings the plugin settings store
     * @param ilSetting|null $core_settings core store, read for the import
     * @return void
     */
    public function __construct(ilSetting $settings, ?ilSetting $core_settings = null)
    {
        $this->settings = $settings;
        $this->core_settings = $core_settings;
    }

    /**
     * @return bool
     */
    public function isEnabled(): bool
    {
        return $this->settings->get(self::KEY_ENABLED, "0") === "1";
    }

    /**
     * @param bool $enabled
     * @return void
     */
    public function setEnabled(bool $enabled): void
    {
        $this->settings->set(self::KEY_ENABLED, $enabled ? "1" : "0");
    }

    /**
     * @return bool
     */
    public function isForceHttps(): bool
    {
        return $this->settings->get(self::KEY_FORCE_HTTPS, "0") === "1";
    }

    /**
     * @param bool $enabled
     * @return void
     */
    public function setForceHttps(bool $enabled): void
    {
        $this->settings->set(self::KEY_FORCE_HTTPS, $enabled ? "1" : "0");
    }

    /**
     * The extra parameters of the discovery request. Imports the ones
     * kept in the core settings first, when that has not happened yet.
     *
     * @return array<string, string>
     */
    public function getWellKnownParams(): array
    {
        $this->importCoreParamsOnce();

        return ilModernAuthWellKnownParams::fromJson(
            $this->settings->get(self::KEY_WELLKNOWN_PARAMS)
        ) ?? [];
    }

    /**
     * Stores the parameters, also when there are none: an empty set that
     * was saved on purpose must not be filled again by the import.
     *
     * @param array<string, string> $params
     * @return void
     */
    public function setWellKnownParams(array $params): void
    {
        $this->settings->set(self::KEY_WELLKNOWN_PARAMS, ilModernAuthWellKnownParams::toJson($params));
    }

    /**
     * The extra parameters of the authorization request. A stored set that
     * is no longer valid for this list (a refused protocol name) is dropped
     * as a whole, so none of it can reach the request.
     *
     * @return array<string, string>
     */
    public function getAuthorizeParams(): array
    {
        return ilModernAuthWellKnownParams::fromJson(
            $this->settings->get(self::KEY_AUTHORIZE_PARAMS),
            true
        ) ?? [];
    }

    /**
     * @param array<string, string> $params
     * @return void
     */
    public function setAuthorizeParams(array $params): void
    {
        $this->settings->set(self::KEY_AUTHORIZE_PARAMS, ilModernAuthWellKnownParams::toJson($params));
    }

    /**
     * One time import of the parameters an Azure AD B2C helper plugin
     * keeps in the core settings (module "oidc", key "wellknown_params").
     * Runs only while no parameters were ever stored here and no import
     * was recorded, and only for a complete, valid set. The core key is
     * never changed: the other plugin may still be installed.
     *
     * @return bool true when parameters were imported by this call
     */
    public function importCoreParamsOnce(): bool
    {
        if (
            $this->settings->get(self::KEY_WELLKNOWN_IMPORTED) === "1"
            || $this->settings->get(self::KEY_WELLKNOWN_PARAMS) !== null
        ) {
            return false;
        }

        if ($this->core_settings === null) {
            $this->core_settings = new ilSetting(self::CORE_MODULE);
        }
        $params = ilModernAuthWellKnownParams::fromJson(
            $this->core_settings->get(self::CORE_KEY_WELLKNOWN_PARAMS)
        );
        if ($params === null || $params === []) {
            return false;
        }

        $this->setWellKnownParams($params);
        $this->settings->set(self::KEY_WELLKNOWN_IMPORTED, "1");

        return true;
    }

    /**
     * @return bool
     */
    public function isClientIdScope(): bool
    {
        return $this->settings->get(self::KEY_SCOPE_CLIENT_ID, "0") === "1";
    }

    /**
     * @param bool $enabled
     * @return void
     */
    public function setClientIdScope(bool $enabled): void
    {
        $this->settings->set(self::KEY_SCOPE_CLIENT_ID, $enabled ? "1" : "0");
    }

    /**
     * Scopes to hand to the client. The client library appends "openid"
     * to the scopes it is given, so that one is dropped here instead of
     * going out twice; the client id is added only on request and only
     * once.
     *
     * @param list<string> $scopes the core scopes
     * @param string $client_id
     * @param bool $add_client_id
     * @return list<string>
     */
    public static function buildScopes(array $scopes, string $client_id, bool $add_client_id): array
    {
        if ($add_client_id && trim($client_id) !== "") {
            $scopes[] = $client_id;
        }

        $result = [];
        foreach ($scopes as $scope) {
            $scope = trim($scope);
            if ($scope !== "" && $scope !== "openid" && !in_array($scope, $result, true)) {
                $result[] = $scope;
            }
        }

        return $result;
    }

    /**
     * Proxy of the ILIAS HTTP settings in the "host:port" form the
     * client and curl take.
     *
     * @return string empty when no proxy is active
     */
    public static function getHttpProxy(): string
    {
        $proxy = ilProxySettings::_getInstance();
        if (!$proxy->isActive()) {
            return "";
        }

        return $proxy->getHost() . ($proxy->getPort() ? ":" . $proxy->getPort() : "");
    }

    /**
     * Callback URL to register at the identity provider.
     *
     * @return string
     */
    public static function getEndpointUrl(): string
    {
        $plugin = ilModernAuthPlugin::getInstance();
        $force = (new self($plugin->getSettings()))->isForceHttps();

        return self::buildEndpointUrl(ILIAS_HTTP_PATH, $plugin->getRelativeDirectory(), $force);
    }

    /**
     * The callback URL for a base address. Forcing https replaces only a
     * leading http:// scheme; an address that is already https stays as it is.
     *
     * @param string $http_path ILIAS base address
     * @param string $directory plugin directory relative to the ILIAS root
     * @param bool $force_https
     * @return string
     */
    public static function buildEndpointUrl(string $http_path, string $directory, bool $force_https): string
    {
        if ($force_https) {
            $http_path = preg_replace("~^http://~i", "https://", $http_path) ?? $http_path;
        }

        return $http_path . "/" . $directory . "/" . self::ENDPOINT_FILE;
    }

    /**
     * Entry point address relative to the ILIAS root, for links on the
     * login page.
     *
     * @return string
     */
    public static function getEndpointPath(): string
    {
        $directory = ilModernAuthPlugin::getInstance()->getRelativeDirectory();

        return "./" . $directory . "/" . self::ENDPOINT_FILE;
    }

    /**
     * @return bool
     */
    public static function isCoreActive(): bool
    {
        return ilOpenIdConnectSettings::getInstance()->getActive();
    }
}
