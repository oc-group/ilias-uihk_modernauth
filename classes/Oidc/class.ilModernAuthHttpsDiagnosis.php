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

/**
 * Explains why the redirect URI has the scheme it has: the facts ILIAS
 * decides it from, and a verdict. Holds no secret: only the address, the
 * detection result, two request values and the HTTPS entries of
 * ilias.ini.php. The facts are collected by fromEnvironment(); the verdict
 * is plain logic over them.
 */
class ilModernAuthHttpsDiagnosis
{
    /** @var string */
    public const LEVEL_OK = "ok";

    /** @var string */
    public const LEVEL_WARNING = "warning";

    /** @var string */
    public const LEVEL_INFO = "info";

    /** @var int longest request header value kept for display */
    private const MAX_VALUE_LENGTH = 64;

    /** @var string */
    private string $effective_uri;

    /** @var bool */
    private bool $detected;

    /** @var string|null */
    private ?string $server_https;

    /** @var string|null */
    private ?string $forwarded_proto;

    /** @var bool */
    private bool $detect_enabled;

    /** @var string */
    private string $header_name;

    /** @var string */
    private string $header_value;

    /** @var string|null */
    private ?string $http_path;

    /** @var bool */
    private bool $forced;

    /**
     * @param string $effective_uri the redirect URI as it is used
     * @param bool $detected whether ILIAS detected HTTPS for this request
     * @param string|null $server_https the HTTPS server variable, null when unset
     * @param string|null $forwarded_proto the forwarded protocol header, null when absent
     * @param bool $detect_enabled auto_https_detect_enabled of ilias.ini.php
     * @param string $header_name auto_https_detect_header_name
     * @param string $header_value auto_https_detect_header_value
     * @param string|null $http_path http_path of ilias.ini.php, null when not readable
     * @param bool $forced whether the plugin forces https
     */
    public function __construct(
        string $effective_uri,
        bool $detected,
        ?string $server_https,
        ?string $forwarded_proto,
        bool $detect_enabled,
        string $header_name,
        string $header_value,
        ?string $http_path,
        bool $forced
    ) {
        $this->effective_uri = $effective_uri;
        $this->detected = $detected;
        $this->server_https = $server_https;
        $this->forwarded_proto = $forwarded_proto;
        $this->detect_enabled = $detect_enabled;
        $this->header_name = $header_name;
        $this->header_value = $header_value;
        $this->http_path = $http_path;
        $this->forced = $forced;
    }

    /**
     * Collects the facts of the running request.
     *
     * @param string $effective_uri the redirect URI as it is used
     * @param bool $forced whether the plugin forces https
     * @return self
     */
    public static function fromEnvironment(string $effective_uri, bool $forced): self
    {
        global $DIC;

        $ini = $DIC->iliasIni();
        $read = static function (string $group, string $name) use ($ini): string {
            return trim($ini->readVariable($group, $name));
        };
        $http_path = $read("server", "http_path");

        return new self(
            $effective_uri,
            (bool) $DIC["https"]->isDetected(),
            self::readServerValue("HTTPS"),
            self::readServerValue("HTTP_X_FORWARDED_PROTO"),
            (bool) $read("https", "auto_https_detect_enabled"),
            $read("https", "auto_https_detect_header_name"),
            $read("https", "auto_https_detect_header_value"),
            $http_path === "" ? null : $http_path,
            $forced
        );
    }

    /**
     * Whether an address is plain http, which is what a provider behind
     * https rejects.
     *
     * @param string $uri
     * @return bool
     */
    public static function isInsecureUri(string $uri): bool
    {
        return stripos($uri, "http://") === 0;
    }

    /**
     * The ilias.ini.php entries that make ILIAS detect a TLS terminating
     * proxy.
     *
     * @return string
     */
    public static function getIniSnippet(): string
    {
        return "[https]\n"
            . "auto_https_detect_enabled = \"1\"\n"
            . "auto_https_detect_header_name = \"X-Forwarded-Proto\"\n"
            . "auto_https_detect_header_value = \"https\"";
    }

    /**
     * Level and language key of the verdict. A forced scheme is always
     * information, because the proper fix stays the ini file.
     *
     * @return array{level: string, key: string}
     */
    public function getVerdict(): array
    {
        if ($this->forced) {
            return [
                "level" => self::LEVEL_INFO,
                "key" => $this->detected ? "https_verdict_forced_detected" : "https_verdict_forced",
            ];
        }
        if ($this->detected) {
            return ["level" => self::LEVEL_OK, "key" => "https_verdict_ok"];
        }
        if ($this->forwarded_proto !== null && strcasecmp($this->forwarded_proto, "https") === 0) {
            return ["level" => self::LEVEL_WARNING, "key" => "https_verdict_header_ignored"];
        }
        if ($this->http_path !== null && stripos($this->http_path, "https://") === 0) {
            return ["level" => self::LEVEL_WARNING, "key" => "https_verdict_http_path"];
        }

        return ["level" => self::LEVEL_WARNING, "key" => "https_verdict_warning"];
    }

    /**
     * The facts, in display order. A value is a string, a bool (shown as
     * yes or no) or null (shown as not set).
     *
     * @return list<array{key: string, value: string|bool|null}>
     */
    public function getFacts(): array
    {
        return [
            ["key" => "https_fact_redirect_uri", "value" => $this->effective_uri],
            ["key" => "https_fact_forced", "value" => $this->forced],
            ["key" => "https_fact_detected", "value" => $this->detected],
            ["key" => "https_fact_server_https", "value" => $this->server_https],
            ["key" => "https_fact_forwarded_proto", "value" => $this->forwarded_proto],
            ["key" => "https_fact_ini_enabled", "value" => $this->detect_enabled],
            ["key" => "https_fact_ini_header_name", "value" => self::emptyToNull($this->header_name)],
            ["key" => "https_fact_ini_header_value", "value" => self::emptyToNull($this->header_value)],
            ["key" => "https_fact_http_path", "value" => $this->http_path],
        ];
    }

    /**
     * @param string $name key of $_SERVER
     * @return string|null null when unset or not a string; control
     *     characters dropped and the length capped
     */
    private static function readServerValue(string $name): ?string
    {
        global $DIC;

        $value = $DIC->http()->request()->getServerParams()[$name] ?? null;
        if (!is_string($value)) {
            return null;
        }

        return substr((string) preg_replace("/[\\x00-\\x1F\\x7F]/", "", $value), 0, self::MAX_VALUE_LENGTH);
    }

    /**
     * @param string $value
     * @return string|null
     */
    private static function emptyToNull(string $value): ?string
    {
        return $value === "" ? null : $value;
    }
}
