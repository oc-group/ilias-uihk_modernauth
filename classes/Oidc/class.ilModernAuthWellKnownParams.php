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
 * The extra query parameters of the provider requests: the discovery
 * request (.well-known/openid-configuration) and, as a second list, the
 * authorization request. Pure parsing, validation and formatting, kept
 * apart from storage and from the GUI so it can be tested without the
 * ILIAS container. The authorization list additionally refuses the
 * protocol parameters the client sets itself.
 *
 * An error is a language key of the plugin plus the arguments to
 * format it with; a warning is a language key only.
 *
 * @psalm-type Problem = array{key: string, args: list<string>}
 * @psalm-type Result = array{
 *     params: array<string, string>, errors: list<Problem>,
 *     warnings: list<string>
 * }
 */
class ilModernAuthWellKnownParams
{
    /** @var string accepted shape of a parameter name */
    public const KEY_PATTERN = "/^[A-Za-z0-9_.\\-]+\\z/";

    /** @var int */
    public const MAX_KEY_LENGTH = 64;

    /** @var int */
    public const MAX_VALUE_LENGTH = 512;

    /** @var int */
    public const MAX_PARAMS = 20;

    /** @var list<string> accepted but warned about: "p" is the B2C policy */
    public const DISCOURAGED_KEYS = ["p"];

    // Set by the client on each authorization request (plus response_mode,
    // which the callback relies on): refused in that list, any case.
    /** @var list<string> lower case names refused in the authorization list */
    public const REFUSED_AUTHORIZATION_KEYS = [
        "client_id",
        "redirect_uri",
        "response_type",
        "response_mode",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
    ];

    /** @var string accepted in the authorization list, but warned about */
    public const PROMPT_KEY = "prompt";

    /**
     * Parses the text of the settings field, one "key=value" per line.
     * Blank lines are ignored. The value is everything after the first
     * equals sign, so it may contain further equals signs.
     *
     * @param string $text
     * @param bool $authorization true for the authorization list
     * @return Result
     */
    public static function parse(string $text, bool $authorization = false): array
    {
        $entries = [];
        $errors = [];
        $number = 0;

        foreach (preg_split("/\\r\\n|\\n|\\r/", $text) ?: [] as $line) {
            $number++;
            if (trim($line) === "") {
                continue;
            }

            $position = strpos($line, "=");
            if ($position === false) {
                $errors[] = ["key" => "err_wkp_format", "args" => [(string) $number]];
                continue;
            }

            $entries[] = [
                substr($line, 0, $position),
                substr($line, $position + 1),
                (string) $number,
            ];
        }

        $result = self::validate($entries, $authorization);
        $result["errors"] = array_merge($errors, $result["errors"]);

        return $result;
    }

    /**
     * Validates entries and builds the parameter map. The label only
     * tells the administrator where a problem is: the line number.
     *
     * @param list<array{0: mixed, 1: mixed, 2: string}> $entries key, value,
     *     label
     * @param bool $authorization true for the authorization list
     * @return Result
     */
    public static function validate(array $entries, bool $authorization = false): array
    {
        $params = [];
        $errors = [];
        $warnings = [];

        foreach ($entries as [$raw_key, $raw_value, $label]) {
            $key = is_string($raw_key) ? trim($raw_key) : "";
            $value = is_string($raw_value) ? trim($raw_value) : null;

            $problem = self::entryProblem($key, $value, $params, $authorization, $label);
            if ($problem !== null) {
                $errors[] = $problem;
                continue;
            }

            $params[$key] = (string) $value;
            array_push($warnings, ...self::entryWarnings($key, $authorization));
        }

        if (count($params) > self::MAX_PARAMS) {
            $errors[] = ["key" => "err_wkp_too_many", "args" => [(string) self::MAX_PARAMS]];
        }

        return ["params" => $params, "errors" => $errors, "warnings" => array_values(array_unique($warnings))];
    }

    /**
     * Reads the stored form of the parameters, a JSON object of strings.
     *
     * @param string|null $json
     * @param bool $authorization true for the authorization list
     * @return array<string, string>|null null unless a valid, complete set
     */
    public static function fromJson(?string $json, bool $authorization = false): ?array
    {
        if ($json === null || trim($json) === "") {
            return null;
        }

        $data = json_decode($json, true);
        if (!is_array($data) || ($data !== [] && array_is_list($data))) {
            return null;
        }

        $entries = [];
        foreach ($data as $key => $value) {
            // PHP turns numeric object keys into integers
            $entries[] = [(string) $key, $value, (string) $key];
        }

        $result = self::validate($entries, $authorization);

        return $result["errors"] === [] ? $result["params"] : null;
    }

    /**
     * @param array<string, string> $params
     * @return string JSON object, "{}" for no parameters
     */
    public static function toJson(array $params): string
    {
        $json = json_encode((object) $params, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        return $json === false ? "{}" : $json;
    }

    /**
     * @param array<string, string> $params
     * @return string one "key=value" per line, as the settings field shows it
     */
    public static function toText(array $params): string
    {
        $lines = [];
        foreach ($params as $key => $value) {
            $lines[] = $key . "=" . $value;
        }

        return implode("\n", $lines);
    }

    /**
     * @param string $key
     * @return bool whether the client sets this name itself
     */
    public static function isRefusedAuthorizationKey(string $key): bool
    {
        return in_array(strtolower($key), self::REFUSED_AUTHORIZATION_KEYS, true);
    }

    /**
     * @param string $key
     * @param string|null $value
     * @param array<string, string> $params the entries accepted so far
     * @param bool $authorization
     * @param string $label
     * @return Problem|null
     */
    private static function entryProblem(
        string $key,
        ?string $value,
        array $params,
        bool $authorization,
        string $label
    ): ?array {
        $problem = self::keyProblem($key) ?? self::valueProblem($value);
        if ($problem === null && $authorization && self::isRefusedAuthorizationKey($key)) {
            return ["key" => "err_awp_refused", "args" => [$label, strtolower($key)]];
        }
        if ($problem === null && isset($params[$key])) {
            $problem = "err_wkp_duplicate";
        }

        return $problem === null ? null : ["key" => $problem, "args" => [$label]];
    }

    /**
     * @param string $key
     * @param bool $authorization
     * @return list<string> language keys of the warnings for an accepted entry
     */
    private static function entryWarnings(string $key, bool $authorization): array
    {
        $warnings = [];
        if (in_array($key, self::DISCOURAGED_KEYS, true)) {
            $warnings[] = "warn_wkp_policy_key";
        }
        if ($authorization && strtolower($key) === self::PROMPT_KEY) {
            $warnings[] = "warn_awp_prompt";
        }

        return $warnings;
    }

    /**
     * @param string $key
     * @return string|null language key of the problem
     */
    private static function keyProblem(string $key): ?string
    {
        if ($key === "" || strlen($key) > self::MAX_KEY_LENGTH || preg_match(self::KEY_PATTERN, $key) !== 1) {
            return "err_wkp_key";
        }

        return null;
    }

    /**
     * @param string|null $value null when the value is not a string
     * @return string|null language key of the problem
     */
    private static function valueProblem(?string $value): ?string
    {
        if ($value === null || $value === "") {
            return "err_wkp_value_empty";
        }
        if (strlen($value) > self::MAX_VALUE_LENGTH) {
            return "err_wkp_value_long";
        }
        if (preg_match("/[\\x00-\\x1F\\x7F]/", $value) === 1) {
            return "err_wkp_value_chars";
        }

        return null;
    }
}
