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
 * Checks, from the server itself, what an OpenID Connect login depends
 * on: that the public login page carries a link to the plugin and to
 * nothing else, that the provider answers its discovery request, and
 * that it publishes signing keys.
 *
 * Every outbound request goes through fetch(), so tests replace the
 * network by overriding that one method. No response body, token or
 * secret is kept in a result: a result holds a check id, a status, a
 * language key of the plugin and short plain arguments for it.
 *
 * @psalm-type Result = array{
 *     check: string, status: string, detail: string, args: list<string>
 * }
 * @psalm-type Response = array{status: int, body: string, error: string}
 */
class ilModernAuthOidcSelfCheck
{
    /** @var string */
    public const STATUS_OK = "ok";

    /** @var string */
    public const STATUS_FAIL = "fail";

    /** @var string the check could not be run, which is not a failure of the setup */
    public const STATUS_UNVERIFIABLE = "unverifiable";

    /** @var string */
    public const CHECK_LOGIN_PAGE = "login_page";

    /** @var string */
    public const CHECK_LOGIN_ELEMENT = "login_element";

    /** @var string */
    public const CHECK_LOGIN_LINK = "login_link";

    /** @var string */
    public const CHECK_LOGIN_NO_CORE_LINK = "login_no_core_link";

    /** @var string */
    public const CHECK_DISCOVERY = "discovery";

    /** @var string */
    public const CHECK_JWKS = "jwks";

    /** @var string class of the login element of core, kept by skins that restyle it */
    public const LOGIN_ELEMENT_CLASS = "il-openid-login-button";

    /** @var string file of the endpoint of core that the login link must no longer name */
    public const CORE_ENDPOINT_FILE = "openidconnect.php";

    /** @var list<string> */
    public const DISCOVERY_FIELDS = ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"];

    /** @var int seconds */
    private const TIMEOUT = 10;

    /** @var int seconds */
    private const CONNECT_TIMEOUT = 5;

    /** @var int bytes read from a response at most */
    private const MAX_BODY = 2097152;

    /** @var int */
    private const MAX_REDIRECTS = 3;

    /** @var string */
    private string $login_url;

    /** @var string */
    private string $endpoint_path;

    /** @var string */
    private string $provider_url;

    /** @var array<string, string> */
    private array $params;

    /** @var string */
    private string $proxy;

    /** @var bool */
    private bool $interception_enabled;

    /**
     * @param string $login_url public login page of this installation
     * @param string $endpoint_path plugin entry point, relative to the root
     * @param string $provider_url provider URL of the core settings
     * @param array<string, string> $params extra discovery parameters
     * @param string $proxy "host:port" or empty
     * @param bool $interception_enabled whether the plugin takes the link
     */
    public function __construct(
        string $login_url,
        string $endpoint_path,
        string $provider_url,
        array $params,
        string $proxy,
        bool $interception_enabled
    ) {
        $this->login_url = $login_url;
        $this->endpoint_path = $endpoint_path;
        $this->provider_url = $provider_url;
        $this->params = $params;
        $this->proxy = $proxy;
        $this->interception_enabled = $interception_enabled;
    }

    /**
     * The discovery address: the provider URL without a trailing slash,
     * the well known path, and the extra parameters as a query string.
     * The address the client sends must be this one, so that the check
     * tests what a login uses.
     *
     * @param string $provider_url
     * @param array<string, string> $params
     * @return string
     */
    public static function buildDiscoveryUrl(string $provider_url, array $params): string
    {
        $url = rtrim($provider_url, "/") . "/.well-known/openid-configuration";

        return $params === [] ? $url : $url . "?" . http_build_query($params);
    }

    /**
     * @return list<Result>
     */
    public function run(): array
    {
        $results = $this->checkLoginPage();
        array_push($results, ...$this->checkProvider());

        return $results;
    }

    /**
     * Judges the markup of the login page. Public so the judgement can
     * be tested on its own.
     *
     * @param string $html
     * @return list<Result>
     */
    public function judgeLoginPage(string $html): array
    {
        $hrefs = self::extractHrefs($html);
        $element = null;
        foreach ($hrefs as $link) {
            if (in_array(self::LOGIN_ELEMENT_CLASS, $link["classes"], true)) {
                $element = $link["href"];
                break;
            }
        }

        $results = $element === null
            ? [
                self::result(self::CHECK_LOGIN_ELEMENT, self::STATUS_FAIL, "selfcheck_login_element_missing"),
                self::result(self::CHECK_LOGIN_LINK, self::STATUS_UNVERIFIABLE, "selfcheck_no_element"),
            ]
            : [
                self::result(self::CHECK_LOGIN_ELEMENT, self::STATUS_OK, "selfcheck_login_element_ok"),
                $this->pointsAtPlugin($element)
                    ? self::result(self::CHECK_LOGIN_LINK, self::STATUS_OK, "selfcheck_login_link_ok")
                    : self::result(self::CHECK_LOGIN_LINK, self::STATUS_FAIL, "selfcheck_login_link_wrong"),
            ];

        $core_links = 0;
        foreach ($hrefs as $link) {
            if (self::namesCoreEndpoint($link["href"])) {
                $core_links++;
            }
        }
        // without a login element the page is not shown to be the login page
        $results[] = $element === null
            ? self::result(self::CHECK_LOGIN_NO_CORE_LINK, self::STATUS_UNVERIFIABLE, "selfcheck_no_element")
            : ($core_links === 0
            ? self::result(self::CHECK_LOGIN_NO_CORE_LINK, self::STATUS_OK, "selfcheck_login_no_core_link_ok")
            : self::result(
                self::CHECK_LOGIN_NO_CORE_LINK,
                self::STATUS_FAIL,
                "selfcheck_login_no_core_link_found",
                [(string) $core_links]
            ));

        return $results;
    }

    /**
     * The login page to look at. The login form is forced: without
     * cmd=force_login an installation with the public section on answers
     * with a redirect to the repository, which has no login element.
     *
     * @param string $http_path ILIAS_HTTP_PATH
     * @param string $client_id
     * @return string
     */
    public static function buildLoginUrl(string $http_path, string $client_id): string
    {
        return rtrim($http_path, "/") . "/login.php?client_id=" . rawurlencode($client_id) . "&cmd=force_login";
    }

    /**
     * Judges the answer of the discovery request.
     *
     * @param array{status: int, body: string, error: string} $response
     * @return array{result: Result, document: array<string, mixed>}
     */
    public function judgeDiscovery(array $response): array
    {
        $failed = self::responseProblem(self::CHECK_DISCOVERY, $response);
        if ($failed !== null) {
            return ["result" => $failed, "document" => []];
        }

        $document = json_decode($response["body"], true);
        if (!is_array($document) || array_is_list($document)) {
            return [
                "result" => self::result(self::CHECK_DISCOVERY, self::STATUS_FAIL, "selfcheck_not_json"),
                "document" => [],
            ];
        }

        $missing = [];
        foreach (self::DISCOVERY_FIELDS as $field) {
            if (!isset($document[$field]) || !is_string($document[$field]) || $document[$field] === "") {
                $missing[] = $field;
            }
        }

        return $missing === []
            ? ["result" => self::result(self::CHECK_DISCOVERY, self::STATUS_OK, "selfcheck_discovery_ok"), "document" => $document]
            : [
                "result" => self::result(
                    self::CHECK_DISCOVERY,
                    self::STATUS_FAIL,
                    "selfcheck_discovery_missing",
                    [implode(", ", $missing)]
                ),
                "document" => $document,
            ];
    }

    /**
     * Judges the answer of the request for the signing keys.
     *
     * @param array{status: int, body: string, error: string} $response
     * @return Result
     */
    public function judgeJwks(array $response): array
    {
        $failed = self::responseProblem(self::CHECK_JWKS, $response);
        if ($failed !== null) {
            return $failed;
        }

        $document = json_decode($response["body"], true);
        if (!is_array($document) || array_is_list($document)) {
            return self::result(self::CHECK_JWKS, self::STATUS_FAIL, "selfcheck_not_json");
        }

        $keys = is_array($document["keys"] ?? null)
            ? array_filter($document["keys"], "is_array")
            : [];

        return $keys === []
            ? self::result(self::CHECK_JWKS, self::STATUS_FAIL, "selfcheck_jwks_empty")
            : self::result(self::CHECK_JWKS, self::STATUS_OK, "selfcheck_jwks_ok", [(string) count($keys)]);
    }

    /**
     * One HTTP GET. The default goes over curl, through the proxy of
     * ILIAS when there is one, with short timeouts, a limited number of
     * redirects, http and https only, and a cap on the size read.
     *
     * @param string $url
     * @return Response status 0 and a short reason in error: no answer
     */
    protected function fetch(string $url): array
    {
        $ch = curl_init($url);
        if ($ch === false) {
            return ["status" => 0, "body" => "", "error" => "curl_init failed"];
        }

        $body = "";
        curl_setopt_array($ch, [
            CURLOPT_HTTPGET => true,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => self::MAX_REDIRECTS,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT,
            CURLOPT_TIMEOUT => self::TIMEOUT,
            CURLOPT_USERAGENT => "ModernAuth self check",
            CURLOPT_HTTPHEADER => ["Accept: application/json, text/html;q=0.8"],
            CURLOPT_WRITEFUNCTION => static function (\CurlHandle $handle, string $chunk) use (&$body): int {
                $body .= $chunk;

                // returning less than the chunk length aborts the transfer
                return strlen($body) > self::MAX_BODY ? 0 : strlen($chunk);
            },
        ]);
        if ($this->proxy !== "") {
            curl_setopt($ch, CURLOPT_PROXY, $this->proxy);
        }

        curl_exec($ch);
        $errno = curl_errno($ch);
        $error = $errno === 0 ? "" : mb_substr(curl_error($ch), 0, 200);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);

        return ["status" => $errno === 0 ? $status : 0, "body" => $errno === 0 ? $body : "", "error" => $error];
    }

    /**
     * @return list<Result>
     */
    private function checkLoginPage(): array
    {
        if (!$this->interception_enabled) {
            return [self::result(self::CHECK_LOGIN_PAGE, self::STATUS_UNVERIFIABLE, "selfcheck_interception_off")];
        }

        $response = $this->fetch($this->login_url);
        if ($response["status"] !== 200) {
            return [self::result(
                self::CHECK_LOGIN_PAGE,
                self::STATUS_UNVERIFIABLE,
                "selfcheck_login_unreachable",
                [self::describeFailure($response)]
            )];
        }

        return $this->judgeLoginPage($response["body"]);
    }

    /**
     * @return list<Result>
     */
    private function checkProvider(): array
    {
        if (trim($this->provider_url) === "") {
            return [
                self::result(self::CHECK_DISCOVERY, self::STATUS_UNVERIFIABLE, "selfcheck_no_provider"),
                self::result(self::CHECK_JWKS, self::STATUS_UNVERIFIABLE, "selfcheck_no_discovery"),
            ];
        }

        $discovery = $this->judgeDiscovery($this->fetch(self::buildDiscoveryUrl($this->provider_url, $this->params)));
        $results = [$discovery["result"]];

        $jwks_uri = $discovery["document"]["jwks_uri"] ?? null;
        if ($discovery["result"]["status"] !== self::STATUS_OK || !is_string($jwks_uri)) {
            $results[] = self::result(self::CHECK_JWKS, self::STATUS_UNVERIFIABLE, "selfcheck_no_discovery");

            return $results;
        }

        $results[] = $this->judgeJwks($this->fetch($jwks_uri));

        return $results;
    }

    /**
     * Anchors and other elements with a link: the target and the classes.
     *
     * @param string $html
     * @return list<array{href: string, classes: list<string>}>
     */
    private static function extractHrefs(string $html): array
    {
        $links = [];
        if (preg_match_all("/<[A-Za-z][^>]*\\bhref\\s*=[^>]*>/i", $html, $tags) === false) {
            return $links;
        }

        foreach ($tags[0] as $tag) {
            $href = self::attribute($tag, "href");
            if ($href === null) {
                continue;
            }
            $classes = preg_split("/\\s+/", trim((string) self::attribute($tag, "class"))) ?: [];
            $links[] = ["href" => $href, "classes" => array_values(array_filter($classes))];
        }

        return $links;
    }

    /**
     * @param string $tag
     * @param string $name
     * @return string|null decoded value
     */
    private static function attribute(string $tag, string $name): ?string
    {
        $pattern = "/[\\s\"']" . $name . "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s\"'>]+))/i";
        if (preg_match($pattern, $tag, $match) !== 1) {
            return null;
        }

        return html_entity_decode($match[1] . ($match[2] ?? "") . ($match[3] ?? ""), ENT_QUOTES | ENT_HTML5, "UTF-8");
    }

    /**
     * Whether a link ends in the entry point of the plugin.
     *
     * @param string $href
     * @return bool
     */
    private function pointsAtPlugin(string $href): bool
    {
        $wanted = ltrim((string) parse_url($this->endpoint_path, PHP_URL_PATH), "./");
        $found = ltrim((string) parse_url($href, PHP_URL_PATH), "./");

        return $wanted !== "" && ($found === $wanted || str_ends_with($found, "/" . $wanted));
    }

    /**
     * @param string $href
     * @return bool
     */
    private static function namesCoreEndpoint(string $href): bool
    {
        $path = (string) parse_url($href, PHP_URL_PATH);

        return $path === self::CORE_ENDPOINT_FILE || str_ends_with($path, "/" . self::CORE_ENDPOINT_FILE);
    }

    /**
     * @param string $check
     * @param array{status: int, body: string, error: string} $response
     * @return Result|null null when the response is usable
     */
    private static function responseProblem(string $check, array $response): ?array
    {
        if ($response["status"] === 200) {
            return null;
        }

        return self::result($check, self::STATUS_FAIL, "selfcheck_request_failed", [self::describeFailure($response)]);
    }

    /**
     * @param array{status: int, body: string, error: string} $response
     * @return string short plain reason, never part of a body
     */
    private static function describeFailure(array $response): string
    {
        if ($response["status"] > 0) {
            return "HTTP " . $response["status"];
        }

        return $response["error"] !== "" ? $response["error"] : "no answer";
    }

    /**
     * @param string $check
     * @param string $status
     * @param string $detail
     * @param list<string> $args
     * @return Result
     */
    private static function result(string $check, string $status, string $detail, array $args = []): array
    {
        return ["check" => $check, "status" => $status, "detail" => $detail, "args" => $args];
    }
}
