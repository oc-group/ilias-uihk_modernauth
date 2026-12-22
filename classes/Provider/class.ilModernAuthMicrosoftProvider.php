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
 * Microsoft Exchange Online adapter, on the OAuth2 client-credentials grant
 * (the SMTP.SendAsApp application permission, not a delegated mailbox
 * login). Acquires and caches its own access token over ext-curl and
 * exposes it to PHPMailer in the XOAUTH2 SASL format.
 */
class ilModernAuthMicrosoftProvider implements ilModernAuthProvider, \PHPMailer\PHPMailer\OAuthTokenProvider
{
    /** @var string */
    private const TOKEN_URL_TEMPLATE = "https://login.microsoftonline.com/%s/oauth2/v2.0/token";

    /** @var string */
    private const TOKEN_SCOPE = "https://outlook.office365.com/.default";

    /** @var string */
    private const SMTP_HOST = "smtp.office365.com";

    /** @var int */
    private const SMTP_PORT = 587;

    /** @var int */
    private const TOKEN_TIMEOUT_SECONDS = 15;

    /** @var int */
    private const TOKEN_EXPIRY_SAFETY_MARGIN_SECONDS = 60;

    /** @var string */
    private string $tenant_id;

    /** @var string */
    private string $client_id;

    /** @var string */
    private string $client_secret;

    /** @var string */
    private string $sender_upn;

    /** @var string|null */
    private ?string $cached_token = null;

    /** @var int */
    private int $token_expires_at = 0;

    /**
     * @param string $tenant_id
     * @param string $client_id
     * @param string $client_secret
     * @param string $sender_upn the authenticating mailbox address
     * @return void
     */
    public function __construct(string $tenant_id, string $client_id, string $client_secret, string $sender_upn)
    {
        $this->tenant_id = $tenant_id;
        $this->client_id = $client_id;
        $this->client_secret = $client_secret;
        $this->sender_upn = $sender_upn;
    }

    /**
     * @return string
     */
    public function getSmtpHost(): string
    {
        return self::SMTP_HOST;
    }

    /**
     * @return int
     */
    public function getSmtpPort(): int
    {
        return self::SMTP_PORT;
    }

    /**
     * @return \PHPMailer\PHPMailer\OAuthTokenProvider
     */
    public function getOAuthTokenProvider(): \PHPMailer\PHPMailer\OAuthTokenProvider
    {
        return $this;
    }

    /**
     * @throws \PHPMailer\PHPMailer\Exception if the token can't be
     *         obtained (PHPMailer's own send() only catches this
     *         exception type, not ilModernAuthProviderException).
     * @return string
     */
    public function getOauth64(): string
    {
        $token = $this->getAccessToken();
        $sasl = "user=" . $this->sender_upn . "\001auth=Bearer " . $token . "\001\001";

        return base64_encode($sasl);
    }

    /**
     * @throws \PHPMailer\PHPMailer\Exception
     * @return string
     */
    private function getAccessToken(): string
    {
        if ($this->cached_token !== null && time() < $this->token_expires_at) {
            return $this->cached_token;
        }

        $response = $this->requestAccessToken();

        $this->cached_token = $response["access_token"];
        $this->token_expires_at = time() + $response["expires_in"] - self::TOKEN_EXPIRY_SAFETY_MARGIN_SECONDS;

        return $this->cached_token;
    }

    /**
     * Each failure mode (transport error, non-200, malformed body) throws
     * distinctly, so a cron-triggered send fails loudly instead of
     * carrying on with an empty token.
     *
     * @throws \PHPMailer\PHPMailer\Exception
     * @return array{access_token: string, expires_in: int}
     */
    private function requestAccessToken(): array
    {
        $url = sprintf(self::TOKEN_URL_TEMPLATE, rawurlencode($this->tenant_id));
        $body = http_build_query([
            "grant_type" => "client_credentials",
            "client_id" => $this->client_id,
            "client_secret" => $this->client_secret,
            "scope" => self::TOKEN_SCOPE,
        ]);

        $ch = curl_init($url);
        if ($ch === false) {
            $this->failToken("the HTTP client could not be initialised (curl_init failed).");
        }

        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => self::TOKEN_TIMEOUT_SECONDS,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => ["Content-Type: application/x-www-form-urlencoded"],
        ]);

        $raw_response = curl_exec($ch);
        $curl_errno = curl_errno($ch);
        $http_status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($curl_errno !== 0) {
            $this->failToken("the Microsoft token endpoint could not be reached (curl error {$curl_errno}).");
        }

        if ($http_status !== 200) {
            $this->failToken("the Microsoft token endpoint rejected the request (HTTP {$http_status}).");
        }

        $decoded = is_string($raw_response) ? json_decode($raw_response, true) : null;

        if (
            !is_array($decoded)
            || !isset($decoded["access_token"], $decoded["expires_in"])
            || !is_string($decoded["access_token"])
            || $decoded["access_token"] === ""
            || !is_int($decoded["expires_in"])
        ) {
            $this->failToken("the Microsoft token endpoint returned an unexpected response body.");
        }

        return [
            "access_token" => $decoded["access_token"],
            "expires_in" => $decoded["expires_in"],
        ];
    }

    /**
     * Logs first so the real reason reaches the mail log even though
     * PHPMailer's own catch only surfaces it via edebug() (silently
     * dropped unless SMTPDebug is raised).
     *
     * @param string $reason must never carry a secret, a token, or an
     *        Authorization header value
     * @throws \PHPMailer\PHPMailer\Exception
     * @return never
     */
    private function failToken(string $reason): never
    {
        ilLoggerFactory::getLogger("mail")->warning("ModernAuth: {reason}", ["reason" => $reason]);

        throw new \PHPMailer\PHPMailer\Exception("ModernAuth: {$reason}");
    }
}
