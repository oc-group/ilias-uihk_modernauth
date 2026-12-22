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

use PHPMailer\PHPMailer\PHPMailer;

/**
 * SMTP transport that authenticates with XOAUTH2 instead of a static
 * username/password pair. Only onBeforeSend() is overridden; message
 * assembly is reused unchanged from ilMailMimeTransportBase.
 *
 * A failure here must never propagate as an exception: onBeforeSend()
 * runs outside PHPMailer's own try/catch, and no core caller up the
 * chain wraps it either. Every failure path below leaves the mailer
 * configured to fail PHPMailer's own send() cleanly instead of
 * throwing, so core's existing "Could not deliver external email"
 * logging still runs.
 */
class ilModernAuthTransport extends ilMailMimeTransportBase
{
    /** @var ilModernAuthProviderFactory */
    private ilModernAuthProviderFactory $providers;

    /**
     * @param ilSetting $settings
     * @param ilAppEventHandler $event_handler
     * @param ilModernAuthProviderFactory $providers
     * @return void
     */
    public function __construct(
        ilSetting $settings,
        ilAppEventHandler $event_handler,
        ilModernAuthProviderFactory $providers
    ) {
        parent::__construct($settings, $event_handler);

        $this->providers = $providers;
    }

    /**
     * Points PHPMailer at the configured provider and switches it to
     * XOAUTH2. SMTPDebug is left at default, unlike core's SMTP
     * transport: at DEBUG_LOWLEVEL the XOAUTH2 credential would reach
     * the mail log unredacted, since core's redaction list doesn't
     * cover the 'AUTH' command SMTP::authenticate() uses for it.
     *
     * @return void
     */
    protected function onBeforeSend(): void
    {
        $this->getMailer()->isSMTP();
        $this->getMailer()->setSMTPInstance(new ilModernAuthSmtp());

        try {
            $provider = $this->providers->getConfiguredProvider();
        } catch (\Throwable $e) {
            $this->failSend($e->getMessage());
            return;
        }

        if ($provider === null) {
            $this->failSend("no provider is configured; the transport should not have been installed");
            return;
        }

        $this->getMailer()->Host = $provider->getSmtpHost();
        $this->getMailer()->Port = $provider->getSmtpPort();
        $this->getMailer()->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        $this->getMailer()->SMTPAuth = true;
        $this->getMailer()->AuthType = "XOAUTH2";
        $this->getMailer()->setOAuth($provider->getOAuthTokenProvider());
    }

    /**
     * The most specific reason for the last send() failure: the mail
     * server's own rejection when recorded, PHPMailer's own ErrorInfo
     * otherwise.
     *
     * @return string
     */
    public function getLastErrorInfo(): string
    {
        return $this->smtpServerErrorDetail() ?? $this->getMailer()->ErrorInfo;
    }

    /**
     * The mail server's own AUTH rejection (code plus text), or null.
     * See ilModernAuthSmtp for why SMTP::getError() itself is unusable
     * here. Never a credential or token: built only from the server's
     * own reply text.
     *
     * @return string|null
     */
    private function smtpServerErrorDetail(): ?string
    {
        $smtp = $this->getMailer()->getSMTPInstance();
        $error = $smtp instanceof ilModernAuthSmtp ? $smtp->getLastAuthError() : null;
        $detail = trim((string) ($error["detail"] ?? ""));

        if ($detail === "") {
            return null;
        }

        $code = trim((string) ($error["smtp_code"] ?? "") . " " . (string) ($error["smtp_code_ex"] ?? ""));

        return $code !== "" ? "{$code} {$detail}" : $detail;
    }

    /**
     * Logs the real reason, then leaves the mailer with no usable host
     * so PHPMailer's own send() fails and is caught/logged the normal
     * way, rather than keeping the 'localhost' default and possibly
     * succeeding silently against a relay that was never meant to
     * carry this mail.
     *
     * @param string $reason must never carry a secret, token, or
     *        Authorization header value
     * @return void
     */
    private function failSend(string $reason): void
    {
        ilLoggerFactory::getLogger("mail")->warning(
            "ModernAuth: {reason}",
            ["reason" => $reason]
        );

        $this->getMailer()->Host = "";
        $this->getMailer()->SMTPAuth = false;
    }
}
