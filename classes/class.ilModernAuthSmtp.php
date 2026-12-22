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

use PHPMailer\PHPMailer\SMTP;

/**
 * Keeps its own copy of an AUTH rejection. PHPMailer::smtpConnect()
 * calls SMTP::quit() right after a failed authenticate(), which clears
 * SMTP's own error array before any caller can read it: this class
 * captures the reason at the only point it still exists.
 */
class ilModernAuthSmtp extends SMTP
{
    /** @var array{error: string, detail: string, smtp_code: string, smtp_code_ex: string}|null */
    private ?array $last_auth_error = null;

    /**
     * @param string $username
     * @param string $password
     * @param string|null $authtype
     * @param \PHPMailer\PHPMailer\OAuthTokenProvider|null $OAuth
     * @return bool
     */
    public function authenticate($username, $password, $authtype = null, $OAuth = null): bool
    {
        $succeeded = parent::authenticate($username, $password, $authtype, $OAuth);

        if (!$succeeded) {
            $this->last_auth_error = $this->getError();
        }

        return $succeeded;
    }

    /**
     * @return array{
     *     error: string,
     *     detail: string,
     *     smtp_code: string,
     *     smtp_code_ex: string
     * }|null
     */
    public function getLastAuthError(): ?array
    {
        return $this->last_auth_error;
    }
}
