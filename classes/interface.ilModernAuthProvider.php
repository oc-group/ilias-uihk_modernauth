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
 * Contract for one OAuth2 mail provider adapter. The factory returns
 * an instance for whichever provider is configured; the SMTP transport
 * reads the endpoint and the token provider from it.
 */
interface ilModernAuthProvider
{
    /**
     * @return string
     */
    public function getSmtpHost(): string;

    /**
     * @return int
     */
    public function getSmtpPort(): int;

    /**
     * @return \PHPMailer\PHPMailer\OAuthTokenProvider
     */
    public function getOAuthTokenProvider(): \PHPMailer\PHPMailer\OAuthTokenProvider;
}
