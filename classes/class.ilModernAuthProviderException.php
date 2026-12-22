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
 * Thrown for every ModernAuth provider failure: an unrecognized provider id,
 * a missing required setting, or a token acquisition failure. The message
 * must never carry a secret, a token, or an Authorization header value.
 */
class ilModernAuthProviderException extends \RuntimeException
{
}
