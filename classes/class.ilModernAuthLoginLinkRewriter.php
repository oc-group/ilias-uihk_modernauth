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
 * Points the link of the core OpenID Connect login element at the plugin
 * endpoint. Pure string work, kept apart from the hook so it can be tested
 * without the ILIAS container.
 */
class ilModernAuthLoginLinkRewriter
{
    /** @var string */
    private const CORE_ENDPOINT_LINK = '~href="\./openidconnect\.php(?=[?"])~';

    /**
     * Rewrites the href of the core login element so it points at the
     * plugin endpoint; the query of the original link, such as the
     * target, is kept and nothing else in the markup is touched.
     *
     * @param string $html compiled login element
     * @param string $endpoint_path plugin entry point, relative to ILIAS root
     * @return string|null null when the markup holds no core login link
     */
    public static function rewrite(string $html, string $endpoint_path): ?string
    {
        $link = 'href="' . htmlspecialchars($endpoint_path, ENT_QUOTES | ENT_SUBSTITUTE, "UTF-8");
        $replaced = preg_replace_callback(
            self::CORE_ENDPOINT_LINK,
            static fn (): string => $link,
            $html,
            -1,
            $count
        );

        return $replaced === null || $count === 0 ? null : $replaced;
    }
}
