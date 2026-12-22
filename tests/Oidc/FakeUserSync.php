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

namespace ModernAuth\Tests\Oidc;

/**
 * Stands in for the core user sync, which needs a database and the user
 * import. It follows the contract the provider relies on: without an
 * internal account it throws unless the core settings allow the creation.
 */
class FakeUserSync extends \ilOpenIdConnectUserSync
{
    /** @var string */
    public string $external = "";

    /** @var string */
    public string $internal = "";

    /** @var bool whether updateUser() ran to the end */
    public bool $updated = false;

    /** @var bool whether updateUser() had to create the account */
    public bool $created = false;

    /**
     * @param \ilOpenIdConnectSettings $settings
     * @param int $user_id what the sync reports once the account exists
     */
    public function __construct(private \ilOpenIdConnectSettings $settings, private int $user_id)
    {
    }

    /** Records the external account the way the core class does. */
    public function setExternalAccount(string $ext_account): void
    {
        $this->external = $ext_account;
    }

    /** Records the internal account the way the core class does. */
    public function setInternalAccount(string $int_account): void
    {
        $this->internal = $int_account;
    }

    /** Returns the user id given to the constructor. */
    public function getUserId(): int
    {
        return $this->user_id;
    }

    /** Pretends the user was updated, without touching the database. */
    public function updateUser(): bool
    {
        if ($this->internal === "" && !$this->settings->isSyncAllowed()) {
            throw new \ilOpenIdConnectSyncForbiddenException("No internal account given.");
        }

        $this->created = $this->internal === "";
        $this->updated = true;

        return true;
    }
}
