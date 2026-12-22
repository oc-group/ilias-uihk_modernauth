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

use ILIAS\Filesystem\Filesystem;

/**
 * AES-256-GCM encryption for the client secret at rest, using OC's "v1:"
 * stored-format convention. Shared by the config GUI (encrypt) and the
 * provider factory (decrypt).
 *
 * Key lives at "<plugin_id>/encryption.sec". Created once on first
 * encrypt; never regenerated once it exists, since that would make
 * every stored secret permanently undecryptable.
 */
class ilModernAuthSecretCipher
{
    /** @var string */
    private const CIPHER = "aes-256-gcm";

    /** @var int */
    private const IV_LENGTH = 12;

    /** @var int */
    private const TAG_LENGTH = 16;

    /** @var string */
    private const PREFIX = "v1:";

    /**
     * @return string
     */
    private static function keyPath(): string
    {
        return ilModernAuthPlugin::PLUGIN_ID . "/encryption.sec";
    }

    /**
     * Creates the encryption key if it is not already there. Never
     * regenerates an existing key; see the class docblock.
     *
     * @param Filesystem $fs
     * @return void
     */
    private static function ensureKey(Filesystem $fs): void
    {
        if (!$fs->has(self::keyPath())) {
            $fs->write(self::keyPath(), bin2hex(random_bytes(32)));
        }
    }

    /**
     * @param Filesystem $fs
     * @throws ilModernAuthProviderException if the key file cannot be read
     * @return string
     */
    private static function readKey(Filesystem $fs): string
    {
        if (!$fs->has(self::keyPath())) {
            throw new ilModernAuthProviderException(
                "ModernAuth encryption key is missing; cannot decrypt the stored client secret."
            );
        }

        $key = hex2bin($fs->read(self::keyPath()));
        if ($key === false) {
            throw new ilModernAuthProviderException("ModernAuth encryption key is unreadable.");
        }

        return $key;
    }

    /**
     * Encrypts a plaintext secret into the "v1:" stored form. An empty
     * plaintext is returned unchanged: there is nothing to encrypt, and
     * callers use an empty string to mean "no secret configured."
     *
     * @param string $plain
     * @param Filesystem $fs
     * @throws ilModernAuthProviderException if encryption fails
     * @return string
     */
    public static function encrypt(string $plain, Filesystem $fs): string
    {
        if ($plain === "") {
            return "";
        }

        self::ensureKey($fs);
        $key = self::readKey($fs);

        $iv = random_bytes(self::IV_LENGTH);
        $tag = "";
        $cipher = openssl_encrypt($plain, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, "", self::TAG_LENGTH);

        if ($cipher === false) {
            throw new ilModernAuthProviderException("ModernAuth client secret could not be encrypted.");
        }

        return self::PREFIX . base64_encode($iv . $tag . $cipher);
    }

    /**
     * Decrypts a value stored under the "v1:" convention. No prefix means
     * legacy plaintext (or empty), returned as-is.
     *
     * @param string $stored
     * @param Filesystem $fs
     * @throws ilModernAuthProviderException if the key or the stored value
     *         is unreadable
     * @return string
     */
    public static function decrypt(string $stored, Filesystem $fs): string
    {
        if ($stored === "" || !str_starts_with($stored, self::PREFIX)) {
            return $stored;
        }

        $key = self::readKey($fs);
        $raw = base64_decode(substr($stored, strlen(self::PREFIX)));
        $iv = substr($raw, 0, self::IV_LENGTH);
        $tag = substr($raw, self::IV_LENGTH, self::TAG_LENGTH);
        $cipher = substr($raw, self::IV_LENGTH + self::TAG_LENGTH);
        $plain = openssl_decrypt($cipher, self::CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag);

        if ($plain === false) {
            throw new ilModernAuthProviderException("ModernAuth client secret could not be decrypted.");
        }

        return $plain;
    }
}
