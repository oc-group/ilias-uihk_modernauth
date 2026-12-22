<?php

/**
 * This file is part of ModernAuth Plugin for ILIAS,
 * developed by OC Open Consulting to bring modern authentication to ILIAS:
 * OAuth2 (XOAUTH2) mail transport and OpenID Connect login with ECDSA tokens.
 *
 * OpenID Connect entry point of the plugin: starts the login at the identity provider and
 * receives its callback, so this URL is the redirect URI registered at the provider. It is a
 * script of its own, like core openidconnect.php, because the provider redirects the browser
 * to a fixed URL outside any ILIAS GUI class. It must stay executable by the web server.
 *
 * @author Dienifer Mendonca <dienifer@oc-group.eu>
 * @copyright 2026 OC Open Consulting SB Srl
 * @license http://www.gnu.org/copyleft/gpl.html GNU GPL v3 or later
 */

declare(strict_types=1);

$ilias_root = null;
for ($dir = __DIR__; $dir !== dirname($dir); $dir = dirname($dir)) {
    if (is_file($dir . "/ilias.ini.php")) {
        $ilias_root = $dir;
        break;
    }
}
if ($ilias_root === null) {
    http_response_code(500);
    exit("The ILIAS root could not be located.");
}

// Tell the HTTP path builder that this script lives in a module directory below the public
// root, as the core SOAP server does. Without it ILIAS_HTTP_PATH would include the plugin
// directory and every URL built from it (including the redirect URI) would be wrong.
$module_dir = substr(__DIR__, strlen($ilias_root . "/public/"));
define("ILIAS_MODULE", trim($module_dir, "/"));

// The session cookie path defaults to the directory of the running script, which would hide the
// session from every other ILIAS script. Use the ILIAS base path instead, as public/sso/index.php does.
$cookie_path = dirname($_SERVER["SCRIPT_NAME"], count(explode("/", trim($module_dir, "/"))) + 1);
define("IL_COOKIE_PATH", rtrim($cookie_path, "/\\") . "/");

chdir($ilias_root . "/public");
require_once $ilias_root . "/vendor/composer/vendor/autoload.php";

ilContext::init(ilContext::CONTEXT_SHIBBOLETH);

// The legacy initialisation needs the component environment built by the bootstrap first.
require_once $ilias_root . "/artifacts/bootstrap_default.php";
entry_point("ILIAS Legacy Initialisation Adapter");

global $DIC;

// A plugin that is no longer installed leaves this script behind: send the visitor to the
// login page instead of failing on a missing class.
if (!class_exists(ilModernAuthOidcLogin::class)) {
    $DIC->ctrl()->setTargetScript("ilias.php");
    $DIC->ctrl()->redirectByClass(ilStartUpGUI::class, "showLoginPage");
}

(new ilModernAuthOidcLogin($DIC))->run();
exit();
