# OpenID Connect login with ECDSA signed ID tokens

Optional and off by default; it does not touch the mail transport. It lets users log in to ILIAS
through an OpenID Connect provider that signs its ID tokens with ES256, ES384 or ES512, which the
client bundled with ILIAS cannot verify. Tokens signed with any other algorithm are verified by
the bundled client as before.

The core OpenID Connect login stays active and is configured entirely in core, under
`Administration` -> `Authentication` -> `OpenID Connect`: provider URL, client ID, secret, scopes,
attribute mapping, role assignment, logout scope, and the text or image of the login button. Core
also keeps the user synchronisation, so accounts keep the `oidc` authentication mode. ModernAuth
only replaces the client that talks to the provider, and when the option is on it points the link
of core's own login button (or image) at the plugin's entry point instead of core's
`openidconnect.php`.

1. Configure and activate the login under `Administration` -> `Authentication` -> `OpenID Connect`.
   The provider URL is the issuer.
2. Go to `Administration` -> `Extending ILIAS` -> `Plugins` -> `ModernAuth` -> `Configure` and
   switch on **Intercept OpenID Connect login for ECDSA signed tokens**. The option cannot be
   switched on while the core provider URL or client ID is empty, or while the core login is
   inactive.
3. Register the plugin's redirect URI at the identity provider. With the option on, core's OpenID
   Connect screen shows it in an info message.

The redirect URI points at `oidclogin.php` in the plugin directory, which is the entry point of
the plugin. It must be executable by the web server, at
`public/Customizing/global/plugins/Services/UIComponent/UserInterfaceHook/ModernAuth/oidclogin.php`.
Register only that address at the identity provider: a request that still reaches core's
`openidconnect.php` then fails harmlessly at the provider, because core's own redirect URI is not
registered there.

**Behind a reverse proxy that terminates TLS.** ILIAS builds its own addresses, the redirect URI
included, with the scheme it detects. When the proxy talks plain http to the web server and ILIAS
is not told to look at the proxy header, the redirect URI starts with `http://` although the site
is served over https, and the provider rejects it. The proper fix is in `ilias.ini.php`:

    [https]
    auto_https_detect_enabled = "1"
    auto_https_detect_header_name = "X-Forwarded-Proto"
    auto_https_detect_header_value = "https"

The proxy must send that header. Where `ilias.ini.php` cannot be changed, tick **Force https for
the redirect URI** in the plugin configuration (off by default). It replaces only the leading
`http://` of the redirect URI of this plugin; cookies and every other link of ILIAS keep the scheme
ILIAS detects, and core's own redirect URI is not changed. The self check shows why the address
has its scheme: see [Checking the login](oidc-troubleshooting.md#checking-the-login).

The login refuses to authenticate while the plugin is deactivated, while the option is off, while
the core login is inactive, or when the compatibility check described in [Checking the login](oidc-troubleshooting.md#checking-the-login) fails. In all these
cases the user sees the generic login failure and the reason is written to the ILIAS log.

Requirements: the PHP `openssl` extension. Global logout at the provider works when the core
logout scope is set to global, because the core logout handler reuses the stored ID token.

See also [Extra parameters and client ID scope](oidc-parameters.md) and [Checking the login and limitations](oidc-troubleshooting.md).
