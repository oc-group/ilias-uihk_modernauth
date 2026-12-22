# ModernAuth UI plugin for ILIAS

ModernAuth brings modern authentication to ILIAS. It has two independent features:

- **OAuth2 (XOAUTH2) SMTP mail transport.** ILIAS authenticates directly to a modern-auth-only
  mail provider instead of relying on an external SMTP relay. The first adapter is Microsoft 365
  (client credentials flow).
- **OpenID Connect login with ECDSA signed ID tokens.** Users log in through an OpenID Connect
  provider that signs its ID tokens with ES256, ES384 or ES512, which the client bundled with ILIAS
  cannot verify. The login stays configured in the core OpenID Connect settings.

## Installation

Requires ILIAS 10; the OpenID Connect login also needs the PHP `openssl` extension.

### Download the plugin

From the ILIAS root directory, run:

```sh
mkdir -p public/Customizing/global/plugins/Services/UIComponent/UserInterfaceHook
cd public/Customizing/global/plugins/Services/UIComponent/UserInterfaceHook
git clone -b release_10 https://github.com/oc-group/ilias-uihk_modernauth ModernAuth
```

### Install the plugin

Return to the ILIAS root directory and run:

```sh
composer du
```

### Activate the plugin

1. Go to `Administration` -> `Extending ILIAS` -> `Plugins`
2. Find the plugin by name and click `Actions` -> `Install`

## Configuration

Everything is configured under `Administration` -> `Extending ILIAS` -> `Plugins` -> `ModernAuth`
-> `Configure`. The OpenID Connect login also uses the core settings under `Administration` ->
`Authentication` -> `OpenID Connect`, and its entry point is `oidclogin.php` in the plugin
directory.

## Documentation

- [OAuth2 SMTP mail transport](docs/mail-oauth2.md): Microsoft 365 prerequisites and API permissions, provider fields, the test message and the
  sender address prerequisite.
- [OpenID Connect login with ECDSA signed ID tokens](docs/oidc-login.md): setup, redirect URI and
  entry point.
- [Extra parameters and client ID scope](docs/oidc-parameters.md): discovery and authorization
  parameters, migration from the Azure AD B2C helper plugin, client ID as scope.
- [Checking the login and limitations](docs/oidc-troubleshooting.md): the self-check button and
  the known limitations.

See also `SECURITY.md` and `CHANGELOG.md`.

## License

This plugin is released under the GNU General Public License, version 3 or later. See the
`LICENSE` file.
