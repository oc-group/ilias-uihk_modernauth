# Checking the login and limitations

See [OpenID Connect login](oidc-login.md) for the setup.

## Checking the login

The **Check the OpenID Connect login** button on the configuration screen makes the server test
itself, using the saved settings (save first if you have just changed them). Each line is OK,
FAIL or NOT VERIFIABLE:

- **Login page:** the server reads its own public login page as an anonymous visitor and checks
  that core's login element is there, that its link points to this plugin's `oidclogin.php`, and
  that no link to core's `openidconnect.php` remains. A skin that builds its own link is reported
  here. If the server cannot reach its own public address, the result is NOT VERIFIABLE with the
  reason, not FAIL, and the same when the interception option is off.
- **Provider discovery:** the discovery request, with the extra parameters, must answer JSON with
  `issuer`, `authorization_endpoint`, `token_endpoint` and `jwks_uri`.
- **Signing keys:** the `jwks_uri` address must hold at least one key.
- **Redirect URI:** the exact address to register at the identity provider. Providers such as
  Azure AD B2C match it exactly, path included.

Under the lines, the **Scheme of the redirect URI** box explains why the address starts with
`http://` or `https://`, with a verdict (OK, warning, or information when the plugin forces
https). It lists what ILIAS decides the scheme from, all read only and free of secrets: the
redirect URI in use, whether the option to force https is on, whether ILIAS detected https for
this request, the `HTTPS` variable of the web server, the forwarded protocol header of the
request, the `[https] auto_https_detect_*` entries and `http_path` of `ilias.ini.php`. A warning
comes with the entries to add to `ilias.ini.php`. When the redirect URI is `http://`, core's
OpenID Connect screen shows a short note under the banner as well.

The requests use the ILIAS proxy settings and short timeouts. No token, secret or response body
is shown or logged.

## Limitations

- **ECS with OpenID Connect is not supported.** The ILIAS 11 ECS OpenID Connect authentication
  strategy (`ilOIDCAuthStrategy`) redirects the browser on the server side to core's
  `openidconnect.php`, which no plugin hook can intercept. ILIAS 10 has no such strategy, so ECS
  does not use core's OpenID Connect login there.
- **A login page or skin that builds its own OpenID Connect link** instead of using core's login
  element is not intercepted. Only the link rendered by core's own element is rewritten.
- **The ECDSA verification relies on internals of the OpenID Connect client bundled with ILIAS**
  (`Jumbojett\OpenIDConnectClient`). If an ILIAS update changes them, ModernAuth refuses every
  OpenID Connect login, RS256 included, until the plugin is updated, and shows an alert in its
  configuration. Run the PHPUnit suite after every ILIAS update:
  `tests/Oidc/JumbojettContractTest.php` fails on such a change before any user is affected.
