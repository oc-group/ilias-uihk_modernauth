# ModernAuth Changelog

## 10.1.7

- docs: Microsoft 365 prerequisites and API permissions (`SMTP.SendAsApp`) for the mail transport.

## 10.1.6

- OpenID Connect: the redirect URI no longer comes out as `http://` unnoticed on a site behind a reverse proxy that terminates TLS. The self check of the configuration screen has a diagnosis of the scheme (what ILIAS detected, the request values, the `ilias.ini.php` entries, a verdict), and core's OpenID Connect screen warns under the banner when the address is `http://`.
- OpenID Connect: new option "Force https for the redirect URI", off by default. It changes only the redirect URI of the plugin (login request, token request, banner and self check); the proper fix is the `[https] auto_https_detect_*` entries of `ilias.ini.php`.

## 10.1.5

- With the "External E-Mails" switch of the ILIAS mail settings off, the OAuth2 transport is no longer installed, so ILIAS sends no external mail, exactly as without the plugin. The test message of the configuration screen is refused with a notice in that case.

## 10.1.4

- The notice about the mail system sender address now gives the full path of the setting in the ILIAS administration, with the field name, in English and Italian.

## 10.1.3

- The example value in the help text and the documentation of the authorization parameters is now `authLogin=lumo`.

## 10.1.2

- Tests: the token and POST guard of the save and test send commands is covered for a missing, a wrong and a valid token and for a GET request, identically on both release lines.
- The configuration screen code is identical on the ILIAS 10 and ILIAS 11 lines except for one UI call whose signature differs between the two cores.

## 10.1.1

- OpenID Connect: extra discovery (well known) parameters, managed on the configuration screen,
  with a one time import from the Azure AD B2C helper plugin.
- OpenID Connect: extra authorization parameters, a separate list sent only with the
  authorization request (for example Azure AD B2C `authLogin=aad`); the protocol parameters the
  client sets itself are refused.
- OpenID Connect: option to add the client ID to the requested scopes. The `openid` scope is no
  longer sent twice.
- A check of the OpenID Connect login on the configuration screen: login page link, provider
  discovery, signing keys and the redirect URI to register.
- The configuration commands accept POST requests only.
- Test send is a POST request with token verification.

## 10.1.0 (2026-11-02)

First public release.

- Outgoing mail over SMTP authenticated with OAuth2 (XOAUTH2) instead of a password, with
  Microsoft 365 (client-credentials flow) as the first provider. The client secret is stored
  encrypted, and a test send from the configuration screen reports the mail server's answer.
- OpenID Connect login with ECDSA-signed ID tokens (ES256, ES384, ES512) as well as RS256, on top
  of the ILIAS OpenID Connect settings.
- CSRF protection on every configuration command; uninstalling removes the plugin's settings and
  its encryption key.
