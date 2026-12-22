# Extra parameters and client ID scope

Settings of the OpenID Connect login, see [OpenID Connect login](oidc-login.md).

## Extra discovery parameters

Some providers need extra query parameters on the discovery request, the call to the
`.well-known/openid-configuration` address that returns the authorization, token and key
addresses. In the plugin configuration, under the OpenID Connect section, **Extra discovery
parameters** takes one `name=value` per line. A name has 1 to 64 letters, digits, underscores,
dots or hyphens, a value is not empty and at most 512 characters, a name appears once, and there
are at most 20 lines. Anything else is refused when you save, with the line number.

- The parameters are sent with the discovery request only, never with the authorization request.
- They are stored in the plugin's own settings. The core OpenID Connect settings are not touched.
- **Azure AD B2C:** do not use the name `p` for the policy. Put the policy in the path of the
  Provider URL instead, `https://{tenant}.b2clogin.com/{tenant}.onmicrosoft.com/{policy}/v2.0/`.
  A `p` entry is still saved, because it does no harm here, but the screen warns about it.
- **Coming from the Azure AD B2C helper plugin:** the first time the plugin reads this list and
  has never had one saved, it copies the parameters that plugin keeps in the core settings
  (`oidc` / `wellknown_params`), once. The copy is recorded, so emptying the list later is not
  undone. The other plugin's data is left as it is, and it can stay installed.

## Extra authorization parameters

Some providers read extra query parameters on the authorization request, the address the browser
is sent to for the login. Azure AD B2C, for example, takes `authLogin=lumo` there to pick a
federated identity provider on its custom policy page. **Extra authorization parameters** takes
one `name=value` per line, with the same rules as the discovery list (name 1 to 64 letters, digits,
underscores, dots or hyphens; value not empty, at most 512 characters; each name once; at most 20
lines). An invalid line blocks the whole save and the screen shows its line number.

- The parameters are sent with the authorization request only, never with the discovery request.
  The discovery list and this list are separate, and nothing moves between them.
- **Refused names**, in any letter case, because the client sets them itself on every request:
  `client_id`, `redirect_uri`, `response_type`, `response_mode`, `scope`, `state`, `nonce`,
  `code_challenge`, `code_challenge_method`. Such a line is refused with its line number. Scopes
  have their own settings (core's additional scopes and the client ID option below).
- `prompt` is accepted, with a notice: it overrides the login prompt setting of the core OpenID
  Connect configuration (including "enforce login"), which is the preferred place for it.
- `p` is accepted with the same notice as in the discovery list: an Azure AD B2C policy belongs in
  the path of the Provider URL.
- An empty list sends nothing extra. The parameters are stored in the plugin's own settings.

**Migrating from the Azure AD B2C helper plugin.** Its core patch sent every parameter to both the
discovery request and the authorization request. ModernAuth keeps the two apart, so after the
automatic import into **Extra discovery parameters** (see above):

1. Open the plugin configuration, OpenID Connect section.
2. Move the parameters the identity provider expects on the authorization request into **Extra
   authorization parameters**, for example `authLogin=lumo` for Azure AD B2C. Leave in the discovery
   list only what the discovery request needs, if anything.
3. Tick **Add the client ID to the requested scopes**, which the old patch did not offer but Azure
   AD B2C needs to issue an access token for the application.
4. Save, then run **Check the OpenID Connect login**, and try a login.
5. Once ModernAuth handles the login, remove the old core patch. The import does not touch the
   helper plugin's data, so the plugin can stay installed until then.

## Client ID as scope

**Add the client ID to the requested scopes** (off by default) adds the client ID of the core
OpenID Connect settings to the scopes of the login request, as Azure AD B2C needs to issue an
access token for the application itself (the ID token only needs `openid`). It applies only while ModernAuth handles the login. The core settings are not changed, a
client ID already listed among core's additional scopes is not sent twice, and `openid` is sent
once.
