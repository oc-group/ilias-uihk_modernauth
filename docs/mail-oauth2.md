# OAuth2 SMTP mail transport

## Microsoft 365 prerequisites

These steps are done in Microsoft, usually by whoever administers the tenant, before the plugin is configured. The order matters: each error only shows once the previous step is cleared.

1. **App registration with API permissions.** In Entra ID, create an app registration and give it this permission (`API permissions` -> `Add a permission` -> `APIs my organization uses` -> `Office 365 Exchange Online`):

   | API | Permission | Type | Consent |
   |---|---|---|---|
   | Office 365 Exchange Online | `SMTP.SendAsApp` | **Application** (not Delegated) | Admin consent granted for the tenant |

   No Microsoft Graph permission (for example `Mail.Send`) is needed: the plugin sends over SMTP, not through Graph. It requests the token with the scope `https://outlook.office365.com/.default`, which carries the permissions granted above.
2. **Security defaults.** The tenant's security defaults must not block the app's access. Agree with whoever manages the tenant's security on how to allow it.
3. **SMTP AUTH for the tenant**, in Exchange Online PowerShell:

   ```
   Set-TransportConfig -SmtpClientAuthenticationDisabled $false
   ```
4. **SMTP AUTH for the sending mailbox**:

   ```
   Set-CASMailbox -Identity <mailbox> -SmtpClientAuthenticationDisabled $false
   ```
5. **Service principal in Exchange Online.** Register the app there. The `ObjectId` is the one of the Enterprise Application, not the one of the app registration:

   ```
   New-ServicePrincipal -AppId <client id> -ObjectId <enterprise application object id>
   ```
6. **Mailbox permissions for that service principal** on the sending mailbox: `Add-MailboxPermission` with `-AccessRights FullAccess`. `Add-RecipientPermission` with `-AccessRights SendAs` is needed only when ILIAS's system sender address (see the prerequisite below) differs from the sending mailbox; it is harmless when the two match.

*Abbreviations: SMTP AUTH = SMTP authentication; SMTP = mail sending protocol.*

You need four values for the configuration below: Tenant ID, Client ID, client secret (the value, not the secret's ID) and the address of the sending mailbox.

Go to `Administration` -> `Extending ILIAS` -> `Plugins` -> `ModernAuth` -> `Configure`.

Choose the provider, then fill in the Microsoft fields:

- **Tenant ID**: the Entra ID (Azure AD) tenant that hosts the app registration.
- **Client ID**: the app registration's application (client) ID.
- **Client secret**: the app registration's client secret. It is encrypted at rest and is
  never shown again once saved; leave the field unchanged to keep the secret already stored.
- **Sending mailbox**: the mailbox address ILIAS authenticates as and sends from.

Use the **Send test message** button of the form (shown once a provider is saved) to verify the configuration; it sends a message to
the currently logged-in administrator's own address.

**Prerequisite:** ILIAS's own system sender address (`Administration` -> `Communication` -> `Mail` -> `Settings` -> `External`,
section "System E-Mails", field "Sender E-Mail (From)") must match the configured sending mailbox, or be an address that mailbox
has Send As rights on. Every outgoing mail carries the system sender as its From header; the
configured mailbox only authenticates the connection. A mismatch is rejected or spam-flagged by
providers such as Microsoft 365. The configuration screen warns when the two addresses differ.
