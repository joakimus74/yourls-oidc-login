# External sign-in for YOURLS

Sign in with Google, Microsoft, Apple, GitHub, or any other provider that publishes an OpenID Connect discovery document. GitHub is not OpenID Connect; this plugin uses GitHub's OAuth API and accepts only a verified primary email.

An external identity never creates a YOURLS user. It can sign in only when an admin has allowlisted it, or when a signed-in user has linked it. Unverified email is ignored.

The normal password form stays available until a passkey or a linked identity exists. `define('YOURLS_PASSKEY_PASSWORD_LOGIN', true);` in `user/config.php` forces the password form back on. Disabling providers is refused when that would remove the last way in.

License: MIT. Token signatures use [firebase/php-jwt](https://github.com/googleapis/php-jwt) 7.2.2, BSD-3-Clause, in `vendor/`.

## Redirect URI

Register this exact address at every provider. For a site whose `YOURLS_SITE` is `https://example.com/s` it is:

```text
https://example.com/s/yourls-loader.php?oidc=callback
```

The address uses `yourls-loader.php` so a front page in redirect mode does not send the callback somewhere else.

The admin page shows the address for the current `YOURLS_SITE`. The plugin does not show client secrets.

## Secrets

Put secrets in `user/config.php` or in the environment. They are not saved in the database.

```php
define('YOURLS_OIDC_GOOGLE_CLIENT_ID', '');
define('YOURLS_OIDC_GOOGLE_CLIENT_SECRET', '');
define('YOURLS_OIDC_MICROSOFT_CLIENT_ID', '');
define('YOURLS_OIDC_MICROSOFT_CLIENT_SECRET', '');
define('YOURLS_OIDC_APPLE_CLIENT_ID', '');
define('YOURLS_OIDC_APPLE_TEAM_ID', '');
define('YOURLS_OIDC_APPLE_KEY_ID', '');
define('YOURLS_OIDC_APPLE_PRIVATE_KEY', '');
define('YOURLS_OIDC_GITHUB_CLIENT_ID', '');
define('YOURLS_OIDC_GITHUB_CLIENT_SECRET', '');
```

`YOURLS_OIDC_APPLE_PRIVATE_KEY` is the contents of the `.p8` file, or a path to that file outside the web root. For a custom provider whose id is `freja`, set `YOURLS_OIDC_SECRET_FREJA`. The client id for a custom provider is entered in the admin form. It is not a secret. Enable the provider only after the secret is present.

## Google

1. In Google Cloud Console, create an OAuth client of type Web application.
2. Add the redirect URI above under Authorized redirect URIs.
3. Scopes used here are `openid`, `email`, and `profile`.
4. Copy the client id and client secret into the constants above.
5. Enable Google on the External sign-in admin page.

There is no separate fee for the sign-in itself. A Google Cloud project is required.

## Microsoft

1. In the Microsoft Entra admin center, register an application.
2. Supported account types: accounts in any organizational directory and personal Microsoft accounts. That is the `common` issuer, so both work and school accounts and personal accounts can sign in.
3. Add the redirect URI as a Web platform.
4. Create a client secret and copy the application (client) id and the secret into the constants above.
5. Scopes used here are `openid`, `email`, and `profile`.
6. Enable Microsoft on the admin page.

App registration for this sign-in flow does not require a paid Entra ID plan. The token issuer is the tenant id inside the token, not the word `common`.

## Apple

1. Join the Apple Developer Program. It is a paid membership. Apple publishes the current fee on its developer site; as of 2026 it is 99 USD per year. Confirm the current fee before paying.
2. Create a Services ID. That value is `YOURLS_OIDC_APPLE_CLIENT_ID`.
3. Enable Sign in with Apple for the Services ID and register the redirect URI as the return URL.
4. Create a Sign in with Apple key, download the `.p8` file once, and note the key id and the team id.
5. Scopes are `openid`, `email`, and `name`. Apple sends the name only on the first approval. This plugin stores it then. Later sign-ins do not include the name.
6. Enable Apple on the admin page.

Apple uses `response_mode=form_post`. The redirect URI must accept a POST.

## GitHub

1. In GitHub, open Settings, Developer settings, OAuth Apps, and create an application.
2. Set the authorization callback URL to the redirect URI above.
3. Scopes requested are `read:user` and `user:email`.
4. Copy the client id and client secret into the constants above.
5. Enable GitHub on the admin page.

Creating an OAuth app is free. Only a verified primary email can match an email allowlist entry. The GitHub user id can be allowlisted on its own.

## Another provider

Add a provider on the admin page with a short id, a label, and the issuer URL from its discovery document (`https://issuer.example/.well-known/openid-configuration`). A national eID such as Freja eID can be added this way when the provider gives you an OpenID Connect issuer, a client id, and a client secret. Put the secret in `YOURLS_OIDC_SECRET_` plus the id, with hyphens written as underscores.

## Allow and link

An allowlist entry is a provider plus a subject, or a provider plus an email address, and an existing YOURLS username. Email is used only when the provider says it is verified. Linking from the admin page, while signed in, binds the account you approve in the browser. Users can review and unlink identities. The last way in cannot be removed while password sign-in is off and the user has no passkey.

## Buttons and contrast

The buttons say “Sign in with Google”, “Sign in with Microsoft”, “Sign in with Apple”, and “Sign in with GitHub”, including the Swedish “Logga in med …”. Apple’s black button and GitHub’s black button meet the 7:1 contrast used by the other plugins. Google’s usual blue `#1a73e8` is about 4.5:1 on white, and Microsoft’s gray wordmark `#5e5e5e` is about 6.5:1, so those two colours are not used for text. Google uses `#0d47a1` with white text. Microsoft uses near-black text on white. The multicolour logos are omitted so the name does not depend on a low-contrast picture. Focus is a 3px outline, white on the dark buttons.

## With AI Connector

`list_oidc_providers` and `list_oidc_links` are read-only and do not return secrets. `add_oidc_allow` and `set_oidc_provider` change settings and are not destructive. `unlink_oidc_identity` and `remove_oidc_allow` are destructive and are refused when they would lock sign-in. Creating the provider application still happens in the provider’s own console.

Requires YOURLS 1.10.5 or newer and PHP 8.1 or newer. To upgrade, replace this folder. Settings stay in the database. Deactivating does not delete them. 


## Upgrade and uninstall

Replace this directory, or pull the latest commit, to upgrade. When this plugin needs a library, `vendor/` is already included. Settings stay in the YOURLS database. Deactivating or deleting the plugin does not delete those settings. If password sign-in was turned off, put `define('YOURLS_PASSKEY_PASSWORD_LOGIN', true);` in `user/config.php` before removing [Passkeys](https://github.com/joakimus74/yourls-passkeys), or deactivate that plugin and the password form returns.

## Security

Secrets stay in `user/config.php` or the environment. They are not written to the database or the admin page. No YOURLS user is created automatically. An identity must be allowlisted or linked by someone who is already signed in. The redirect URI is `YOURLS_SITE/yourls-loader.php?oidc=callback`. After success the browser is sent to `admin/index.php`. Google may publish token and key addresses on `oauth2.googleapis.com`, `www.googleapis.com`, and `openidconnect.googleapis.com` over HTTPS only.

Report a vulnerability privately to the maintainer of the install. Do not open a public issue that includes a working exploit, a live token, or a recovery code. See [SECURITY.md](SECURITY.md).

## Accessibility

Pages this plugin renders aim at WCAG 2.2 AAA for contrast, target size, and keyboard use, and at least AA elsewhere. Text, buttons, and links it colours are at least 7:1. Focus is a 3px outline. Action controls are at least 44px on the short side. Errors are exposed as alerts. This is not a certificate for unmodified YOURLS admin screens.

## Other plugins

- [AI Connector](https://github.com/joakimus74/yourls-ai-connector)
- [QR Styles](https://github.com/joakimus74/yourls-qr-styles)
- [Affiliate Switch](https://github.com/joakimus74/yourls-affiliate-switch)
- [Front Page & Themes](https://github.com/joakimus74/yourls-front-themes)
- [Passkeys](https://github.com/joakimus74/yourls-passkeys)
- [Link check](https://github.com/joakimus74/yourls-link-checker)
- [Hide Version](https://github.com/joakimus74/yourls-hide-version)

## Svenska

Extern inloggning lägger till Google, Microsoft, Apple, GitHub och andra leverantörer med OpenID Connect. GitHub använder OAuth och bara en verifierad primär e-postadress. Inget YOURLS-konto skapas automatiskt.

Omdirigeringsadressen för `https://example.com/s` är `https://example.com/s/yourls-loader.php?oidc=callback`. Den går via `yourls-loader.php` så att en startsida i omdirigeringsläge inte skickar bort återanropet. Stegen för Google, Microsoft, Apple och GitHub i det engelska avsnittet ovan är desamma. Hemligheter läggs i `user/config.php`, inte i databasen. Adminsidan visar bara om en leverantör är konfigurerad och vilken adress som ska registreras.

Google: skapa en OAuth-klient av typen webbapp i Google Cloud Console. Omfattningar är `openid`, `email` och `profile`. Ingen separat avgift för själva inloggningen.

Microsoft: registrera en app i Entra och välj både arbets- och skolkonton och personliga konton. Lägg till adressen som webbplattform. Ingen betald Entra-plan krävs för den här inloggningen.

Apple: kräver Apple Developer Program, som är betalt. Avgiften publiceras av Apple och var 99 USD per år 2026. Kontrollera aktuell avgift. Services ID är klient-id. Namnet skickas bara första gången. Svaret är `form_post`.

GitHub: skapa en OAuth-app under utvecklarinställningar. Det är gratis. Omfattningar är `read:user` och `user:email`.

En egen leverantör, till exempel Freja eID om de ger en discovery-adress, läggs till i admin. Hemligheten sätts som `YOURLS_OIDC_SECRET_` plus id.

Lösenordsinloggning kan inte stängas av förrän en lösennyckel eller en kopplad identitet finns. `YOURLS_PASSKEY_PASSWORD_LOGIN` tvingar lösenordet på igen. Sista vägen in kan inte stängas av.

Knapparna följer leverantörernas formulering. Googles vanliga blå och Microsofts grå når inte 7:1, så de används inte som textfärg. Fokus är en 3 pixlar tjock kontur.

## How AI was used

This plugin was built with heavy AI assistance, using Cursor cloud agents between November and December 2026. The exact model version for each change was not recorded. I (Joakim Uppsäll-Sjögren) decided what it should do, wrote the requirements, including the accessibility goals, and tested it on my own live YOURLS install. Most of the code, tests and documentation were written by the AI agents, which is why the commits are by `Cursor Agent`. Every change was checked against the automated tests before it was published.

If you find a bug or a security issue, please open an issue.
