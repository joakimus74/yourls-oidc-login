# External sign-in for YOURLS

🇸🇪 [Svensk version längre ner](#svenska)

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

The admin page shows the address for the current `YOURLS_SITE` and whether a provider is configured. The plugin does not show client secrets.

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

## How AI was used

This plugin was built with heavy AI assistance, using Cursor cloud agents between November and December 2026. The exact model version for each change was not recorded. I (Joakim Uppsäll-Sjögren) decided what it should do, wrote the requirements, including the accessibility goals, and tested it on my own live YOURLS install. Most of the code, tests and documentation were written by the AI agents, which is why the commits are by `Cursor Agent`. Every change was checked against the automated tests before it was published.

If you find a bug or a security issue, please open an issue.

---
<a id="svenska"></a>
## Svenska

Extern inloggning lägger till Google, Microsoft, Apple, GitHub och andra leverantörer som publicerar ett OpenID Connect discovery-dokument. GitHub är inte OpenID Connect. Tillägget använder GitHubs OAuth-API och bara en verifierad primär e-postadress.

Inget YOURLS-konto skapas automatiskt. En extern identitet kan bara logga in om en admin har tillåtit den, eller om en inloggad användare har kopplat den. Overifierad e-post ignoreras.

Lösenordsinloggning kan inte stängas av förrän en lösennyckel eller en kopplad identitet finns. `define('YOURLS_PASSKEY_PASSWORD_LOGIN', true);` i `user/config.php` tvingar lösenordet på igen. Det går inte att stänga av leverantörer om det tar bort sista vägen in.

Licens: MIT. Tokensignaturer använder [firebase/php-jwt](https://github.com/googleapis/php-jwt) 7.2.2, BSD-3-Clause, i `vendor/`.

### Omdirigeringsadress

Registrera den här adressen exakt hos varje leverantör. För en webbplats där `YOURLS_SITE` är `https://example.com/s` är adressen:

```text
https://example.com/s/yourls-loader.php?oidc=callback
```

Den går via `yourls-loader.php` så att en startsida i omdirigeringsläge inte skickar bort återanropet.

Adminsidan visar bara adressen för aktuell `YOURLS_SITE` och om en leverantör är konfigurerad. Tillägget visar inte klienthemligheter.

### Hemligheter

Lägg hemligheter i `user/config.php` eller i miljön. De sparas inte i databasen.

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

`YOURLS_OIDC_APPLE_PRIVATE_KEY` är innehållet i `.p8`-filen, eller en sökväg till den filen utanför webbroten. För en egen leverantör med id `freja`, sätt `YOURLS_OIDC_SECRET_FREJA`. Klient-id för en egen leverantör skrivs i adminformuläret. Det är inte en hemlighet. Aktivera leverantören först när hemligheten finns.

### Google

1. Skapa en OAuth-klient av typen webbapp i Google Cloud Console.
2. Lägg till omdirigeringsadressen ovan under Authorized redirect URIs.
3. Omfattningar är `openid`, `email` och `profile`.
4. Kopiera klient-id och klienthemlighet till konstanterna ovan.
5. Aktivera Google på adminsidan för extern inloggning.

Ingen separat avgift för själva inloggningen. Ett Google Cloud-projekt krävs.

### Microsoft

1. Registrera en app i Microsoft Entra admin center.
2. Kontotyper som stöds: konton i valfri organisationskatalog och personliga Microsoft-konton. Det är utfärdaren `common`, så både arbets- och skolkonton och personliga konton kan logga in.
3. Lägg till adressen som webbplattform.
4. Skapa en klienthemlighet och kopiera applikationens (klientens) id och hemligheten till konstanterna ovan.
5. Omfattningar är `openid`, `email` och `profile`.
6. Aktivera Microsoft på adminsidan.

Ingen betald Entra ID-plan krävs för den här inloggningen. Tokenutfärdaren är tenant-id inuti token, inte ordet `common`.

### Apple

1. Gå med i Apple Developer Program. Det är betalt. Avgiften publiceras av Apple på deras utvecklarsajt. År 2026 är den 99 USD per år. Kontrollera aktuell avgift innan du betalar.
2. Skapa ett Services ID. Det värdet är `YOURLS_OIDC_APPLE_CLIENT_ID`.
3. Aktivera Sign in with Apple för Services ID och registrera omdirigeringsadressen som returadress.
4. Skapa en Sign in with Apple-nyckel, ladda ner `.p8`-filen en gång, och notera nyckel-id och team-id.
5. Omfattningar är `openid`, `email` och `name`. Namnet skickas bara vid första godkännandet. Tillägget sparar det då. Senare inloggningar innehåller inte namnet.
6. Aktivera Apple på adminsidan.

Apple använder `response_mode=form_post`. Omdirigeringsadressen måste ta emot en POST.

### GitHub

1. Öppna Settings, Developer settings, OAuth Apps i GitHub och skapa en app.
2. Sätt authorization callback URL till omdirigeringsadressen ovan.
3. Omfattningar är `read:user` och `user:email`.
4. Kopiera klient-id och klienthemlighet till konstanterna ovan.
5. Aktivera GitHub på adminsidan.

Det är gratis att skapa en OAuth-app. Bara en verifierad primär e-postadress kan matcha en e-postadress i tillåtelselistan. GitHubs användar-id kan tillåtas för sig.

### En annan leverantör

Lägg till en leverantör på adminsidan med ett kort id, en etikett och utfärdaradressen från discovery-dokumentet (`https://issuer.example/.well-known/openid-configuration`). En nationell e-legitimation som Freja eID kan läggas till så när leverantören ger dig en OpenID Connect-utfärdare, ett klient-id och en klienthemlighet. Hemligheten sätts som `YOURLS_OIDC_SECRET_` plus id, med bindestreck skrivna som understreck.

### Tillåt och koppla

En post i tillåtelselistan är en leverantör plus ett subject, eller en leverantör plus en e-postadress, och ett befintligt YOURLS-användarnamn. E-post används bara när leverantören säger att den är verifierad. Koppling från adminsidan, när du är inloggad, binder kontot du godkänner i webbläsaren. Användare kan se och koppla loss identiteter. Sista vägen in kan inte tas bort när lösenordsinloggning är av och användaren inte har en lösennyckel.

### Knappar och kontrast

Knapparna säger “Sign in with Google”, “Sign in with Microsoft”, “Sign in with Apple” och “Sign in with GitHub”, och på svenska “Logga in med …”. Knapparna följer leverantörernas formulering. Apples svarta knapp och GitHubs svarta knapp klarar kontrasten 7:1 som de andra tilläggen använder. Googles vanliga blå `#1a73e8` är ungefär 4.5:1 på vitt, och Microsofts grå ordmärke `#5e5e5e` är ungefär 6.5:1, så de färgerna används inte som textfärg. Google använder `#0d47a1` med vit text. Microsoft använder nästan svart text på vitt. De flerfärgade logotyperna är borttagna så att namnet inte beror på en bild med låg kontrast. Fokus är en 3px tjock kontur, vit på de mörka knapparna.

### Med AI Connector

`list_oidc_providers` och `list_oidc_links` är skrivskyddade och lämnar inte ut hemligheter. `add_oidc_allow` och `set_oidc_provider` ändrar inställningar och tar inte bort något. `unlink_oidc_identity` och `remove_oidc_allow` tar bort något och nekas om de skulle låsa inloggningen. Appen hos leverantören skapas fortfarande i leverantörens egen konsol.

Kräver YOURLS 1.10.5 eller nyare och PHP 8.1 eller nyare. För att uppgradera, byt ut den här mappen. Inställningarna ligger kvar i databasen. Inaktivering tar inte bort dem.

### Uppgradering och avinstallation

Byt ut den här mappen, eller hämta senaste commit, för att uppgradera. När tillägget behöver ett bibliotek finns `vendor/` redan med. Inställningarna ligger kvar i YOURLS-databasen. Inaktivering eller borttagning av tillägget tar inte bort de inställningarna. Om lösenordsinloggning har stängts av, lägg `define('YOURLS_PASSKEY_PASSWORD_LOGIN', true);` i `user/config.php` innan du tar bort [Passkeys](https://github.com/joakimus74/yourls-passkeys), eller inaktivera det tillägget så kommer lösenordsformuläret tillbaka.

### Säkerhet

Hemligheter ligger i `user/config.php` eller i miljön. De skrivs inte till databasen eller adminsidan. Inget YOURLS-konto skapas automatiskt. En identitet måste vara tillåten eller kopplad av någon som redan är inloggad. Omdirigeringsadressen är `YOURLS_SITE/yourls-loader.php?oidc=callback`. Efter lyckad inloggning skickas webbläsaren till `admin/index.php`. Google kan publicera adresser för token och nycklar på `oauth2.googleapis.com`, `www.googleapis.com` och `openidconnect.googleapis.com`, bara över HTTPS.

Rapportera en sårbarhet privat till den som sköter installationen. Öppna inte en publik issue som innehåller ett fungerande exploit, en aktiv token eller en återställningskod. Se [SECURITY.md](SECURITY.md).

### Tillgänglighet

Sidor som tillägget visar siktar på WCAG 2.2 AAA för kontrast, målstorlek och tangentbord, och minst AA i övrigt. Text, knappar och länkar som det färgar har minst 7:1. Fokus är en 3px tjock kontur. Kontroller som utför en åtgärd är minst 44px på den korta sidan. Fel visas som alerts. Det här är inte ett certifikat för YOURLS egna adminsidor som inte har ändrats.

### Andra tillägg

- [AI Connector](https://github.com/joakimus74/yourls-ai-connector)
- [QR Styles](https://github.com/joakimus74/yourls-qr-styles)
- [Affiliate Switch](https://github.com/joakimus74/yourls-affiliate-switch)
- [Front Page & Themes](https://github.com/joakimus74/yourls-front-themes)
- [Passkeys](https://github.com/joakimus74/yourls-passkeys)
- [Link check](https://github.com/joakimus74/yourls-link-checker)
- [Hide Version](https://github.com/joakimus74/yourls-hide-version)

### Så användes AI

Det här tillägget byggdes med mycket hjälp av AI, med Cursors molnagenter mellan november och december 2026. Exakt vilken modellversion som användes för varje ändring sparades inte. Jag (Joakim Uppsäll-Sjögren) bestämde vad det skulle göra, skrev kraven, bland annat målen för tillgänglighet, och testade det på min egen YOURLS-installation som är i drift. Det mesta av koden, testerna och dokumentationen skrevs av AI-agenterna. Därför står commitarna på `Cursor Agent`. Varje ändring kontrollerades mot de automatiska testerna innan den publicerades.

Om du hittar ett fel eller ett säkerhetsproblem, öppna gärna en issue.
