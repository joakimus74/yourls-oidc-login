# Security

Secrets stay in `user/config.php` or the environment. They are not written to the database or the admin page. No YOURLS user is created automatically. An identity must be allowlisted or linked by someone who is already signed in. The redirect URI is `YOURLS_SITE/yourls-loader.php?oidc=callback`. After success the browser is sent to `admin/index.php`. Google may publish token and key addresses on `oauth2.googleapis.com`, `www.googleapis.com`, and `openidconnect.googleapis.com` over HTTPS only.

## Reporting

Describe a problem privately to the maintainer of the install. Do not open a public issue that includes a working exploit, a live token, or a recovery code.
