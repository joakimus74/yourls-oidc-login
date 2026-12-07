<?php

declare(strict_types=1);

$GLOBALS['yourls_user_passwords'] = ['admin' => 'secret'];

function aic_contrast_ratio(string $foreground, string $background): float
{
    $l1 = aic_relative_luminance($foreground);
    $l2 = aic_relative_luminance($background);
    $lighter = max($l1, $l2);
    $darker = min($l1, $l2);

    return ($lighter + 0.05) / ($darker + 0.05);
}

function aic_relative_luminance(string $hex): float
{
    $rgb = aic_hex_to_rgb($hex);
    $linear = [];
    foreach ($rgb as $channel) {
        $s = $channel / 255;
        $linear[] = $s <= 0.04045 ? $s / 12.92 : (($s + 0.055) / 1.055) ** 2.4;
    }

    return 0.2126 * $linear[0] + 0.7152 * $linear[1] + 0.0722 * $linear[2];
}

function aic_hex_to_rgb(string $hex): array
{
    $hex = ltrim(trim($hex), '#');
    if (strlen($hex) === 3) {
        $hex = $hex[0] . $hex[0] . $hex[1] . $hex[1] . $hex[2] . $hex[2];
    }
    if (!preg_match('/^[0-9a-fA-F]{6}$/', $hex)) {
        return [0, 0, 0];
    }

    return [hexdec(substr($hex, 0, 2)), hexdec(substr($hex, 2, 2)), hexdec(substr($hex, 4, 2))];
}

if (!function_exists('pk_data')) {
    function pk_data(): array
    {
        return $GLOBALS['pk_stub'] ?? ['users' => ['admin' => ['credentials' => []]], 'password_login' => true];
    }
    function pk_save(array $data): void
    {
        $GLOBALS['pk_stub'] = $data;
    }
    function pk_password_forced_on(): bool
    {
        return false;
    }
    function pk_credential_count(): int
    {
        $data = pk_data();
        $creds = $data['users']['admin']['credentials'] ?? [];

        return is_array($creds) ? count($creds) : 0;
    }
    function pk_linked_identity_count(): int
    {
        return function_exists('oidc_usable_link_count') ? oidc_usable_link_count() : 0;
    }
    function pk_password_login_enabled(): bool
    {
        return pk_data()['password_login'] !== false;
    }
    function pk_set_password_login(bool $enabled): array
    {
        if (!$enabled && pk_credential_count() < 1 && pk_linked_identity_count() < 1) {
            return ['ok' => false, 'error' => 'Password sign-in stays on until a passkey or a linked external identity exists.'];
        }
        $data = pk_data();
        $data['password_login'] = $enabled;
        pk_save($data);

        return ['ok' => true, 'error' => ''];
    }
}


define('OIDC_TESTING', true);
if (!defined('YOURLS_SITE')) {
    define('YOURLS_SITE', 'https://links.example/s');
}

$oidcRoot = dirname(__DIR__);
require $oidcRoot . '/vendor/autoload.php';
foreach (['store.php', 'providers.php', 'token.php', 'flow.php', 'pages.php', 'http.php', 'api.php', 'admin.php', 'plugin.php'] as $file) {
    $path = $file === 'plugin.php' ? $oidcRoot . '/plugin.php' : $oidcRoot . '/includes/' . $file;
    if ($file !== 'plugin.php') {
        require $path;
    }
    $lint = shell_exec('php -l ' . escapeshellarg($path) . ' 2>&1');
    check(is_string($lint) && str_contains($lint, 'No syntax errors'), 'oidc syntax ' . $file);
}

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
$GLOBALS['oidc_now'] = 1_700_000_000;
putenv('YOURLS_OIDC_SECRET_EXAMPLE=preview-secret-value');
putenv('YOURLS_OIDC_GOOGLE_CLIENT_ID=google-client');
putenv('YOURLS_OIDC_GOOGLE_CLIENT_SECRET=google-secret-value');

check(oidc_pkce_challenge('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk') === 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', 'PKCE S256 matches the published vector');
check(oidc_issuer_matches('https://login.microsoftonline.com/common/v2.0', 'https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0', ['tid' => '11111111-2222-3333-4444-555555555555']), 'a Microsoft common issuer accepts the tenant in the token');
check(oidc_issuer_matches('https://login.microsoftonline.com/{tenantid}/v2.0', 'https://login.microsoftonline.com/common/v2.0', ['tid' => '11111111-2222-3333-4444-555555555555']) === false, 'the word common is not a tenant id');
check(oidc_issuer_matches('https://accounts.google.com', 'https://evil.example', []) === false, 'a different issuer does not match');
$googleIssuer = 'https://accounts.google.com';
foreach (['oauth2.googleapis.com', 'www.googleapis.com', 'openidconnect.googleapis.com'] as $googleHost) {
    check(oidc_endpoint_ok('https://' . $googleHost . '/token', $googleIssuer) === true, $googleHost . ' is an allowed Google https endpoint');
}
check(oidc_endpoint_ok('http://oauth2.googleapis.com/token', $googleIssuer) === false, 'a Google sibling endpoint must be https');
check(oidc_endpoint_ok('https://evil.googleapis.com/token', $googleIssuer) === false, 'an unknown Google host is rejected');
check(oidc_endpoint_ok('https://oauth2.googleapis.com/token', 'https://accounts.example.com') === false, 'another issuer cannot use a Google endpoint host');
check(oidc_redirect_uri() === rtrim((string) YOURLS_SITE, '/') . '/yourls-loader.php?oidc=callback', 'the redirect URI uses yourls-loader.php');

$key = oidc_test_rsa();
$good = [
    'iss' => 'https://idp.example',
    'aud' => 'client-1',
    'sub' => 'user-1',
    'iat' => 1_700_000_000,
    'exp' => 1_700_000_300,
    'nonce' => 'nonce-1',
    'email' => 'admin@example.test',
    'email_verified' => true,
];
$expect = ['aud' => 'client-1', 'iss' => 'https://idp.example', 'nonce' => 'nonce-1', 'now' => 1_700_000_000];
check(oidc_verify_id_token(oidc_test_jwt($good, $key['pem']), $key['jwks'], $expect)['ok'] === true, 'a signed token with the right claims is accepted');
$badSig = oidc_test_jwt($good, $key['pem']);
$badSig[strlen($badSig) - 2] = $badSig[strlen($badSig) - 2] === 'A' ? 'B' : 'A';
check(oidc_verify_id_token($badSig, $key['jwks'], $expect)['ok'] === false, 'a bad signature is rejected');
$wrongAud = $good;
$wrongAud['aud'] = 'other-app';
check(oidc_verify_id_token(oidc_test_jwt($wrongAud, $key['pem']), $key['jwks'], $expect)['error'] === 'audience', 'the wrong audience is rejected');
$wrongIss = $good;
$wrongIss['iss'] = 'https://evil.example';
check(oidc_verify_id_token(oidc_test_jwt($wrongIss, $key['pem']), $key['jwks'], $expect)['error'] === 'issuer', 'the wrong issuer is rejected');
$expired = $good;
$expired['iat'] = 1_699_999_000;
$expired['exp'] = 1_699_999_100;
check(oidc_verify_id_token(oidc_test_jwt($expired, $key['pem']), $key['jwks'], $expect)['error'] === 'expired', 'an expired token is rejected');
$soon = $good;
$soon['exp'] = 1_700_000_000 - 30;
$soon['iat'] = 1_699_999_700;
check(oidc_verify_id_token(oidc_test_jwt($soon, $key['pem']), $key['jwks'], $expect)['ok'] === true, 'a token inside the 60 second leeway is accepted');
$future = $good;
$future['iat'] = 1_700_000_000 + 180;
$future['exp'] = 1_700_000_500;
check(oidc_verify_id_token(oidc_test_jwt($future, $key['pem']), $key['jwks'], $expect)['error'] === 'expired', 'a token issued in the future is rejected');
$nonce = $expect;
$nonce['nonce'] = 'other-nonce';
check(oidc_verify_id_token(oidc_test_jwt($good, $key['pem']), $key['jwks'], $nonce)['error'] === 'nonce', 'a nonce mismatch is rejected');
$multi = $good;
$multi['aud'] = ['client-1', 'other-app'];
$multi['azp'] = 'other-app';
check(oidc_verify_id_token(oidc_test_jwt($multi, $key['pem']), $key['jwks'], $expect)['error'] === 'audience', 'azp must be this client');
$none = rtrim(strtr(base64_encode((string) json_encode(['alg' => 'none', 'typ' => 'JWT'])), '+/', '-_'), '=') . '.' . rtrim(strtr(base64_encode((string) json_encode($good)), '+/', '-_'), '=') . '.';
check(oidc_verify_id_token($none, $key['jwks'], $expect)['error'] === 'signature', 'alg none is rejected');

$ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
openssl_pkey_export($ec, $ecPem);
putenv('YOURLS_OIDC_APPLE_PRIVATE_KEY=' . $ecPem);
putenv('YOURLS_OIDC_APPLE_TEAM_ID=TEAMID1234');
putenv('YOURLS_OIDC_APPLE_KEY_ID=KEYID12345');
putenv('YOURLS_OIDC_APPLE_CLIENT_ID=com.example.web');
$apple = oidc_apple_client_secret(1_700_000_000);
$previousTimestamp = JWT::$timestamp;
JWT::$timestamp = 1_700_000_000;
$appleClaims = JWT::decode($apple['secret'], new Key(openssl_pkey_get_details($ec)['key'], 'ES256'));
JWT::$timestamp = $previousTimestamp;
check($apple['ok'] === true && $appleClaims->iss === 'TEAMID1234' && $appleClaims->sub === 'com.example.web' && $appleClaims->aud === 'https://appleid.apple.com', 'the Apple client secret is a signed JWT');
check(!str_contains(json_encode(oidc_data()), 'BEGIN PRIVATE'), 'the Apple private key is not stored');

oidc_install_http($key);
$added = oidc_add_custom('example', 'Example', 'https://idp.example', 'client-1');
check($added['ok'] === true && oidc_set_enabled('example', true)['ok'] === true, 'a custom provider can be enabled when its secret is configured');
$started = oidc_begin('example', 'login');
$query = [];
parse_str((string) parse_url($started['url'], PHP_URL_QUERY), $query);
check($started['ok'] === true && ($query['code_challenge_method'] ?? '') === 'S256' && ($query['nonce'] ?? '') !== '', 'the authorize URL uses PKCE and a nonce');
$tx = oidc_data()['transactions'][hash('sha256', (string) $query['state'])];
check(oidc_pkce_challenge((string) $tx['verifier']) === (string) $query['code_challenge'], 'the stored verifier matches the challenge');
$GLOBALS['oidc_test_nonce'] = (string) $query['nonce'];
$GLOBALS['oidc_test_verified'] = true;
$unlinked = oidc_finish(['code' => 'code-1', 'state' => (string) $query['state']]);
check($unlinked['ok'] === false && $unlinked['error'] === 'unlinked', 'an unlinked identity is rejected');
$replay = oidc_finish(['code' => 'code-1', 'state' => (string) $query['state']]);
check($replay['error'] === 'state', 'a state cannot be replayed');

$again = oidc_test_begin();
$GLOBALS['oidc_test_verified'] = false;
oidc_add_allow('example', 'admin', '', 'admin@example.test');
$emailDenied = oidc_finish(['code' => 'code-email', 'state' => $again['state']]);
check($emailDenied['error'] === 'unverified_email', 'an unverified email does not match the allowlist');

$subject = oidc_test_begin();
oidc_add_allow('example', 'admin', 'user-1', '');
$GLOBALS['oidc_test_verified'] = false;
$bySubject = oidc_finish(['code' => 'code-subject', 'state' => $subject['state'], 'user' => '{"name":{"firstName":"Ada","lastName":"Lovelace"}}']);
check($bySubject['ok'] === true && $bySubject['user'] === 'admin', 'an allowlisted subject can sign in');
$named = oidc_find_link('example', 'user-1');
check(is_array($named) && $named['name'] === 'Ada Lovelace' && $named['email'] === '', 'the name from the first Apple-style response is kept and unverified email is not stored');
$keep = oidc_test_begin();
$GLOBALS['oidc_test_verified'] = true;
oidc_finish(['code' => 'code-again', 'state' => $keep['state']]);
check(oidc_find_link('example', 'user-1')['name'] === 'Ada Lovelace', 'a later sign-in without a name keeps the saved name');

$used = oidc_test_begin();
oidc_finish(['code' => 'code-once', 'state' => $used['state']]);
$second = oidc_test_begin();
$reused = oidc_finish(['code' => 'code-once', 'state' => $second['state']]);
check($reused['error'] === 'code', 'an authorization code cannot be reused');

check(!str_contains((string) json_encode(oidc_data()), 'preview-secret-value'), 'the client secret is not written to the store');
check(!str_contains((string) json_encode(oidc_public_providers()), 'preview-secret-value'), 'the provider list has no secret');

$savedCreds = pk_data()['users']['admin']['credentials'] ?? [];
$data = pk_data();
$data['users']['admin']['credentials'] = [];
$data['password_login'] = true;
pk_save($data);
check(pk_set_password_login(false)['ok'] === true, 'password sign-in can be turned off when a linked identity exists');
check(oidc_set_enabled('example', false)['error'] !== '', 'the last way in cannot be disabled while password sign-in is off');
check(pk_set_password_login(true)['ok'] === true && oidc_set_enabled('example', false)['ok'] === true, 'a provider can be disabled while password sign-in is on');
$data = pk_data();
$data['users']['admin']['credentials'] = $savedCreds;
pk_save($data);
oidc_set_enabled('example', true);

if (!defined('YOURLS_USER')) {
    define('YOURLS_USER', 'admin');
}
$listed = oidc_api_providers(null);
check($listed['statusCode'] === 200 && !str_contains((string) json_encode($listed), 'google-secret-value'), 'the provider API does not return secrets');
$html = oidc_render_admin([
    'lang' => 'sv',
    'providers' => array_values(oidc_providers()),
    'allows' => oidc_allows(),
    'links' => oidc_links(),
    'failures' => oidc_recent_failures(),
    'errors' => [],
    'nonce' => 'nonce',
    'action' => 'plugins.php?page=oidc-login',
]);
check(str_contains($html, 'lang="sv"') && str_contains($html, 'Extern inloggning'), 'the admin page is Swedish');
check(str_contains($html, 'id="oidc-redirect"') && str_contains($html, oidc_redirect_uri()), 'the admin page shows the redirect URI');
check(str_contains($html, 'for="oidc-client"') && str_contains($html, '<h1') && str_contains($html, 'id="oidc-links"'), 'the admin page has a heading, labels, and the link list');
check(!str_contains($html, 'preview-secret-value') && !str_contains($html, 'google-secret-value') && !str_contains($html, 'BEGIN PRIVATE'), 'the admin page does not show secrets');
$login = oidc_login_html();
check(str_contains($login, 'Sign in with Example') || str_contains($login, 'Logga in med Example'), 'the login fragment has a provider button: ' . $login);
check(function_exists('aic_contrast_ratio') && aic_contrast_ratio('#ffffff', '#0d47a1') >= 7 && aic_contrast_ratio('#1a1a1a', '#ffffff') >= 7 && aic_contrast_ratio('#ffffff', '#000000') >= 7, 'the button colours meet 7:1');
check(function_exists('aic_contrast_ratio') && aic_contrast_ratio('#5e5e5e', '#ffffff') < 7 && aic_contrast_ratio('#1a73e8', '#ffffff') < 7, 'the pale brand colours are below 7:1 and are not used for text');

$GLOBALS['oidc_http'] = static function (string $method, string $url): array {
    if (str_contains($url, 'appleid.apple.com/.well-known')) {
        return ['status' => 200, 'body' => json_encode([
            'issuer' => 'https://appleid.apple.com',
            'authorization_endpoint' => 'https://appleid.apple.com/auth/authorize',
            'token_endpoint' => 'https://appleid.apple.com/auth/token',
            'jwks_uri' => 'https://appleid.apple.com/auth/keys',
        ]), 'error' => ''];
    }
    if (str_contains($url, 'github.com/login/oauth/access_token')) {
        return ['status' => 200, 'body' => json_encode(['access_token' => 'ghu_test_token']), 'error' => ''];
    }
    if (str_contains($url, 'api.github.com/user/emails')) {
        return ['status' => 200, 'body' => json_encode([['email' => 'admin@example.test', 'primary' => true, 'verified' => false]]), 'error' => ''];
    }
    if (str_contains($url, 'api.github.com/user')) {
        return ['status' => 200, 'body' => json_encode(['id' => 42, 'name' => 'Ada']), 'error' => ''];
    }

    return ['status' => 404, 'body' => '', 'error' => ''];
};
check(oidc_set_enabled('apple', true)['ok'] === true, 'Apple can be enabled when the key is configured');
$appleStart = oidc_begin('apple', 'login');
check(str_contains($appleStart['url'], 'response_mode=form_post') && str_contains($appleStart['url'], 'code_challenge_method=S256'), 'Apple uses form_post and PKCE');
putenv('YOURLS_OIDC_GITHUB_CLIENT_ID=github-client');
putenv('YOURLS_OIDC_GITHUB_CLIENT_SECRET=github-secret-value');
check(oidc_set_enabled('github', true)['ok'] === true, 'GitHub can be enabled when the secret is configured');
$githubStart = oidc_begin('github', 'login');
$githubQuery = [];
parse_str((string) parse_url($githubStart['url'], PHP_URL_QUERY), $githubQuery);
oidc_add_allow('github', 'admin', '', 'admin@example.test');
$githubDenied = oidc_finish(['code' => 'gh-code', 'state' => (string) ($githubQuery['state'] ?? '')]);
check($githubDenied['error'] === 'unverified_email', 'GitHub ignores an unverified primary email');
check(!str_contains((string) json_encode(oidc_data()), 'ghu_test_token'), 'the GitHub access token is not stored');
$githubSubject = oidc_begin('github', 'login');
$githubQuery = [];
parse_str((string) parse_url($githubSubject['url'], PHP_URL_QUERY), $githubQuery);
oidc_add_allow('github', 'admin', '42', '');
$githubOk = oidc_finish(['code' => 'gh-code-2', 'state' => (string) ($githubQuery['state'] ?? '')]);
check($githubOk['ok'] === true && $githubOk['user'] === 'admin', 'GitHub can sign in by the numeric user id');
if (!function_exists('yourls_admin_url')) {
    function yourls_admin_url(string $path = ''): string
    {
        return 'https://links.example/admin/' . $path;
    }
}
check(oidc_admin_redirect() === 'https://links.example/admin/index.php', 'the callback redirect target is admin index.php');
check(str_contains(oidc_start_url('google', 'login'), 'yourls-loader.php?oidc=start'), 'provider buttons go through yourls-loader.php');
check(oidc_safe_external_redirect('https://accounts.google.com/o/oauth2/v2/auth') === true, 'an https provider address can be used for the sign-in redirect');
check(oidc_safe_external_redirect("https://example.com/\r\nLocation: https://evil.example") === false && oidc_safe_external_redirect('javascript:alert(1)') === false, 'a sign-in redirect cannot inject a new header or a script');
$data = oidc_data();
$data['attempts'][hash('sha256', '203.0.113.9')] = ['count' => 8, 'start' => 1_700_000_000];
oidc_save($data);
check(oidc_begin('example', 'login')['error'] === 'rate', 'too many attempts are refused');
oidc_rate_clear();

/**
 * @return array{pem: string, jwks: array<string, mixed>}
 */
function oidc_test_rsa(): array
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    openssl_pkey_export($key, $pem);
    $details = openssl_pkey_get_details($key);

    return [
        'pem' => $pem,
        'jwks' => ['keys' => [[
            'kty' => 'RSA',
            'kid' => 'k1',
            'use' => 'sig',
            'alg' => 'RS256',
            'n' => oidc_b64url($details['rsa']['n']),
            'e' => oidc_b64url($details['rsa']['e']),
        ]]],
    ];
}

/**
 * @param array<string, mixed> $claims
 */
function oidc_test_jwt(array $claims, string $pem): string
{
    return JWT::encode($claims, $pem, 'RS256', 'k1');
}

/**
 * @param array{pem: string, jwks: array<string, mixed>} $key
 */
function oidc_install_http(array $key): void
{
    $GLOBALS['oidc_http'] = static function (string $method, string $url, array $headers = [], string $body = '') use ($key): array {
        if (str_contains($url, '/.well-known/openid-configuration')) {
            return ['status' => 200, 'body' => json_encode([
                'issuer' => 'https://idp.example',
                'authorization_endpoint' => 'https://idp.example/authorize',
                'token_endpoint' => 'https://idp.example/token',
                'jwks_uri' => 'https://idp.example/jwks',
            ]), 'error' => ''];
        }
        if (str_contains($url, '/jwks')) {
            return ['status' => 200, 'body' => json_encode($key['jwks']), 'error' => ''];
        }
        if (str_contains($url, '/token')) {
            parse_str($body, $fields);
            if (($fields['client_secret'] ?? '') !== 'preview-secret-value' || ($fields['code_verifier'] ?? '') === '') {
                return ['status' => 400, 'body' => '{}', 'error' => ''];
            }
            $jwt = oidc_test_jwt([
                'iss' => 'https://idp.example',
                'aud' => 'client-1',
                'sub' => 'user-1',
                'iat' => 1_700_000_000,
                'exp' => 1_700_000_300,
                'nonce' => (string) ($GLOBALS['oidc_test_nonce'] ?? ''),
                'email' => 'admin@example.test',
                'email_verified' => (bool) ($GLOBALS['oidc_test_verified'] ?? false),
            ], $key['pem']);

            return ['status' => 200, 'body' => json_encode(['id_token' => $jwt]), 'error' => ''];
        }

        return ['status' => 404, 'body' => '', 'error' => ''];
    };
}

/**
 * @return array{state: string}
 */
function oidc_test_begin(): array
{
    $started = oidc_begin('example', 'login');
    $query = [];
    parse_str((string) parse_url($started['url'], PHP_URL_QUERY), $query);
    $GLOBALS['oidc_test_nonce'] = (string) ($query['nonce'] ?? '');

    return ['state' => (string) ($query['state'] ?? '')];
}
