<?php

declare(strict_types=1);

if (!defined('YOURLS_ABSPATH') && !defined('OIDC_TESTING')) {
    http_response_code(403);
    exit;
}

function oidc_lang(): string
{
    if (function_exists('fpt_request_lang')) {
        return fpt_request_lang();
    }
    $query = strtolower((string) ($_GET['lang'] ?? ''));
    if (in_array($query, ['sv', 'en'], true)) {
        return $query;
    }
    $header = strtolower((string) ($_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? ''));

    return str_starts_with(trim($header), 'sv') ? 'sv' : 'en';
}

function oidc_t(string $key, ?string $lang = null): string
{
    $lang ??= oidc_lang();
    $strings = [
        'en' => [
            'title' => 'External sign-in',
            'heading' => 'Sign in with another account',
            'intro' => 'An external account works only after it is linked to an existing user. Password sign-in stays available until a passkey or a linked account exists.',
            'none' => 'No external providers are enabled.',
            'google' => 'Sign in with Google',
            'microsoft' => 'Sign in with Microsoft',
            'apple' => 'Sign in with Apple',
            'github' => 'Sign in with GitHub',
            'custom' => 'Sign in with',
            'redirect' => 'Redirect URI',
            'redirect_help' => 'Register this exact address at the provider.',
            'configured' => 'Configured',
            'not_configured' => 'Not configured',
            'enabled' => 'Enabled',
            'disabled' => 'Disabled',
            'enable' => 'Enable',
            'disable' => 'Disable',
            'providers' => 'Providers',
            'add' => 'Add a custom provider',
            'provider_id' => 'Provider id',
            'provider_label' => 'Label',
            'issuer' => 'Issuer URL',
            'client_id' => 'Client id',
            'save' => 'Save provider',
            'allow' => 'Allowlist',
            'allow_help' => 'A person can sign in only when the subject matches, or when the email is verified and matches. Unverified email is never used.',
            'user' => 'YOURLS user',
            'subject' => 'Subject',
            'email' => 'Verified email',
            'add_allow' => 'Add allowlist entry',
            'remove' => 'Remove',
            'links' => 'Linked identities',
            'unlink' => 'Unlink',
            'link_heading' => 'Link an account to the signed-in user',
            'link' => 'Link',
            'failures' => 'Recent failed sign-ins',
            'no_failures' => 'No failed sign-ins recorded.',
            'no_links' => 'No linked identities.',
            'no_allow' => 'No allowlist entries.',
            'yes' => 'Yes',
            'no' => 'No',
            'back' => 'Back to sign-in',
            'err_state' => 'This sign-in could not be matched. Start again.',
            'err_code' => 'This sign-in was already used. Start again.',
            'err_nonce' => 'This sign-in did not match the request. Start again.',
            'err_signature' => 'The sign-in token signature was rejected.',
            'err_audience' => 'The sign-in token was issued for a different application.',
            'err_issuer' => 'The sign-in token came from an unexpected provider.',
            'err_expired' => 'The sign-in token has expired. Start again.',
            'err_unverified_email' => 'The email address is not verified, so it was not used.',
            'err_unlinked' => 'This identity is not linked to an account.',
            'err_rate' => 'Too many attempts. Wait and try again.',
            'err_provider' => 'This provider is not available.',
            'err_discovery' => 'The provider configuration could not be read.',
            'err_token' => 'The provider did not accept the sign-in.',
            'err_sign-in' => 'Sign in before linking an account.',
        ],
        'sv' => [
            'title' => 'Extern inloggning',
            'heading' => 'Logga in med ett annat konto',
            'intro' => 'Ett externt konto fungerar bara när det är kopplat till en befintlig användare. Lösenordsinloggning är kvar tills en lösennyckel eller ett kopplat konto finns.',
            'none' => 'Inga externa leverantörer är aktiverade.',
            'google' => 'Logga in med Google',
            'microsoft' => 'Logga in med Microsoft',
            'apple' => 'Logga in med Apple',
            'github' => 'Logga in med GitHub',
            'custom' => 'Logga in med',
            'redirect' => 'Omdirigeringsadress',
            'redirect_help' => 'Registrera exakt den här adressen hos leverantören.',
            'configured' => 'Konfigurerad',
            'not_configured' => 'Inte konfigurerad',
            'enabled' => 'Aktiverad',
            'disabled' => 'Avstängd',
            'enable' => 'Aktivera',
            'disable' => 'Stäng av',
            'providers' => 'Leverantörer',
            'add' => 'Lägg till en egen leverantör',
            'provider_id' => 'Leverantörs-id',
            'provider_label' => 'Namn',
            'issuer' => 'Utfärdaradress',
            'client_id' => 'Klient-id',
            'save' => 'Spara leverantör',
            'allow' => 'Tillåtna identiteter',
            'allow_help' => 'En person kan logga in bara när subjektet matchar, eller när e-postadressen är verifierad och matchar. Overifierad e-post används aldrig.',
            'user' => 'YOURLS-användare',
            'subject' => 'Subjekt',
            'email' => 'Verifierad e-post',
            'add_allow' => 'Lägg till i listan',
            'remove' => 'Ta bort',
            'links' => 'Kopplade identiteter',
            'unlink' => 'Koppla från',
            'link_heading' => 'Koppla ett konto till den inloggade användaren',
            'link' => 'Koppla',
            'failures' => 'Senaste misslyckade inloggningar',
            'no_failures' => 'Inga misslyckade inloggningar är sparade.',
            'no_links' => 'Inga kopplade identiteter.',
            'no_allow' => 'Listan är tom.',
            'yes' => 'Ja',
            'no' => 'Nej',
            'back' => 'Tillbaka till inloggningen',
            'err_state' => 'Inloggningen kunde inte kopplas ihop. Börja om.',
            'err_code' => 'Inloggningen har redan använts. Börja om.',
            'err_nonce' => 'Inloggningen matchade inte begäran. Börja om.',
            'err_signature' => 'Signaturen på inloggningstoken avvisades.',
            'err_audience' => 'Inloggningstoken var utfärdad för en annan applikation.',
            'err_issuer' => 'Inloggningstoken kom från en oväntad leverantör.',
            'err_expired' => 'Inloggningstoken har gått ut. Börja om.',
            'err_unverified_email' => 'E-postadressen är inte verifierad och användes därför inte.',
            'err_unlinked' => 'Den här identiteten är inte kopplad till ett konto.',
            'err_rate' => 'För många försök. Vänta och försök igen.',
            'err_provider' => 'Den här leverantören är inte tillgänglig.',
            'err_discovery' => 'Leverantörens konfiguration kunde inte läsas.',
            'err_token' => 'Leverantören godtog inte inloggningen.',
            'err_sign-in' => 'Logga in innan du kopplar ett konto.',
        ],
    ];

    return $strings[$lang][$key] ?? $strings['en'][$key] ?? $key;
}

function oidc_error_text(string $code, ?string $lang = null): string
{
    $key = 'err_' . $code;

    return oidc_t($key, $lang) === $key ? oidc_t('err_token', $lang) : oidc_t($key, $lang);
}

function oidc_login_html(): string
{
    $lang = oidc_lang();
    $h = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $buttons = '';
    foreach (oidc_providers() as $provider) {
        if (!$provider['usable']) {
            continue;
        }
        $label = oidc_button_label($provider, $lang);
        $tone = oidc_button_tone($provider['id']);
        $buttons .= '<li><a class="oidc-btn oidc-btn-' . $h($tone) . ' oidc-btn-' . $h($provider['id']) . '" href="' . $h(oidc_start_url($provider['id'], 'login')) . '">' . $h($label) . '</a></li>';
    }
    if ($buttons === '') {
        return '';
    }

    return '<div class="oidc-box" lang="' . $h($lang) . '" data-login-slot="external"><h2 id="oidc-login-title">' . $h(oidc_t('heading', $lang)) . '</h2>'
        . '<ul class="oidc-actions" aria-labelledby="oidc-login-title">' . $buttons . '</ul></div>';
}

/**
 * @param array<string, mixed> $provider
 */
function oidc_button_label(array $provider, string $lang): string
{
    $id = (string) $provider['id'];
    if (isset(oidc_builtins()[$id])) {
        return oidc_t($id, $lang);
    }

    return oidc_t('custom', $lang) . ' ' . (string) $provider['label'];
}

function oidc_button_tone(string $id): string
{
    return $id === 'microsoft' ? 'light' : 'dark';
}

function oidc_start_url(string $id, string $purpose): string
{
    $site = defined('YOURLS_SITE') ? rtrim((string) YOURLS_SITE, '/') . '/' : '';

    return ($site === '' ? '/' : $site) . 'yourls-loader.php?oidc=start&provider=' . rawurlencode($id) . '&purpose=' . rawurlencode($purpose);
}

/**
 * @param array<string, mixed> $model
 */
function oidc_render_admin(array $model): string
{
    $lang = (string) ($model['lang'] ?? 'en');
    $h = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $action = (string) ($model['action'] ?? '');
    $nonce = (string) ($model['nonce'] ?? '');
    $hidden = '<input type="hidden" name="nonce" value="' . $h($nonce) . '">';
    $alerts = '';
    foreach ((array) ($model['errors'] ?? []) as $error) {
        if (is_array($error)) {
            $alerts .= '<p class="oidc-error" role="alert">' . $h((string) ($error['message'] ?? '')) . '</p>';
        }
    }
    $rows = '';
    foreach ((array) ($model['providers'] ?? []) as $provider) {
        if (!is_array($provider)) {
            continue;
        }
        $id = (string) ($provider['id'] ?? '');
        $on = !empty($provider['enabled']);
        $rows .= '<tr><th scope="row">' . $h((string) ($provider['label'] ?? $id)) . '</th>'
            . '<td>' . $h(!empty($provider['configured']) ? oidc_t('yes', $lang) : oidc_t('no', $lang)) . '</td>'
            . '<td>' . $h($on ? oidc_t('enabled', $lang) : oidc_t('disabled', $lang)) . '</td><td>'
            . '<form method="post" action="' . $h($action) . '">' . $hidden
            . '<input type="hidden" name="oidc_form" value="enabled"><input type="hidden" name="provider" value="' . $h($id) . '">'
            . '<input type="hidden" name="enabled" value="' . ($on ? '0' : '1') . '">'
            . '<button type="submit">' . $h($on ? oidc_t('disable', $lang) : oidc_t('enable', $lang)) . ' ' . $h((string) ($provider['label'] ?? $id)) . '</button></form></td></tr>';
    }
    $allows = '';
    foreach ((array) ($model['allows'] ?? []) as $allow) {
        if (!is_array($allow)) {
            continue;
        }
        $allows .= '<tr><td>' . $h((string) ($allow['provider'] ?? '')) . '</td><td>' . $h((string) ($allow['user'] ?? '')) . '</td>'
            . '<td>' . $h((string) ($allow['subject'] ?? '')) . '</td><td>' . $h((string) ($allow['email'] ?? '')) . '</td><td>'
            . '<form method="post" action="' . $h($action) . '">' . $hidden
            . '<input type="hidden" name="oidc_form" value="remove-allow"><input type="hidden" name="id" value="' . $h((string) ($allow['id'] ?? '')) . '">'
            . '<button type="submit">' . $h(oidc_t('remove', $lang)) . '</button></form></td></tr>';
    }
    if ($allows === '') {
        $allows = '<tr><td colspan="5">' . $h(oidc_t('no_allow', $lang)) . '</td></tr>';
    }
    $links = '';
    foreach ((array) ($model['links'] ?? []) as $link) {
        if (!is_array($link)) {
            continue;
        }
        $links .= '<tr><td>' . $h((string) ($link['provider'] ?? '')) . '</td><td>' . $h((string) ($link['user'] ?? '')) . '</td>'
            . '<td>' . $h((string) ($link['subject'] ?? '')) . '</td><td>' . $h((string) ($link['email'] ?? '')) . '</td>'
            . '<td>' . $h((string) ($link['name'] ?? '')) . '</td><td>'
            . '<form method="post" action="' . $h($action) . '">' . $hidden
            . '<input type="hidden" name="oidc_form" value="unlink"><input type="hidden" name="id" value="' . $h((string) ($link['id'] ?? '')) . '">'
            . '<button type="submit">' . $h(oidc_t('unlink', $lang)) . '</button></form></td></tr>';
    }
    if ($links === '') {
        $links = '<tr><td colspan="6">' . $h(oidc_t('no_links', $lang)) . '</td></tr>';
    }
    $linkButtons = '';
    foreach ((array) ($model['providers'] ?? []) as $provider) {
        if (!is_array($provider) || empty($provider['usable'])) {
            continue;
        }
        $id = (string) ($provider['id'] ?? '');
        $linkButtons .= '<li><a class="oidc-btn oidc-btn-' . $h(oidc_button_tone($id)) . '" href="' . $h(oidc_start_url($id, 'link')) . '">' . $h(oidc_t('link', $lang) . ' ' . (string) ($provider['label'] ?? $id)) . '</a></li>';
    }
    $failures = '';
    foreach ((array) ($model['failures'] ?? []) as $failure) {
        if (!is_array($failure)) {
            continue;
        }
        $failures .= '<li>' . $h(gmdate('Y-m-d H:i', (int) ($failure['time'] ?? 0)) . ' UTC') . ' '
            . $h((string) ($failure['provider'] ?? '')) . ' ' . $h(oidc_error_text((string) ($failure['reason'] ?? ''), $lang)) . '</li>';
    }
    if ($failures === '') {
        $failures = '<li>' . $h(oidc_t('no_failures', $lang)) . '</li>';
    }
    $options = '';
    foreach (oidc_known_users() as $user) {
        $options .= '<option value="' . $h($user) . '">' . $h($user) . '</option>';
    }
    $providerOptions = '';
    foreach ((array) ($model['providers'] ?? []) as $provider) {
        if (is_array($provider)) {
            $providerOptions .= '<option value="' . $h((string) ($provider['id'] ?? '')) . '">' . $h((string) ($provider['label'] ?? '')) . '</option>';
        }
    }

    return '<section class="oidc" lang="' . $h($lang) . '"><style>' . oidc_css() . '</style>'
        . '<h1 id="oidc-title">' . $h(oidc_t('title', $lang)) . '</h1><p>' . $h(oidc_t('intro', $lang)) . '</p>' . $alerts
        . '<p><label for="oidc-redirect">' . $h(oidc_t('redirect', $lang)) . '</label></p>'
        . '<input id="oidc-redirect" readonly value="' . $h(oidc_redirect_uri()) . '">'
        . '<p id="oidc-redirect-help">' . $h(oidc_t('redirect_help', $lang)) . '</p>'
        . '<div class="oidc-scroll" tabindex="0" role="region" aria-label="' . $h(oidc_t('providers', $lang)) . '" id="oidc-providers"><table><caption>' . $h(oidc_t('providers', $lang)) . '</caption><thead><tr>'
        . '<th scope="col">' . $h(oidc_t('providers', $lang)) . '</th><th scope="col">' . $h(oidc_t('configured', $lang)) . '</th><th scope="col">' . $h(oidc_t('enabled', $lang)) . '</th><th scope="col">' . $h(oidc_t('enable', $lang)) . '</th>'
        . '</tr></thead><tbody>' . $rows . '</tbody></table></div>'
        . '<form method="post" action="' . $h($action) . '"><fieldset><legend>' . $h(oidc_t('add', $lang)) . '</legend>' . $hidden
        . '<input type="hidden" name="oidc_form" value="custom">'
        . '<p><label for="oidc-id">' . $h(oidc_t('provider_id', $lang)) . '</label><input id="oidc-id" name="provider_id" type="text" required></p>'
        . '<p><label for="oidc-label">' . $h(oidc_t('provider_label', $lang)) . '</label><input id="oidc-label" name="label" type="text" required></p>'
        . '<p><label for="oidc-issuer">' . $h(oidc_t('issuer', $lang)) . '</label><input id="oidc-issuer" name="issuer" type="url" required></p>'
        . '<p><label for="oidc-client">' . $h(oidc_t('client_id', $lang)) . '</label><input id="oidc-client" name="client_id" type="text" required autocomplete="off"></p>'
        . '<button type="submit">' . $h(oidc_t('save', $lang)) . '</button></fieldset></form>'
        . '<form method="post" action="' . $h($action) . '"><fieldset><legend>' . $h(oidc_t('allow', $lang)) . '</legend>' . $hidden
        . '<p>' . $h(oidc_t('allow_help', $lang)) . '</p><input type="hidden" name="oidc_form" value="allow">'
        . '<p><label for="oidc-allow-provider">' . $h(oidc_t('providers', $lang)) . '</label><select id="oidc-allow-provider" name="provider">' . $providerOptions . '</select></p>'
        . '<p><label for="oidc-allow-user">' . $h(oidc_t('user', $lang)) . '</label><select id="oidc-allow-user" name="user">' . $options . '</select></p>'
        . '<p><label for="oidc-subject">' . $h(oidc_t('subject', $lang)) . '</label><input id="oidc-subject" name="subject" type="text"></p>'
        . '<p><label for="oidc-email">' . $h(oidc_t('email', $lang)) . '</label><input id="oidc-email" name="email" type="email"></p>'
        . '<button type="submit">' . $h(oidc_t('add_allow', $lang)) . '</button></fieldset></form>'
        . '<div class="oidc-scroll" tabindex="0" role="region" aria-label="' . $h(oidc_t('allow', $lang)) . '"><table><caption>' . $h(oidc_t('allow', $lang)) . '</caption><thead><tr>'
        . '<th scope="col">' . $h(oidc_t('providers', $lang)) . '</th><th scope="col">' . $h(oidc_t('user', $lang)) . '</th><th scope="col">' . $h(oidc_t('subject', $lang)) . '</th><th scope="col">' . $h(oidc_t('email', $lang)) . '</th><th scope="col">' . $h(oidc_t('remove', $lang)) . '</th>'
        . '</tr></thead><tbody>' . $allows . '</tbody></table></div>'
        . '<h2 id="oidc-links-title">' . $h(oidc_t('links', $lang)) . '</h2>'
        . '<div class="oidc-scroll" tabindex="0" role="region" aria-labelledby="oidc-links-title" id="oidc-links"><table><caption>' . $h(oidc_t('links', $lang)) . '</caption><thead><tr>'
        . '<th scope="col">' . $h(oidc_t('providers', $lang)) . '</th><th scope="col">' . $h(oidc_t('user', $lang)) . '</th><th scope="col">' . $h(oidc_t('subject', $lang)) . '</th><th scope="col">' . $h(oidc_t('email', $lang)) . '</th><th scope="col">' . $h(oidc_t('provider_label', $lang)) . '</th><th scope="col">' . $h(oidc_t('unlink', $lang)) . '</th>'
        . '</tr></thead><tbody>' . $links . '</tbody></table></div>'
        . '<h2>' . $h(oidc_t('link_heading', $lang)) . '</h2><ul class="oidc-actions">' . $linkButtons . '</ul>'
        . '<h2>' . $h(oidc_t('failures', $lang)) . '</h2><ul>' . $failures . '</ul></section>';
}

function oidc_css(): string
{
    return '.oidc,.oidc-box{color:#1a1a1a;background:#fff;font:1.125rem/1.5 Georgia,serif;max-width:72rem}'
        . '.oidc h1,.oidc h2,.oidc-box h2{color:#1a1a1a;line-height:1.3}'
        . '.oidc a.oidc-btn,.oidc-box a.oidc-btn{display:inline-flex;align-items:center;justify-content:center;min-height:44px;min-width:44px;margin:.4rem .4rem .4rem 0;padding:.5rem 1rem;border-radius:4px;border:3px solid #1a1a1a;text-decoration:none;font:inherit}'
        . '.oidc a.oidc-btn-dark:any-link,.oidc-box a.oidc-btn-dark:any-link{background:#0d47a1;color:#fff}'
        . '.oidc a.oidc-btn-light:any-link,.oidc-box a.oidc-btn-light:any-link{background:#fff;color:#1a1a1a}'
        . '.oidc a.oidc-btn-apple:any-link,.oidc a.oidc-btn-github:any-link,.oidc-box a.oidc-btn-apple:any-link,.oidc-box a.oidc-btn-github:any-link{background:#000;color:#fff}'
        . '.oidc button,.oidc input,.oidc select{font:inherit;color:#1a1a1a;background:#fff}'
        . '.oidc input,.oidc select{display:block;width:min(100%,32rem);min-height:44px;border:2px solid #1a1a1a;border-radius:4px;padding:.4rem .6rem;margin:.25rem 0 .75rem}'
        . '.oidc button{min-height:44px;min-width:44px;margin:.4rem .4rem .4rem 0;padding:.5rem 1rem;border:3px solid #1a1a1a;border-radius:4px;background:#0a2f66;color:#fff;cursor:pointer}'
        . '.oidc table{border-collapse:collapse;width:100%;background:#fff}'
        . '.oidc th,.oidc td{border:2px solid #1a1a1a;padding:.5rem;text-align:left;vertical-align:top}'
        . '.oidc :focus{outline:none}.oidc :focus-visible,.oidc-box :focus-visible{outline:3px solid #0a2f66;outline-offset:3px}'
        . '.oidc a.oidc-btn-dark:focus-visible,.oidc-box a.oidc-btn-dark:focus-visible,.oidc a.oidc-btn-apple:focus-visible,.oidc a.oidc-btn-github:focus-visible,.oidc-box a.oidc-btn-apple:focus-visible,.oidc-box a.oidc-btn-github:focus-visible{outline-color:#fff}'
        . '.oidc-error{color:#1a1a1a;font-weight:700}'
        . '.oidc-scroll{overflow:auto;max-width:100%}'
        . '.oidc-actions{list-style:none;padding:0}'
        . '.oidc-skip{position:absolute;left:-999px;background:#fff;color:#1a1a1a;padding:.5rem 1rem}'
        . '.oidc-skip:focus{left:1rem;top:1rem;z-index:1;outline:3px solid #0a2f66;outline-offset:3px}'
        . '@media (prefers-reduced-motion: reduce){.oidc *,.oidc-box *{animation:none !important;transition:none !important}}';
}

function oidc_public_document(string $title, string $body): string
{
    $lang = oidc_lang();
    $h = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

    return '<!DOCTYPE html><html lang="' . $h($lang) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>' . $h($title) . '</title><style>' . oidc_css() . '</style></head><body><a class="oidc-skip" href="#oidc-main">'
        . $h($lang === 'sv' ? 'Hoppa till innehållet' : 'Skip to content') . '</a><main id="oidc-main">' . $body . '</main></body></html>';
}
