<?php

declare(strict_types=1);

if (!defined('YOURLS_ABSPATH') && !defined('OIDC_TESTING')) {
    http_response_code(403);
    exit;
}

function oidc_dispatch(): void
{
    $action = (string) ($_GET['oidc'] ?? $_POST['oidc'] ?? '');
    if ($action !== 'start' && $action !== 'callback') {
        return;
    }
    if ($action === 'start') {
        $result = oidc_begin((string) ($_GET['provider'] ?? ''), (string) ($_GET['purpose'] ?? 'login'));
        if (!$result['ok']) {
            oidc_send_result($result['error']);
        }
        if (!headers_sent()) {
            header('Location: ' . $result['url'], true, 302);
            header('Cache-Control: no-store');
            header('Referrer-Policy: no-referrer');
        }
        exit;
    }
    $result = oidc_finish($_REQUEST);
    if (!$result['ok']) {
        oidc_send_result($result['error']);
    }
    oidc_establish_session($result['user']);
    $target = function_exists('yourls_admin_url') ? yourls_admin_url('admin/') : '/admin/';
    if (!headers_sent()) {
        header('Location: ' . $target, true, 302);
        header('Cache-Control: no-store');
    }
    exit;
}

function oidc_send_result(string $error): void
{
    if (!headers_sent()) {
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: no-store');
        header('Referrer-Policy: no-referrer');
        header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'");
    }
    $lang = oidc_lang();
    $h = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $site = defined('YOURLS_SITE') ? rtrim((string) YOURLS_SITE, '/') . '/' : '/';
    echo oidc_public_document(oidc_t('title', $lang), '<h1>' . $h(oidc_error_text($error, $lang)) . '</h1><p><a href="' . $h($site) . '">' . $h(oidc_t('back', $lang)) . '</a></p>');
    exit;
}

function oidc_establish_session(string $user): void
{
    if (!oidc_known_user($user)) {
        return;
    }
    if (function_exists('yourls_set_user')) {
        yourls_set_user($user);
    }
    if (!defined('YOURLS_USER')) {
        define('YOURLS_USER', $user);
    }
    if (function_exists('yourls_store_cookie')) {
        yourls_store_cookie($user);
    }
}

/**
 * @param array<string, mixed> $modules
 * @return array<string, mixed>
 */
function oidc_auth_module(mixed $modules): array
{
    if (!is_array($modules)) {
        $modules = [];
    }
    $modules[] = [
        'id' => 'oidc',
        'label' => oidc_t('heading'),
        'html' => oidc_login_html(),
    ];

    return $modules;
}

function oidc_login_fallback(): void
{
    if (function_exists('fpt_auth_modules')) {
        return;
    }
    echo oidc_login_html();
}

function oidc_login_head(string $context = ''): void
{
    if ($context !== 'login') {
        return;
    }
    echo '<style id="oidc-login">' . oidc_css() . '</style>';
}

function oidc_filter_linked(mixed $count): int
{
    return oidc_usable_link_count();
}
