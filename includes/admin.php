<?php

declare(strict_types=1);

if (!defined('YOURLS_ABSPATH') && !defined('OIDC_TESTING')) {
    http_response_code(403);
    exit;
}

function oidc_register_admin_page(): void
{
    yourls_register_plugin_page('oidc-login', 'External sign-in', 'oidc_admin_page');
}

function oidc_admin_page(): void
{
    $errors = [];
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
        if (function_exists('yourls_verify_nonce')) {
            yourls_verify_nonce('oidc-login', $_POST['nonce'] ?? false);
        }
        $errors = oidc_admin_handle($_POST);
    }
    echo oidc_render_admin([
        'lang' => oidc_lang(),
        'providers' => array_values(oidc_providers()),
        'allows' => oidc_allows(),
        'links' => oidc_links(),
        'failures' => oidc_recent_failures(),
        'errors' => $errors,
        'nonce' => function_exists('yourls_create_nonce') ? yourls_create_nonce('oidc-login') : '',
        'action' => 'plugins.php?page=oidc-login',
    ]);
}

/**
 * @param array<string, mixed> $post
 * @return list<array{field: string, message: string}>
 */
function oidc_admin_handle(array $post): array
{
    if (oidc_current_user() === '') {
        return [['field' => 'oidc-title', 'message' => 'Sign in before managing external sign-in.']];
    }
    $form = (string) ($post['oidc_form'] ?? '');
    $result = ['ok' => true, 'error' => ''];
    if ($form === 'enabled') {
        $result = oidc_set_enabled(oidc_clean((string) ($post['provider'] ?? ''), 40), (string) ($post['enabled'] ?? '1') !== '0');
    } elseif ($form === 'custom') {
        $result = oidc_add_custom((string) ($post['provider_id'] ?? ''), (string) ($post['label'] ?? ''), (string) ($post['issuer'] ?? ''), (string) ($post['client_id'] ?? ''));
    } elseif ($form === 'allow') {
        $result = oidc_add_allow((string) ($post['provider'] ?? ''), (string) ($post['user'] ?? ''), (string) ($post['subject'] ?? ''), (string) ($post['email'] ?? ''));
    } elseif ($form === 'remove-allow') {
        $result = oidc_remove_allow((string) ($post['id'] ?? ''));
    } elseif ($form === 'unlink') {
        $result = oidc_unlink((string) ($post['id'] ?? ''));
    }
    if (!$result['ok']) {
        return [['field' => 'oidc-title', 'message' => $result['error']]];
    }

    return [];
}
