<?php

declare(strict_types=1);

if (!defined('YOURLS_ABSPATH') && !defined('OIDC_TESTING')) {
    http_response_code(403);
    exit;
}

function oidc_api_providers($return)
{
    if (is_array($return)) {
        return $return;
    }
    if (oidc_current_user() === '') {
        return oidc_error(403, 'Sign in before managing external sign-in.');
    }

    return oidc_ok('Providers. Secrets are not included.', [
        'redirect_uri' => oidc_redirect_uri(),
        'providers' => oidc_public_providers(),
    ]);
}

function oidc_api_links($return)
{
    if (is_array($return)) {
        return $return;
    }
    if (oidc_current_user() === '') {
        return oidc_error(403, 'Sign in before managing external sign-in.');
    }
    $rows = [];
    foreach (oidc_links() as $link) {
        $rows[] = [
            'id' => $link['id'],
            'provider' => $link['provider'],
            'user' => $link['user'],
            'subject' => $link['subject'],
            'email' => $link['email'],
            'name' => $link['name'],
            'created' => $link['created'],
        ];
    }

    return oidc_ok('Linked identities.', ['links' => $rows]);
}

function oidc_api_unlink($return)
{
    if (is_array($return)) {
        return $return;
    }
    if (oidc_current_user() === '') {
        return oidc_error(403, 'Sign in before managing external sign-in.');
    }
    $result = oidc_unlink(oidc_request_text('id', 40));
    if (!$result['ok']) {
        return oidc_error(400, $result['error']);
    }

    return oidc_ok('Identity unlinked.', []);
}

function oidc_api_allow_add($return)
{
    if (is_array($return)) {
        return $return;
    }
    if (oidc_current_user() === '') {
        return oidc_error(403, 'Sign in before managing external sign-in.');
    }
    $result = oidc_add_allow(oidc_request_text('provider', 40), oidc_request_text('user', 60), oidc_request_text('subject', 200), oidc_request_text('email', 200));
    if (!$result['ok']) {
        return oidc_error(400, $result['error']);
    }

    return oidc_ok('Allowlist entry added.', []);
}

function oidc_api_allow_remove($return)
{
    if (is_array($return)) {
        return $return;
    }
    if (oidc_current_user() === '') {
        return oidc_error(403, 'Sign in before managing external sign-in.');
    }
    $result = oidc_remove_allow(oidc_request_text('id', 40));
    if (!$result['ok']) {
        return oidc_error(400, $result['error']);
    }

    return oidc_ok('Allowlist entry removed.', []);
}

function oidc_api_provider_set($return)
{
    if (is_array($return)) {
        return $return;
    }
    if (oidc_current_user() === '') {
        return oidc_error(403, 'Sign in before managing external sign-in.');
    }
    $result = oidc_set_enabled(oidc_request_text('provider', 40), oidc_request_text('enabled', 1) !== '0');
    if (!$result['ok']) {
        return oidc_error(400, $result['error']);
    }

    return oidc_ok('Provider updated.', ['provider' => oidc_request_text('provider', 40), 'enabled' => oidc_request_text('enabled', 1) !== '0']);
}

/**
 * @param array<string, mixed> $actions
 * @return array<string, mixed>
 */
function oidc_filter_actions($actions)
{
    if (!is_array($actions)) {
        $actions = [];
    }
    $catalog = [
        'list-oidc-providers' => ['List external providers', 'List sign-in providers, whether each is configured, and the redirect URI. Secrets are not included.', false, false, true],
        'list-oidc-links' => ['List linked identities', 'List identities linked to YOURLS users. Read-only.', false, false, true],
        'unlink-oidc' => ['Unlink identity', 'Unlink one external identity. Refused when it would remove the last way to sign in.', true, true, true],
        'add-oidc-allow' => ['Add allowlist entry', 'Allow a provider subject, or a verified email, to sign in as an existing YOURLS user.', true, false, false],
        'remove-oidc-allow' => ['Remove allowlist entry', 'Remove one allowlist entry. Refused when it would remove the last way to sign in.', true, true, true],
        'set-oidc-provider' => ['Enable or disable a provider', 'Turn a provider on or off. It cannot be enabled without a configured secret, and the last way in cannot be disabled.', true, false, true],
    ];
    foreach ($catalog as $name => [$title, $description, $mutating, $destructive, $idempotent]) {
        $actions[$name] = [
            'title' => $title,
            'description' => $description,
            'mutating' => $mutating,
            'destructive' => $destructive,
            'idempotent' => $idempotent,
            'confirmation' => false,
            'source' => 'oidc-login',
            'params' => [],
        ];
    }

    return $actions;
}

function oidc_request_text(string $key, int $limit): string
{
    $value = $_REQUEST[$key] ?? '';
    if (!is_string($value)) {
        return '';
    }

    return oidc_clean($value, $limit);
}

/**
 * @param array<string, mixed> $extra
 * @return array<string, mixed>
 */
function oidc_ok(string $message, array $extra): array
{
    return array_merge(['statusCode' => 200, 'message' => 'success', 'simple' => $message], $extra);
}

/**
 * @return array<string, mixed>
 */
function oidc_error(int $code, string $message): array
{
    return ['statusCode' => $code, 'errorCode' => (string) $code, 'message' => $message, 'simple' => $message];
}
