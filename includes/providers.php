<?php

declare(strict_types=1);

if (!defined('YOURLS_ABSPATH') && !defined('OIDC_TESTING')) {
    http_response_code(403);
    exit;
}

function oidc_setting(string $key): string
{
    $key = strtoupper($key);
    $const = 'YOURLS_OIDC_' . $key;
    if (defined($const)) {
        $value = constant($const);
        if (is_string($value) && $value !== '') {
            return $value;
        }
    }
    $env = getenv('YOURLS_OIDC_' . $key);
    if (is_string($env) && $env !== '') {
        return $env;
    }
    $server = $_SERVER['YOURLS_OIDC_' . $key] ?? '';

    return is_string($server) ? $server : '';
}

/**
 * @return array<string, array<string, string>>
 */
function oidc_builtins(): array
{
    return [
        'google' => [
            'label' => 'Google',
            'kind' => 'oidc',
            'issuer' => 'https://accounts.google.com',
            'scope' => 'openid email profile',
            'response_mode' => '',
        ],
        'microsoft' => [
            'label' => 'Microsoft',
            'kind' => 'oidc',
            'issuer' => 'https://login.microsoftonline.com/common/v2.0',
            'scope' => 'openid email profile',
            'response_mode' => '',
        ],
        'apple' => [
            'label' => 'Apple',
            'kind' => 'oidc',
            'issuer' => 'https://appleid.apple.com',
            'scope' => 'openid email name',
            'response_mode' => 'form_post',
        ],
        'github' => [
            'label' => 'GitHub',
            'kind' => 'github',
            'issuer' => 'https://github.com',
            'scope' => 'read:user user:email',
            'response_mode' => '',
        ],
    ];
}

function oidc_redirect_uri(): string
{
    $site = defined('YOURLS_SITE') ? rtrim((string) YOURLS_SITE, '/') : '';

    // Point at the loader directly: many hosts have no index file at the YOURLS root.
    return ($site === '' ? '' : $site) . '/yourls-loader.php?oidc=callback';
}

function oidc_provider_id(string $id): string
{
    $id = strtolower($id);

    return preg_match('/^[a-z][a-z0-9-]{0,30}$/', $id) ? $id : '';
}

function oidc_builtin_client_id(string $id): string
{
    return oidc_setting($id . '_client_id');
}

function oidc_client_secret(string $id): string
{
    if ($id === 'apple') {
        return '';
    }
    if (isset(oidc_builtins()[$id])) {
        return oidc_setting($id . '_client_secret');
    }

    return oidc_setting('secret_' . str_replace('-', '_', $id));
}

function oidc_apple_material(): string
{
    $key = oidc_setting('apple_private_key');
    if ($key === '') {
        return '';
    }
    if (!str_contains($key, 'BEGIN') && is_file($key)) {
        $read = file_get_contents($key);
        $key = is_string($read) ? $read : '';
    }

    return str_replace('\\n', "\n", $key);
}

function oidc_is_configured(string $id): bool
{
    if ($id === 'apple') {
        return oidc_builtin_client_id('apple') !== ''
            && oidc_setting('apple_team_id') !== ''
            && oidc_setting('apple_key_id') !== ''
            && oidc_apple_material() !== '';
    }
    if (isset(oidc_builtins()[$id])) {
        return oidc_builtin_client_id($id) !== '' && oidc_client_secret($id) !== '';
    }
    $custom = oidc_custom($id);

    return $custom !== null && $custom['client_id'] !== '' && oidc_client_secret($id) !== '';
}

/**
 * @return array<string, string>|null
 */
function oidc_custom(string $id): ?array
{
    $row = oidc_data()['providers'][$id] ?? null;
    if (!is_array($row) || ($row['custom'] ?? false) !== true) {
        return null;
    }

    return [
        'label' => (string) ($row['label'] ?? $id),
        'issuer' => (string) ($row['issuer'] ?? ''),
        'client_id' => (string) ($row['client_id'] ?? ''),
    ];
}

function oidc_issuer_ok(string $issuer): bool
{
    $parts = parse_url($issuer);
    if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
        return false;
    }
    $host = strtolower($parts['host']);
    if (in_array($host, ['169.254.169.254', 'metadata.google.internal'], true)) {
        return false;
    }
    if ($parts['scheme'] === 'http') {
        return in_array($host, ['localhost', '127.0.0.1'], true);
    }

    return $parts['scheme'] === 'https';
}

/**
 * @return array{ok: bool, error: string}
 */
function oidc_add_custom(string $id, string $label, string $issuer, string $clientId): array
{
    $id = oidc_provider_id($id);
    if ($id === '' || isset(oidc_builtins()[$id])) {
        return ['ok' => false, 'error' => 'Choose a short provider id that is not already built in.'];
    }
    if (!oidc_issuer_ok($issuer)) {
        return ['ok' => false, 'error' => 'The issuer must be an https address.'];
    }
    $clientId = oidc_clean($clientId, 200);
    if ($clientId === '') {
        return ['ok' => false, 'error' => 'A client id is required. It is not a secret.'];
    }
    $data = oidc_data();
    $enabled = (bool) ($data['providers'][$id]['enabled'] ?? false);
    $data['providers'][$id] = [
        'custom' => true,
        'enabled' => $enabled,
        'label' => oidc_clean($label, 60) ?: $id,
        'issuer' => $issuer,
        'client_id' => $clientId,
    ];
    oidc_save($data);

    return ['ok' => true, 'error' => ''];
}

/**
 * @return array<string, array<string, mixed>>
 */
function oidc_providers(): array
{
    $stored = oidc_data()['providers'];
    $list = [];
    foreach (oidc_builtins() as $id => $builtin) {
        $list[$id] = oidc_describe($id, $builtin['label'], $builtin['kind'], $builtin['issuer'], $builtin['scope'], $builtin['response_mode'], oidc_builtin_client_id($id), (bool) ($stored[$id]['enabled'] ?? false));
    }
    foreach ($stored as $id => $row) {
        if (!is_string($id) || !is_array($row) || ($row['custom'] ?? false) !== true || oidc_provider_id($id) === '') {
            continue;
        }
        $list[$id] = oidc_describe($id, (string) ($row['label'] ?? $id), 'oidc', (string) ($row['issuer'] ?? ''), 'openid email', '', (string) ($row['client_id'] ?? ''), (bool) ($row['enabled'] ?? false));
    }

    return $list;
}

/**
 * @return array<string, mixed>
 */
function oidc_describe(string $id, string $label, string $kind, string $issuer, string $scope, string $responseMode, string $clientId, bool $enabled): array
{
    $configured = oidc_is_configured($id);

    return [
        'id' => $id,
        'label' => $label,
        'kind' => $kind,
        'issuer' => $issuer,
        'scope' => $scope,
        'response_mode' => $responseMode,
        'client_id' => $clientId,
        'enabled' => $enabled,
        'configured' => $configured,
        'usable' => $enabled && $configured,
        'redirect_uri' => oidc_redirect_uri(),
    ];
}

function oidc_provider(string $id): ?array
{
    $id = oidc_provider_id($id);

    return $id === '' ? null : (oidc_providers()[$id] ?? null);
}

/**
 * @return list<array<string, mixed>>
 */
function oidc_public_providers(): array
{
    $rows = [];
    foreach (oidc_providers() as $provider) {
        $rows[] = [
            'id' => $provider['id'],
            'label' => $provider['label'],
            'kind' => $provider['kind'],
            'enabled' => $provider['enabled'],
            'configured' => $provider['configured'],
            'redirect_uri' => $provider['redirect_uri'],
        ];
    }

    return $rows;
}

/**
 * @return array{ok: bool, error: string}
 */
function oidc_set_enabled(string $id, bool $enabled): array
{
    $provider = oidc_provider($id);
    if ($provider === null) {
        return ['ok' => false, 'error' => 'That provider was not found.'];
    }
    if ($enabled && !$provider['configured']) {
        return ['ok' => false, 'error' => 'Add the client secret in config.php before enabling this provider.'];
    }
    if (!$enabled && $provider['enabled']) {
        $blocked = oidc_disable_blocked($provider['id']);
        if ($blocked !== '') {
            return ['ok' => false, 'error' => $blocked];
        }
    }
    $data = oidc_data();
    $current = is_array($data['providers'][$provider['id']] ?? null) ? $data['providers'][$provider['id']] : [];
    $current['enabled'] = $enabled;
    if (!isset(oidc_builtins()[$provider['id']])) {
        $current['custom'] = true;
    }
    $data['providers'][$provider['id']] = $current;
    oidc_save($data);

    return ['ok' => true, 'error' => ''];
}

function oidc_password_available(): bool
{
    if (!function_exists('pk_password_login_enabled')) {
        return true;
    }

    return pk_password_login_enabled();
}

function oidc_passkey_count(): int
{
    return function_exists('pk_credential_count') ? pk_credential_count() : 0;
}

function oidc_disable_blocked(string $id): string
{
    if (oidc_password_available() || oidc_passkey_count() > 0) {
        return '';
    }
    $ways = oidc_way_providers();
    $left = array_values(array_filter($ways, static fn (string $provider): bool => $provider !== $id));
    if ($left === [] && in_array($id, $ways, true)) {
        return 'Turn password sign-in on or add a passkey before disabling the last way in.';
    }

    return '';
}

/**
 * @return list<string>
 */
function oidc_way_providers(): array
{
    $ids = [];
    foreach (oidc_links() as $link) {
        $provider = oidc_provider($link['provider']);
        if ($provider !== null && $provider['usable']) {
            $ids[$link['provider']] = true;
        }
    }
    foreach (oidc_allows() as $allow) {
        $provider = oidc_provider($allow['provider']);
        if ($provider !== null && $provider['usable']) {
            $ids[$allow['provider']] = true;
        }
    }

    return array_keys($ids);
}

function oidc_new_id(): string
{
    return oidc_b64url(random_bytes(9));
}

/**
 * @return list<array<string, mixed>>
 */
function oidc_links(): array
{
    $rows = [];
    foreach (oidc_data()['links'] as $row) {
        if (!is_array($row)) {
            continue;
        }
        $rows[] = [
            'id' => (string) ($row['id'] ?? ''),
            'provider' => (string) ($row['provider'] ?? ''),
            'subject' => (string) ($row['subject'] ?? ''),
            'user' => (string) ($row['user'] ?? ''),
            'email' => (string) ($row['email'] ?? ''),
            'name' => (string) ($row['name'] ?? ''),
            'created' => (int) ($row['created'] ?? 0),
        ];
    }

    return $rows;
}

/**
 * @return array<string, mixed>|null
 */
function oidc_find_link(string $provider, string $subject): ?array
{
    foreach (oidc_links() as $link) {
        if ($link['provider'] === $provider && $link['subject'] !== '' && oidc_same($link['subject'], $subject)) {
            return $link;
        }
    }

    return null;
}

function oidc_usable_link_count(): int
{
    $count = 0;
    foreach (oidc_links() as $link) {
        $provider = oidc_provider($link['provider']);
        if ($provider !== null && $provider['usable']) {
            $count++;
        }
    }

    return $count;
}

/**
 * @return array{ok: bool, error: string}
 */
function oidc_save_link(string $provider, string $subject, string $user, string $email, string $name): array
{
    if (!oidc_known_user($user) || $subject === '') {
        return ['ok' => false, 'error' => 'That YOURLS user does not exist.'];
    }
    $existing = oidc_find_link($provider, $subject);
    if ($existing !== null && $existing['user'] !== $user) {
        return ['ok' => false, 'error' => 'That identity is already linked to another account.'];
    }
    $data = oidc_data();
    $id = $existing['id'] ?? oidc_new_id();
    $created = $existing['created'] ?? oidc_now();
    if ($existing !== null && $name === '') {
        $name = (string) $existing['name'];
    }
    if ($existing !== null && $email === '') {
        $email = (string) $existing['email'];
    }
    $data['links'][$id] = [
        'id' => $id,
        'provider' => $provider,
        'subject' => oidc_clean($subject, 200),
        'user' => $user,
        'email' => oidc_clean($email, 200),
        'name' => oidc_clean($name, 120),
        'created' => (int) $created,
    ];
    oidc_save($data);

    return ['ok' => true, 'error' => ''];
}

/**
 * @return array{ok: bool, error: string}
 */
function oidc_unlink(string $id): array
{
    $data = oidc_data();
    $row = $data['links'][$id] ?? null;
    if (!is_array($row)) {
        return ['ok' => false, 'error' => 'That linked identity was not found.'];
    }
    $blocked = oidc_unlink_blocked($row);
    if ($blocked !== '') {
        return ['ok' => false, 'error' => $blocked];
    }
    unset($data['links'][$id]);
    oidc_save($data);

    return ['ok' => true, 'error' => ''];
}

/**
 * @param array<string, mixed> $row
 */
function oidc_unlink_blocked(array $row): string
{
    if (oidc_password_available()) {
        return '';
    }
    $user = (string) ($row['user'] ?? '');
    if (function_exists('pk_user') && count(pk_user($user)['credentials']) > 0) {
        return '';
    }
    foreach (oidc_links() as $link) {
        if ($link['id'] === ($row['id'] ?? '') || $link['user'] !== $user) {
            continue;
        }
        $provider = oidc_provider($link['provider']);
        if ($provider !== null && $provider['usable']) {
            return '';
        }
    }
    foreach (oidc_allows() as $allow) {
        if ($allow['user'] !== $user) {
            continue;
        }
        $provider = oidc_provider($allow['provider']);
        if ($provider !== null && $provider['usable']) {
            return '';
        }
    }

    return 'Turn password sign-in on or add a passkey before unlinking the last way in.';
}

/**
 * @return list<array<string, string>>
 */
function oidc_allows(): array
{
    $rows = [];
    foreach (oidc_data()['allow'] as $row) {
        if (!is_array($row)) {
            continue;
        }
        $rows[] = [
            'id' => (string) ($row['id'] ?? ''),
            'provider' => (string) ($row['provider'] ?? ''),
            'user' => (string) ($row['user'] ?? ''),
            'subject' => (string) ($row['subject'] ?? ''),
            'email' => (string) ($row['email'] ?? ''),
        ];
    }

    return $rows;
}

/**
 * @return array{ok: bool, error: string}
 */
function oidc_add_allow(string $provider, string $user, string $subject, string $email): array
{
    if (oidc_provider($provider) === null || !oidc_known_user($user)) {
        return ['ok' => false, 'error' => 'Choose a provider and an existing YOURLS user.'];
    }
    $subject = oidc_clean($subject, 200);
    $email = strtolower(oidc_clean($email, 200));
    if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        return ['ok' => false, 'error' => 'That email address is not valid.'];
    }
    if ($subject === '' && $email === '') {
        return ['ok' => false, 'error' => 'Enter a subject or a verified email address.'];
    }
    $data = oidc_data();
    $id = oidc_new_id();
    $data['allow'][$id] = [
        'id' => $id,
        'provider' => $provider,
        'user' => $user,
        'subject' => $subject,
        'email' => $email,
    ];
    oidc_save($data);

    return ['ok' => true, 'error' => ''];
}

/**
 * @return array{ok: bool, error: string}
 */
function oidc_remove_allow(string $id): array
{
    $data = oidc_data();
    if (!isset($data['allow'][$id]) || !is_array($data['allow'][$id])) {
        return ['ok' => false, 'error' => 'That allowlist entry was not found.'];
    }
    $removed = $data['allow'][$id];
    unset($data['allow'][$id]);
    oidc_save($data);
    if (!oidc_password_available() && oidc_passkey_count() < 1 && oidc_way_providers() === []) {
        $data['allow'][$id] = $removed;
        oidc_save($data);

        return ['ok' => false, 'error' => 'Turn password sign-in on or add a passkey before removing the last way in.'];
    }

    return ['ok' => true, 'error' => ''];
}

/**
 * @return array<string, string>|null
 */
function oidc_match_allow(string $provider, string $subject, string $email, bool $emailVerified): ?array
{
    foreach (oidc_allows() as $allow) {
        if ($allow['provider'] !== $provider) {
            continue;
        }
        if ($allow['subject'] !== '' && $subject !== '' && oidc_same($allow['subject'], $subject)) {
            return $allow;
        }
    }
    if (!$emailVerified || $email === '') {
        return null;
    }
    $email = strtolower($email);
    foreach (oidc_allows() as $allow) {
        if ($allow['provider'] === $provider && $allow['email'] !== '' && oidc_same($allow['email'], $email)) {
            return $allow;
        }
    }

    return null;
}
