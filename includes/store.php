<?php

declare(strict_types=1);

if (!defined('YOURLS_ABSPATH') && !defined('OIDC_TESTING')) {
    http_response_code(403);
    exit;
}

function oidc_option(string $name, mixed $default = null): mixed
{
    if (!function_exists('yourls_get_option')) {
        return $default;
    }
    $value = yourls_get_option($name);

    return $value === false || $value === null ? $default : $value;
}

function oidc_set_option(string $name, mixed $value): void
{
    if (!function_exists('yourls_get_option')) {
        return;
    }
    if (yourls_get_option($name) === false) {
        yourls_add_option($name, $value);
        return;
    }
    yourls_update_option($name, $value);
}

/**
 * @return array<string, mixed>
 */
function oidc_data(): array
{
    $stored = oidc_option('oidc_data', []);
    if (!is_array($stored)) {
        $stored = [];
    }
    foreach (['providers', 'links', 'allow', 'transactions', 'used_codes', 'attempts', 'discovery', 'jwks'] as $key) {
        $stored[$key] = is_array($stored[$key] ?? null) ? $stored[$key] : [];
    }
    $stored['log'] = is_array($stored['log'] ?? null) ? $stored['log'] : [];

    return $stored;
}

/**
 * @param array<string, mixed> $data
 */
function oidc_save(array $data): void
{
    oidc_set_option('oidc_data', $data);
}

function oidc_known_users(): array
{
    global $yourls_user_passwords;
    if (!is_array($yourls_user_passwords ?? null)) {
        return [];
    }
    $names = [];
    foreach (array_keys($yourls_user_passwords) as $name) {
        if (is_string($name) && oidc_valid_username($name)) {
            $names[] = $name;
        }
    }

    return $names;
}

function oidc_valid_username(string $name): bool
{
    return (bool) preg_match('/^[A-Za-z0-9._-]{1,60}$/', $name);
}

function oidc_known_user(string $name): bool
{
    return in_array($name, oidc_known_users(), true);
}

function oidc_current_user(): string
{
    if (defined('YOURLS_USER') && is_string(YOURLS_USER) && oidc_known_user(YOURLS_USER)) {
        return YOURLS_USER;
    }

    return '';
}

function oidc_client_ip(): string
{
    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');

    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

function oidc_now(): int
{
    return isset($GLOBALS['oidc_now']) && is_int($GLOBALS['oidc_now']) ? $GLOBALS['oidc_now'] : time();
}

function oidc_b64url(string $binary): string
{
    return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
}

function oidc_b64url_decode(string $value): string
{
    $value = strtr($value, '-_', '+/');
    $pad = strlen($value) % 4;
    if ($pad > 0) {
        $value .= str_repeat('=', 4 - $pad);
    }
    $binary = base64_decode($value, true);

    return is_string($binary) ? $binary : '';
}

function oidc_same(string $left, string $right): bool
{
    return strlen($left) === strlen($right) && hash_equals($left, $right);
}

function oidc_clean(string $value, int $limit): string
{
    $value = trim(preg_replace('/[\x00-\x1F\x7F]/', '', $value) ?? '');

    return strlen($value) > $limit ? substr($value, 0, $limit) : $value;
}

function oidc_rate_allowed(): bool
{
    $data = oidc_data();
    $key = hash('sha256', oidc_client_ip());
    $row = is_array($data['attempts'][$key] ?? null) ? $data['attempts'][$key] : ['count' => 0, 'start' => oidc_now()];
    if (oidc_now() - (int) ($row['start'] ?? 0) > 600) {
        return true;
    }

    return (int) ($row['count'] ?? 0) < 8;
}

function oidc_rate_fail(): void
{
    $data = oidc_data();
    $key = hash('sha256', oidc_client_ip());
    $row = is_array($data['attempts'][$key] ?? null) ? $data['attempts'][$key] : ['count' => 0, 'start' => oidc_now()];
    if (oidc_now() - (int) ($row['start'] ?? 0) > 600) {
        $row = ['count' => 0, 'start' => oidc_now()];
    }
    $row['count'] = (int) $row['count'] + 1;
    $data['attempts'][$key] = $row;
    oidc_save($data);
}

function oidc_rate_clear(): void
{
    $data = oidc_data();
    unset($data['attempts'][hash('sha256', oidc_client_ip())]);
    oidc_save($data);
}

function oidc_log_failure(string $provider, string $reason): void
{
    $data = oidc_data();
    $data['log'][] = [
        'time' => oidc_now(),
        'provider' => oidc_clean($provider, 40),
        'reason' => oidc_clean($reason, 40),
    ];
    $data['log'] = array_slice($data['log'], -40);
    oidc_save($data);
}

/**
 * @return list<array{time: int, provider: string, reason: string}>
 */
function oidc_recent_failures(): array
{
    $rows = [];
    foreach (oidc_data()['log'] as $row) {
        if (!is_array($row)) {
            continue;
        }
        $rows[] = [
            'time' => (int) ($row['time'] ?? 0),
            'provider' => (string) ($row['provider'] ?? ''),
            'reason' => (string) ($row['reason'] ?? ''),
        ];
    }

    return $rows;
}

function oidc_pkce_challenge(string $verifier): string
{
    return oidc_b64url(hash('sha256', $verifier, true));
}

/**
 * @param array{provider: string, nonce: string, verifier: string, exp: int, purpose: string, user: string} $row
 */
function oidc_store_transaction(string $state, array $row): void
{
    $data = oidc_data();
    $now = oidc_now();
    foreach ($data['transactions'] as $hash => $stored) {
        if (!is_array($stored) || (int) ($stored['exp'] ?? 0) < $now) {
            unset($data['transactions'][$hash]);
        }
    }
    $data['transactions'][hash('sha256', $state)] = $row;
    oidc_save($data);
}

/**
 * @return array{provider: string, nonce: string, verifier: string, exp: int, purpose: string, user: string}|null
 */
function oidc_consume_transaction(string $state): ?array
{
    if (strlen($state) < 20) {
        return null;
    }
    $data = oidc_data();
    $hash = hash('sha256', $state);
    $row = $data['transactions'][$hash] ?? null;
    unset($data['transactions'][$hash]);
    oidc_save($data);
    if (!is_array($row) || (int) ($row['exp'] ?? 0) < oidc_now()) {
        return null;
    }

    return [
        'provider' => (string) ($row['provider'] ?? ''),
        'nonce' => (string) ($row['nonce'] ?? ''),
        'verifier' => (string) ($row['verifier'] ?? ''),
        'exp' => (int) ($row['exp'] ?? 0),
        'purpose' => (string) ($row['purpose'] ?? ''),
        'user' => (string) ($row['user'] ?? ''),
    ];
}

function oidc_code_used(string $code): bool
{
    $data = oidc_data();
    $hash = hash('sha256', $code);
    $exp = (int) ($data['used_codes'][$hash] ?? 0);

    return $exp >= oidc_now();
}

function oidc_mark_code(string $code): void
{
    $data = oidc_data();
    $now = oidc_now();
    foreach ($data['used_codes'] as $hash => $exp) {
        if ((int) $exp < $now) {
            unset($data['used_codes'][$hash]);
        }
    }
    $data['used_codes'][hash('sha256', $code)] = $now + 600;
    oidc_save($data);
}
