<?php

declare(strict_types=1);

if (!defined('YOURLS_ABSPATH') && !defined('OIDC_TESTING')) {
    http_response_code(403);
    exit;
}

/**
 * @return array{ok: bool, error: string, url: string}
 */
function oidc_begin(string $providerId, string $purpose): array
{
    $fail = static fn (string $error): array => ['ok' => false, 'error' => $error, 'url' => ''];
    if (!oidc_rate_allowed()) {
        oidc_log_failure($providerId, 'rate');

        return $fail('rate');
    }
    $provider = oidc_provider($providerId);
    if ($provider === null || !$provider['usable']) {
        return $fail('provider');
    }
    $user = '';
    if ($purpose === 'link') {
        $user = oidc_current_user();
        if ($user === '') {
            return $fail('sign-in');
        }
    } else {
        $purpose = 'login';
    }
    $state = oidc_b64url(random_bytes(32));
    $nonce = oidc_b64url(random_bytes(32));
    $verifier = oidc_b64url(random_bytes(32));
    oidc_store_transaction($state, [
        'provider' => $provider['id'],
        'nonce' => $nonce,
        'verifier' => $verifier,
        'exp' => oidc_now() + 600,
        'purpose' => $purpose,
        'user' => $user,
    ]);
    $challenge = oidc_pkce_challenge($verifier);
    $query = [
        'client_id' => $provider['client_id'],
        'redirect_uri' => oidc_redirect_uri(),
        'state' => $state,
        'code_challenge' => $challenge,
        'code_challenge_method' => 'S256',
    ];
    if ($provider['kind'] === 'github') {
        $query['scope'] = $provider['scope'];
        $url = 'https://github.com/login/oauth/authorize?' . http_build_query($query);
    } else {
        $doc = oidc_discovery($provider['issuer']);
        if ($doc === null) {
            return $fail('discovery');
        }
        $query['response_type'] = 'code';
        $query['scope'] = $provider['scope'];
        $query['nonce'] = $nonce;
        if ($provider['response_mode'] !== '') {
            $query['response_mode'] = $provider['response_mode'];
        }
        $url = $doc['authorization_endpoint'] . '?' . http_build_query($query);
    }

    return ['ok' => true, 'error' => '', 'url' => $url];
}

/**
 * @param array<string, mixed> $request
 * @return array{ok: bool, error: string, user: string}
 */
function oidc_finish(array $request): array
{
    $providerHint = oidc_clean((string) ($request['provider'] ?? ''), 40);
    if (!oidc_rate_allowed()) {
        return oidc_rejected('rate', $providerHint);
    }
    $state = (string) ($request['state'] ?? '');
    $code = (string) ($request['code'] ?? '');
    $tx = oidc_consume_transaction($state);
    if ($tx === null) {
        return oidc_rejected('state', $providerHint);
    }
    if ($code === '' || strlen($code) > 2048 || oidc_code_used($code)) {
        return oidc_rejected('code', $tx['provider']);
    }
    oidc_mark_code($code);
    $provider = oidc_provider($tx['provider']);
    if ($provider === null || !$provider['usable']) {
        return oidc_rejected('provider', $tx['provider']);
    }
    $identity = $provider['kind'] === 'github'
        ? oidc_github_identity($provider, $code, $tx['verifier'])
        : oidc_code_identity($provider, $code, $tx['verifier'], $tx['nonce']);
    if (!$identity['ok']) {
        return oidc_rejected($identity['error'], $provider['id']);
    }
    $name = oidc_apple_name((string) ($request['user'] ?? ''));
    if ($name !== '') {
        $identity['name'] = $name;
    }
    $email = $identity['verified'] ? $identity['email'] : '';
    if ($tx['purpose'] === 'link') {
        $saved = oidc_save_link($provider['id'], $identity['subject'], $tx['user'], $email, $identity['name']);
        if (!$saved['ok']) {
            return oidc_rejected('unlinked', $provider['id']);
        }
        oidc_rate_clear();

        return ['ok' => true, 'error' => '', 'user' => $tx['user']];
    }
    $linked = oidc_find_link($provider['id'], $identity['subject']);
    if ($linked !== null && oidc_known_user($linked['user'])) {
        oidc_save_link($provider['id'], $identity['subject'], $linked['user'], $email, $identity['name']);
        oidc_rate_clear();

        return ['ok' => true, 'error' => '', 'user' => $linked['user']];
    }
    $allow = oidc_match_allow($provider['id'], $identity['subject'], $identity['email'], $identity['verified']);
    if ($allow === null || !oidc_known_user($allow['user'])) {
        $reason = !$identity['verified'] && ($identity['email'] !== '' || !empty($identity['unverified'])) ? 'unverified_email' : 'unlinked';

        return oidc_rejected($reason, $provider['id']);
    }
    $saved = oidc_save_link($provider['id'], $identity['subject'], $allow['user'], $email, $identity['name']);
    if (!$saved['ok']) {
        return oidc_rejected('unlinked', $provider['id']);
    }
    oidc_rate_clear();

    return ['ok' => true, 'error' => '', 'user' => $allow['user']];
}

/**
 * @return array{ok: bool, error: string, user: string}
 */
function oidc_rejected(string $error, string $provider = ''): array
{
    oidc_rate_fail();
    oidc_log_failure($provider, $error);

    return ['ok' => false, 'error' => $error, 'user' => ''];
}

/**
 * @param array<string, mixed> $provider
 * @return array{ok: bool, error: string, subject: string, email: string, verified: bool, name: string}
 */
function oidc_code_identity(array $provider, string $code, string $verifier, string $nonce): array
{
    $empty = ['ok' => false, 'error' => 'token', 'subject' => '', 'email' => '', 'verified' => false, 'name' => ''];
    $doc = oidc_discovery($provider['issuer']);
    if ($doc === null) {
        return ['ok' => false, 'error' => 'discovery', 'subject' => '', 'email' => '', 'verified' => false, 'name' => ''];
    }
    $secret = $provider['id'] === 'apple' ? oidc_apple_client_secret(oidc_now()) : ['ok' => true, 'secret' => oidc_client_secret($provider['id'])];
    if ($provider['id'] === 'apple' && !$secret['ok']) {
        return ['ok' => false, 'error' => 'provider', 'subject' => '', 'email' => '', 'verified' => false, 'name' => ''];
    }
    $body = http_build_query([
        'grant_type' => 'authorization_code',
        'code' => $code,
        'redirect_uri' => oidc_redirect_uri(),
        'client_id' => $provider['client_id'],
        'client_secret' => (string) $secret['secret'],
        'code_verifier' => $verifier,
    ]);
    $response = oidc_http('POST', (string) $doc['token_endpoint'], ['Content-Type: application/x-www-form-urlencoded', 'Accept: application/json'], $body);
    $parsed = json_decode($response['body'], true);
    $jwt = is_array($parsed) ? (string) ($parsed['id_token'] ?? '') : '';
    if ($response['status'] !== 200 || $jwt === '') {
        return $empty;
    }
    $jwks = oidc_jwks((string) $doc['jwks_uri'], $provider['issuer']);
    $expect = [
        'aud' => (string) $provider['client_id'],
        'iss' => oidc_expected_issuer((string) $provider['issuer'], (string) ($doc['issuer'] ?? '')),
        'nonce' => $nonce,
        'now' => oidc_now(),
    ];
    $verified = oidc_verify_id_token($jwt, $jwks, $expect);
    if (!$verified['ok'] && in_array($verified['error'], ['signature', 'token'], true)) {
        $jwks = oidc_jwks((string) $doc['jwks_uri'], $provider['issuer'], true);
        $verified = oidc_verify_id_token($jwt, $jwks, $expect);
    }
    if (!$verified['ok']) {
        return ['ok' => false, 'error' => $verified['error'], 'subject' => '', 'email' => '', 'verified' => false, 'name' => ''];
    }
    $subject = oidc_clean((string) ($verified['claims']['sub'] ?? ''), 200);
    if ($subject === '') {
        return $empty;
    }
    $email = strtolower(oidc_clean((string) ($verified['claims']['email'] ?? ''), 200));

    return [
        'ok' => true,
        'error' => '',
        'subject' => $subject,
        'email' => filter_var($email, FILTER_VALIDATE_EMAIL) ? $email : '',
        'verified' => oidc_email_verified($verified['claims']['email_verified'] ?? false),
        'unverified' => !oidc_email_verified($verified['claims']['email_verified'] ?? false) && $email !== '',
        'name' => '',
    ];
}

function oidc_expected_issuer(string $configured, string $discovered): string
{
    $issuer = $discovered !== '' ? $discovered : $configured;
    if (preg_match('#^https://login\.microsoftonline\.com/(common|organizations|consumers)(?:/v2\.0)?$#', $issuer)) {
        return 'https://login.microsoftonline.com/{tenantid}/v2.0';
    }

    return $issuer;
}

/**
 * @param array<string, mixed> $provider
 * @return array{ok: bool, error: string, subject: string, email: string, verified: bool, unverified: bool, name: string}
 */
function oidc_github_identity(array $provider, string $code, string $verifier): array
{
    $empty = ['ok' => false, 'error' => 'token', 'subject' => '', 'email' => '', 'verified' => false, 'unverified' => false, 'name' => ''];
    $body = http_build_query([
        'grant_type' => 'authorization_code',
        'code' => $code,
        'redirect_uri' => oidc_redirect_uri(),
        'client_id' => $provider['client_id'],
        'client_secret' => oidc_client_secret($provider['id']),
        'code_verifier' => $verifier,
    ]);
    $token = oidc_http('POST', 'https://github.com/login/oauth/access_token', ['Accept: application/json', 'Content-Type: application/x-www-form-urlencoded'], $body);
    $parsed = json_decode($token['body'], true);
    $access = is_array($parsed) ? (string) ($parsed['access_token'] ?? '') : '';
    if ($token['status'] !== 200 || $access === '') {
        return $empty;
    }
    $headers = ['Accept: application/vnd.github+json', 'Authorization: Bearer ' . $access, 'User-Agent: yourls-oidc-login'];
    $user = oidc_http('GET', 'https://api.github.com/user', $headers);
    $profile = json_decode($user['body'], true);
    if ($user['status'] !== 200 || !is_array($profile) || !isset($profile['id'])) {
        return $empty;
    }
    $emails = oidc_http('GET', 'https://api.github.com/user/emails', $headers);
    $list = json_decode($emails['body'], true);
    $email = '';
    $unverified = false;
    if ($emails['status'] === 200 && is_array($list)) {
        foreach ($list as $row) {
            if (!is_array($row) || ($row['primary'] ?? false) !== true) {
                continue;
            }
            $candidate = strtolower(oidc_clean((string) ($row['email'] ?? ''), 200));
            if (!filter_var($candidate, FILTER_VALIDATE_EMAIL)) {
                continue;
            }
            if (($row['verified'] ?? false) === true) {
                $email = $candidate;
            } else {
                $unverified = true;
            }
        }
    }

    return [
        'ok' => true,
        'error' => '',
        'subject' => oidc_clean((string) $profile['id'], 40),
        'email' => $email,
        'verified' => $email !== '',
        'unverified' => $unverified && $email === '',
        'name' => oidc_clean((string) ($profile['name'] ?? ''), 120),
    ];
}

function oidc_apple_name(string $raw): string
{
    if ($raw === '') {
        return '';
    }
    $parsed = json_decode($raw, true);
    if (!is_array($parsed) || !is_array($parsed['name'] ?? null)) {
        return '';
    }
    $first = oidc_clean((string) ($parsed['name']['firstName'] ?? ''), 60);
    $last = oidc_clean((string) ($parsed['name']['lastName'] ?? ''), 60);

    return trim($first . ' ' . $last);
}
