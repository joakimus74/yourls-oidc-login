<?php

declare(strict_types=1);

if (!defined('YOURLS_ABSPATH') && !defined('OIDC_TESTING')) {
    http_response_code(403);
    exit;
}

use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\SignatureInvalidException;

/**
 * @param array<string, mixed> $jwks
 * @param array{aud: string, iss: string, nonce: string, now: int} $expect
 * @return array{ok: bool, error: string, claims: array<string, mixed>}
 */
function oidc_verify_id_token(string $jwt, array $jwks, array $expect): array
{
    $empty = ['ok' => false, 'error' => 'token', 'claims' => []];
    $parts = explode('.', $jwt);
    if (count($parts) !== 3) {
        return $empty;
    }
    $header = json_decode(oidc_b64url_decode($parts[0]), true);
    if (!is_array($header) || !in_array($header['alg'] ?? '', ['RS256', 'ES256'], true)) {
        return ['ok' => false, 'error' => 'signature', 'claims' => []];
    }
    if (!isset($header['kid']) || !is_string($header['kid']) || $header['kid'] === '') {
        return ['ok' => false, 'error' => 'signature', 'claims' => []];
    }
    $previousTime = JWT::$timestamp;
    $previousLeeway = JWT::$leeway;
    JWT::$timestamp = $expect['now'];
    JWT::$leeway = 60;
    try {
        $keys = JWK::parseKeySet($jwks);
        $decoded = JWT::decode($jwt, $keys);
    } catch (ExpiredException | BeforeValidException) {
        return ['ok' => false, 'error' => 'expired', 'claims' => []];
    } catch (SignatureInvalidException) {
        return ['ok' => false, 'error' => 'signature', 'claims' => []];
    } catch (Throwable) {
        return $empty;
    } finally {
        JWT::$timestamp = $previousTime;
        JWT::$leeway = $previousLeeway;
    }
    $claims = oidc_claim_array($decoded);
    $problem = oidc_claim_problem($claims, $expect);
    if ($problem !== '') {
        return ['ok' => false, 'error' => $problem, 'claims' => []];
    }

    return ['ok' => true, 'error' => '', 'claims' => $claims];
}

/**
 * @return array<string, mixed>
 */
function oidc_claim_array(object $decoded): array
{
    $claims = [];
    foreach (get_object_vars($decoded) as $key => $value) {
        if (is_scalar($value) || $value === null) {
            $claims[$key] = $value;
        } elseif ($key === 'aud' && is_array($value)) {
            $claims[$key] = array_values(array_map('strval', $value));
        }
    }

    return $claims;
}

/**
 * @param array<string, mixed> $claims
 * @param array{aud: string, iss: string, nonce: string, now: int} $expect
 */
function oidc_claim_problem(array $claims, array $expect): string
{
    $now = $expect['now'];
    $exp = isset($claims['exp']) ? (int) $claims['exp'] : 0;
    $iat = isset($claims['iat']) ? (int) $claims['iat'] : 0;
    if ($exp < 1 || ($exp + 60) < $now) {
        return 'expired';
    }
    if ($iat < 1 || $iat > ($now + 60)) {
        return 'expired';
    }
    if (!oidc_issuer_matches($expect['iss'], (string) ($claims['iss'] ?? ''), $claims)) {
        return 'issuer';
    }
    $aud = $claims['aud'] ?? '';
    $audiences = is_array($aud) ? $aud : [(string) $aud];
    if (!in_array($expect['aud'], $audiences, true)) {
        return 'audience';
    }
    $azp = (string) ($claims['azp'] ?? '');
    if ($azp !== '' && !oidc_same($azp, $expect['aud'])) {
        return 'audience';
    }
    if (count($audiences) > 1 && $azp === '') {
        return 'audience';
    }
    $nonce = (string) ($claims['nonce'] ?? '');
    if ($expect['nonce'] === '' || !oidc_same($nonce, $expect['nonce'])) {
        return 'nonce';
    }

    return '';
}

/**
 * @param array<string, mixed> $claims
 */
function oidc_issuer_matches(string $expected, string $actual, array $claims): bool
{
    if ($expected === '' || $actual === '') {
        return false;
    }
    if (preg_match('#^https://login\.microsoftonline\.com/(common|organizations|consumers)(?:/v2\.0)?$#', $expected)) {
        $expected = 'https://login.microsoftonline.com/{tenantid}/v2.0';
    }
    if (oidc_same($expected, $actual)) {
        return true;
    }
    if (!str_contains($expected, '{tenantid}') && !str_contains($expected, '{tid}')) {
        return false;
    }
    $tid = (string) ($claims['tid'] ?? '');
    if (!preg_match('/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/', $tid)) {
        return false;
    }
    $concrete = str_replace(['{tenantid}', '{tid}'], $tid, $expected);

    return oidc_same($concrete, $actual);
}

function oidc_email_verified(mixed $value): bool
{
    return $value === true || $value === 1 || $value === '1' || $value === 'true';
}

/**
 * @return array{ok: bool, error: string, secret: string}
 */
function oidc_apple_client_secret(int $now): array
{
    $key = oidc_apple_material();
    $team = oidc_setting('apple_team_id');
    $kid = oidc_setting('apple_key_id');
    $client = oidc_builtin_client_id('apple');
    if ($key === '' || $team === '' || $kid === '' || $client === '') {
        return ['ok' => false, 'error' => 'provider', 'secret' => ''];
    }
    try {
        $secret = JWT::encode(
            ['iss' => $team, 'iat' => $now, 'exp' => $now + 3600, 'aud' => 'https://appleid.apple.com', 'sub' => $client],
            $key,
            'ES256',
            $kid,
        );
    } catch (Throwable) {
        return ['ok' => false, 'error' => 'provider', 'secret' => ''];
    }

    return ['ok' => true, 'error' => '', 'secret' => $secret];
}

/**
 * @return array{status: int, body: string, error: string}
 */
function oidc_http(string $method, string $url, array $headers = [], string $body = ''): array
{
    if (is_callable($GLOBALS['oidc_http'] ?? null)) {
        $result = ($GLOBALS['oidc_http'])($method, $url, $headers, $body);

        return is_array($result) ? [
            'status' => (int) ($result['status'] ?? 0),
            'body' => (string) ($result['body'] ?? ''),
            'error' => (string) ($result['error'] ?? ''),
        ] : ['status' => 0, 'body' => '', 'error' => 'http'];
    }
    if (!oidc_issuer_ok(oidc_origin($url))) {
        return ['status' => 0, 'body' => '', 'error' => 'http'];
    }
    if (!function_exists('curl_init')) {
        return oidc_http_stream($method, $url, $headers, $body);
    }
    $ch = curl_init($url);
    if ($ch === false) {
        return ['status' => 0, 'body' => '', 'error' => 'http'];
    }
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_POSTFIELDS => $body !== '' ? $body : null,
        CURLOPT_TIMEOUT => 10,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
    ]);
    $raw = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);

    return ['status' => $status, 'body' => is_string($raw) ? $raw : '', 'error' => ''];
}

/**
 * @param list<string> $headers
 * @return array{status: int, body: string, error: string}
 */
function oidc_http_stream(string $method, string $url, array $headers, string $body): array
{
    $context = stream_context_create([
        'http' => [
            'method' => $method,
            'header' => implode("\r\n", $headers),
            'content' => $body,
            'timeout' => 10,
            'follow_location' => 0,
            'ignore_errors' => true,
        ],
    ]);
    $raw = @file_get_contents($url, false, $context);
    $status = 0;
    if (isset($http_response_header[0]) && preg_match('/\s(\d{3})\b/', (string) $http_response_header[0], $match)) {
        $status = (int) $match[1];
    }

    return ['status' => $status, 'body' => is_string($raw) ? $raw : '', 'error' => $raw === false ? 'http' : ''];
}

function oidc_origin(string $url): string
{
    $parts = parse_url($url);
    if (!is_array($parts) || !isset($parts['scheme'], $parts['host'])) {
        return '';
    }
    $origin = $parts['scheme'] . '://' . $parts['host'];
    if (isset($parts['port'])) {
        $origin .= ':' . $parts['port'];
    }

    return $origin;
}

/**
 * @return array<string, mixed>|null
 */
function oidc_discovery(string $issuer, bool $refresh = false): ?array
{
    $issuer = rtrim($issuer, '/');
    if (!oidc_issuer_ok($issuer)) {
        return null;
    }
    $data = oidc_data();
    $cached = $data['discovery'][$issuer] ?? null;
    if (!$refresh && is_array($cached) && (int) ($cached['at'] ?? 0) + 3600 > oidc_now() && is_array($cached['doc'] ?? null)) {
        return $cached['doc'];
    }
    $response = oidc_http('GET', $issuer . '/.well-known/openid-configuration', ['Accept: application/json']);
    if ($response['status'] !== 200 || strlen($response['body']) > 65536) {
        return null;
    }
    $doc = json_decode($response['body'], true);
    if (!is_array($doc) || !isset($doc['authorization_endpoint'], $doc['token_endpoint'], $doc['jwks_uri'], $doc['issuer'])) {
        return null;
    }
    foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $key) {
        if (!is_string($doc[$key]) || !oidc_endpoint_ok((string) $doc[$key], $issuer)) {
            return null;
        }
    }
    $data = oidc_data();
    $data['discovery'][$issuer] = ['at' => oidc_now(), 'doc' => $doc];
    oidc_save($data);

    return $doc;
}

function oidc_endpoint_ok(string $url, string $issuer): bool
{
    $endpoint = parse_url($url);
    $base = parse_url($issuer);
    if (!is_array($endpoint) || !is_array($base)) {
        return false;
    }
    $host = strtolower((string) ($endpoint['host'] ?? ''));
    if (!oidc_issuer_ok(oidc_origin($url))) {
        return false;
    }

    $issuerHost = strtolower((string) ($base['host'] ?? ''));
    if ($host === $issuerHost) {
        return true;
    }
    // Some providers publish endpoints on sibling hosts they own. Allow only those known pairs, over https.
    $known = [
        'accounts.google.com' => ['oauth2.googleapis.com', 'www.googleapis.com', 'openidconnect.googleapis.com'],
    ];
    if (strtolower((string) ($endpoint['scheme'] ?? '')) !== 'https') {
        return false;
    }

    return in_array($host, $known[$issuerHost] ?? [], true);
}

/**
 * @return array<string, mixed>
 */
function oidc_jwks(string $url, string $issuer, bool $refresh = false): array
{
    if (!oidc_endpoint_ok($url, $issuer)) {
        return [];
    }
    $data = oidc_data();
    $cached = $data['jwks'][$url] ?? null;
    if (!$refresh && is_array($cached) && (int) ($cached['at'] ?? 0) + 3600 > oidc_now() && is_array($cached['doc'] ?? null)) {
        return $cached['doc'];
    }
    $response = oidc_http('GET', $url, ['Accept: application/json']);
    if ($response['status'] !== 200 || strlen($response['body']) > 65536) {
        return is_array($cached['doc'] ?? null) ? $cached['doc'] : [];
    }
    $doc = json_decode($response['body'], true);
    if (!is_array($doc) || !is_array($doc['keys'] ?? null)) {
        return [];
    }
    $data = oidc_data();
    $data['jwks'][$url] = ['at' => oidc_now(), 'doc' => $doc];
    oidc_save($data);

    return $doc;
}
