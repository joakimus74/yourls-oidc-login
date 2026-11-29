<?php
/*
Plugin Name: External sign-in
Plugin URI: https://yourls.org/
Description: OpenID Connect sign-in for Google, Microsoft, Apple, and custom providers, plus GitHub. Accounts must be linked first.
Version: 1.0.0
Author: YOURLS AI Connector contributors
Author URI: https://yourls.org/
License: MIT
*/

if (!defined('YOURLS_ABSPATH')) {
    http_response_code(403);
    exit;
}

define('OIDC_VERSION', '1.0.0');

$oidcAutoload = __DIR__ . '/vendor/autoload.php';
if (is_file($oidcAutoload)) {
    require_once $oidcAutoload;
}

require_once __DIR__ . '/includes/store.php';
require_once __DIR__ . '/includes/providers.php';
require_once __DIR__ . '/includes/token.php';
require_once __DIR__ . '/includes/flow.php';
require_once __DIR__ . '/includes/pages.php';
require_once __DIR__ . '/includes/http.php';
require_once __DIR__ . '/includes/api.php';
require_once __DIR__ . '/includes/admin.php';

foreach ([
    'list-oidc-providers' => 'oidc_api_providers',
    'list-oidc-links' => 'oidc_api_links',
    'unlink-oidc' => 'oidc_api_unlink',
    'add-oidc-allow' => 'oidc_api_allow_add',
    'remove-oidc-allow' => 'oidc_api_allow_remove',
    'set-oidc-provider' => 'oidc_api_provider_set',
] as $oidcAction => $oidcCallback) {
    yourls_add_filter('api_action_' . $oidcAction, $oidcCallback);
}

yourls_add_filter('ai_connector_actions', 'oidc_filter_actions');
yourls_add_filter('fpt_auth_modules', 'oidc_auth_module');
yourls_add_filter('pk_linked_identities', 'oidc_filter_linked');
yourls_add_action('plugins_loaded', 'oidc_dispatch');
yourls_add_action('plugins_loaded', 'oidc_register_admin_page');
yourls_add_action('pre_html_head', 'oidc_login_headers');
yourls_add_filter('shunt_no_frame_header', 'oidc_shunt_frame_header');
yourls_add_action('html_head', 'oidc_login_head');
yourls_add_filter('setcookie_httponly', 'oidc_cookie_httponly');
yourls_add_filter('setcookie_samesite', 'oidc_cookie_samesite');
yourls_add_action('login_form_bottom', 'oidc_login_fallback');
