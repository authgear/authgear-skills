# PHP

Plain PHP (no framework): server-side OIDC authorization code flow with a client secret, using
`league/oauth2-client`'s `GenericProvider`. Tokens live in the PHP session (`$_SESSION`).

## Requirements

- PHP 8.2 or later, Composer
- league/oauth2-client ^2.10, vlucas/phpdotenv ^5.8 (the starter's `composer.json`)
- Authgear application of type **Regular web app** / confidential client. The docs use the Portal card
  **Other OIDC/SAML compatible**; any card that creates a client with a client secret works.

## Install

```sh
composer require league/oauth2-client:^2.10 vlucas/phpdotenv:^5.8
```

## Configure

`.env` (names from the starter's `.env.example`; `POST_LOGOUT_REDIRECT_URI` added):

```sh
APP_URL="https://myapp.authgear.cloud"
CLIENT_ID="<client id>"
CLIENT_SECRET="<client secret>"
REDIRECT_URI="http://localhost:8000/callback.php"
POST_LOGOUT_REDIRECT_URI="http://localhost:8000/"
```

- `APP_URL` is the Authgear project endpoint, not your app's URL.
- Endpoint, client ID and client secret: the application's **Settings** tab ([setup-portal.md](setup-portal.md)),
  created in the Portal because it has a client secret. Its URIs can be changed later through
  [setup-mcp.md](setup-mcp.md).
- Register `REDIRECT_URI` under **Authorized Redirect URIs** and `POST_LOGOUT_REDIRECT_URI` under
  **Post Logout Redirect URIs**. Keep `.env` out of the web root or deny access to it.

`config.php`, included by every page:

```php
<?php
require __DIR__ . '/vendor/autoload.php';

$dotenv = Dotenv\Dotenv::createImmutable(__DIR__);
$dotenv->load();

session_set_cookie_params(['httponly' => true, 'samesite' => 'Lax', 'secure' => !empty($_SERVER['HTTPS'])]);
session_start();

$appUrl = rtrim($_ENV['APP_URL'], '/');

$provider = new \League\OAuth2\Client\Provider\GenericProvider([
    'clientId'                => $_ENV['CLIENT_ID'],
    'clientSecret'            => $_ENV['CLIENT_SECRET'],
    'redirectUri'             => $_ENV['REDIRECT_URI'],
    'urlAuthorize'            => $appUrl . '/oauth2/authorize',
    'urlAccessToken'          => $appUrl . '/oauth2/token',
    'urlResourceOwnerDetails' => $appUrl . '/oauth2/userinfo',
    'scopes'                  => 'openid offline_access',
]);
```

Load the autoloader before `session_start()`: the session stores `AccessToken` objects. Pass `scopes` as one
space-separated string; an array would be joined with commas.

## Log in

`login.php` stores the state; `callback.php` (the `REDIRECT_URI`) checks it and exchanges the code.

```php
<?php
// login.php
require __DIR__ . '/config.php';

$authorizationUrl = $provider->getAuthorizationUrl();
// Store state to check it in callback.php (CSRF protection).
$_SESSION['oauth2state'] = $provider->getState();

header('Location: ' . $authorizationUrl);
exit;
```

```php
<?php
// callback.php
require __DIR__ . '/config.php';

$expectedState = $_SESSION['oauth2state'] ?? null;
unset($_SESSION['oauth2state']);

if (empty($_GET['state']) || !is_string($expectedState) || !hash_equals($expectedState, $_GET['state'])) {
    http_response_code(400);
    exit('Invalid state');
}
if (empty($_GET['code'])) {
    http_response_code(400);
    exit('Login failed: ' . htmlspecialchars($_GET['error'] ?? 'no code'));
}

try {
    $token = $provider->getAccessToken('authorization_code', ['code' => $_GET['code']]);
} catch (\League\OAuth2\Client\Provider\Exception\IdentityProviderException $e) {
    error_log('Token exchange failed: ' . $e->getMessage());
    http_response_code(502);
    exit('Login could not complete');
}

session_regenerate_id(true);
$_SESSION['accessToken'] = $token;
$_SESSION['idToken'] = $token->getValues()['id_token'] ?? null;

header('Location: /');
exit;
```

## Logged-in state and user info

Add this helper to `config.php`. It returns a valid token (refreshing an expired one) or `null` when logged out:

```php
function currentAccessToken(\League\OAuth2\Client\Provider\GenericProvider $provider): ?\League\OAuth2\Client\Token\AccessToken
{
    $token = $_SESSION['accessToken'] ?? null;
    if ($token === null) {
        return null;
    }
    if ($token->hasExpired()) {
        $newToken = $provider->getAccessToken('refresh_token', [
            'refresh_token' => $token->getRefreshToken(),
        ]);
        // Keep the old refresh token when Authgear does not return a new one.
        if ($newToken->getRefreshToken() === null) {
            $newToken = new \League\OAuth2\Client\Token\AccessToken(
                $newToken->jsonSerialize() + ['refresh_token' => $token->getRefreshToken()]
            );
        }
        $_SESSION['accessToken'] = $token = $newToken;
    }
    return $token;
}
```

`getResourceOwner()` calls the UserInfo endpoint:

```php
<?php
// index.php
require __DIR__ . '/config.php';

$token = currentAccessToken($provider);
$user = $token ? $provider->getResourceOwner($token)->toArray() : null;
?>
<?php if ($user): ?>
    <p>Signed in as <?= htmlspecialchars($user['email'] ?? $user['sub']) ?></p>
    <p><a href="<?= htmlspecialchars($appUrl . '/settings') ?>">Account settings</a></p>
    <p><a href="logout.php">Log out</a></p>
<?php else: ?>
    <p><a href="login.php">Log in</a></p>
<?php endif; ?>
```

`sub` is always present; `email` only when the user has one. A refresh that throws `IdentityProviderException`
(`invalid_grant`) means the refresh token was revoked or expired: clear the session and send the user to `login.php`.

## Log out

Revoke the refresh token, destroy the PHP session, then end the Authgear session. `id_token_hint` lets Authgear log
out without a confirmation page; `post_logout_redirect_uri` must be registered.

```php
<?php
// logout.php
require __DIR__ . '/config.php';

$token = $_SESSION['accessToken'] ?? null;
$idToken = $_SESSION['idToken'] ?? null;

// Revoke the refresh token so it cannot be used again.
if ($token !== null && $token->getRefreshToken() !== null) {
    try {
        $provider->getResponse($provider->getRequest('POST', $appUrl . '/oauth2/revoke', [
            'headers' => ['Content-Type' => 'application/x-www-form-urlencoded'],
            'body'    => http_build_query(['token' => $token->getRefreshToken()]),
        ]));
    } catch (\Throwable $e) {
        error_log('Token revoke failed: ' . $e->getMessage());
    }
}

$_SESSION = [];
session_destroy();

// End the Authgear session too, then come back to POST_LOGOUT_REDIRECT_URI.
$params = ['post_logout_redirect_uri' => $_ENV['POST_LOGOUT_REDIRECT_URI']];
if ($idToken !== null) {
    $params['id_token_hint'] = $idToken;
}
header('Location: ' . $appUrl . '/oauth2/end_session?' . http_build_query($params));
exit;
```

## Settings page

Link to `$appUrl . '/settings'` (Authgear's hosted account settings: profile, password, MFA, sessions). It uses the
user's Authgear browser session; if that has ended, Authgear asks them to sign in.

## Call your API

`getAuthenticatedRequest()` adds `Authorization: Bearer <access token>`. Get the token through
`currentAccessToken()` so it is refreshed first:

```php
<?php
// api.php
require __DIR__ . '/config.php';

$token = currentAccessToken($provider);
if ($token === null) {
    header('Location: login.php');
    exit;
}

$request = $provider->getAuthenticatedRequest('GET', 'https://api.example.com/orders', $token);
$response = $provider->getResponse($request);

header('Content-Type: application/json');
echo $response->getBody();
```

The API validates the token as in [backend-jwt.md](backend-jwt.md). Keep **Issue JWT as access token** on for this
application.

## Platform setup

| Setting | Value (example) |
|---|---|
| Authorized Redirect URI | `http://localhost:8000/callback.php` |
| Post Logout Redirect URI | `http://localhost:8000/` |

Run locally with `php -S localhost:8000`. The starter instead handles the code on `index.php` with
`REDIRECT_URI=http://localhost`; whichever page you use, register that exact URL.

## Common errors

| Symptom | Cause |
|---|---|
| "Invalid state" on every login | Session cookie lost between `login.php` and `callback.php` (different host, e.g. `127.0.0.1` vs `localhost`). |
| Authgear shows "redirect URI is not allowed" | `REDIRECT_URI` is not in **Authorized Redirect URIs** exactly. |
| `IdentityProviderException: invalid_client` | Wrong client secret, or the client has no secret (not a confidential client). |
| `__PHP_Incomplete_Class` from the session | `session_start()` ran before `vendor/autoload.php` was loaded. |
| Logout lands on Authgear's settings page | `post_logout_redirect_uri` is not in **Post Logout Redirect URIs**. |

## Sources

- https://docs.authgear.com/get-started/regular-web-app/php
- https://github.com/authgear/authgear-example-php
