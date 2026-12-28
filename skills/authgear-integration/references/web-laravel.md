# Laravel

Server-side OIDC authorization code flow with a client secret, using `league/oauth2-client`'s `GenericProvider`.
After the callback the user is logged in to Laravel's own `web` guard (a local `User` matched by the Authgear `sub`);
the Authgear tokens are kept in the server-side Laravel session.

## Requirements

- PHP 8.3 or later, Composer 2, Laravel 13 (Node.js 20.19+ only if you build Breeze/Vite assets)
- league/oauth2-client ^2.10
- Authgear application of type **Regular web app** (Portal card **PHP (Laravel)**, **OIDC tokens**)

## Install

```sh
composer require league/oauth2-client:^2.10
```

Add an `oauth_uid` column to `users` (in Laravel 13 it is in
`database/migrations/0001_01_01_000000_create_users_table.php`, or a new migration for an existing app) and add it
to the `User` model's fillable attributes:

```php
$table->string('oauth_uid')->nullable()->index();
```

## Configure

`.env` (names from the starter's `.env.example`; `AUTHGEAR_POST_LOGOUT_REDIRECT_URI` added):

```sh
AUTHGEAR_PROJECT_URL=https://myapp.authgear.cloud
AUTHGEAR_APP_CLIENT_ID=<client id>
AUTHGEAR_APP_CLIENT_SECRET=<client secret>
AUTHGEAR_APP_REDIRECT_URI=http://localhost:8000/oauth/callback
AUTHGEAR_POST_LOGOUT_REDIRECT_URI=http://localhost:8000/
```

- Endpoint, client ID and client secret: the application's **Settings** tab ([setup-portal.md](setup-portal.md)),
  created in the Portal because it has a client secret. Its URIs can be changed later through
  [setup-mcp.md](setup-mcp.md).
- Register `AUTHGEAR_APP_REDIRECT_URI` under **Authorized Redirect URIs** and `AUTHGEAR_POST_LOGOUT_REDIRECT_URI`
  under **Post Logout Redirect URIs**.

`config/authgear.php`:

```php
<?php

return [
    // Your Authgear project endpoint, e.g. https://myapp.authgear.cloud
    'project_url' => env('AUTHGEAR_PROJECT_URL', ''),

    'client_id' => env('AUTHGEAR_APP_CLIENT_ID', ''),
    'client_secret' => env('AUTHGEAR_APP_CLIENT_SECRET', ''),
    'redirect_uri' => env('AUTHGEAR_APP_REDIRECT_URI', ''),
    'post_logout_redirect_uri' => env('AUTHGEAR_POST_LOGOUT_REDIRECT_URI', ''),

    // offline_access returns a refresh token for API calls.
    'scopes' => env('AUTHGEAR_SCOPES', 'openid offline_access email profile'),

    'authorize_endpoint' => env('AUTHGEAR_PROJECT_URL', '').'/oauth2/authorize',
    'token_endpoint' => env('AUTHGEAR_PROJECT_URL', '').'/oauth2/token',
    'userinfo_endpoint' => env('AUTHGEAR_PROJECT_URL', '').'/oauth2/userinfo',
    'end_session_endpoint' => env('AUTHGEAR_PROJECT_URL', '').'/oauth2/end_session',
];
```

Bind the provider in `app/Providers/AppServiceProvider.php`:

```php
use League\OAuth2\Client\Provider\GenericProvider;

public function register(): void
{
    $this->app->singleton(GenericProvider::class, function () {
        return new GenericProvider([
            'clientId' => config('authgear.client_id'),
            'clientSecret' => config('authgear.client_secret'),
            'redirectUri' => config('authgear.redirect_uri'),
            'urlAuthorize' => config('authgear.authorize_endpoint'),
            'urlAccessToken' => config('authgear.token_endpoint'),
            'urlResourceOwnerDetails' => config('authgear.userinfo_endpoint'),
        ]);
    });
}
```

Routes (`routes/web.php`). Name the login route `login` so the `auth` middleware sends guests to Authgear:

```php
use App\Http\Controllers\OAuthController;

Route::get('/login', [OAuthController::class, 'startAuthorization'])->name('login');
Route::get('/oauth/callback', [OAuthController::class, 'handleRedirect']);
Route::post('/logout', [OAuthController::class, 'logout'])->name('logout');
```

If the app used Breeze or another local-password kit, remove its login/register/password-reset routes so Authgear is
the only way in.

## Log in

`app/Http/Controllers/OAuthController.php`:

```php
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use League\OAuth2\Client\Provider\GenericProvider;
use League\OAuth2\Client\Token\AccessToken;

class OAuthController extends Controller
{
    public function __construct(private GenericProvider $provider)
    {
    }

    public function startAuthorization(Request $request): RedirectResponse
    {
        $authorizationUrl = $this->provider->getAuthorizationUrl([
            'scope' => config('authgear.scopes'),
        ]);

        // Persist the state value to validate it on the callback (CSRF protection).
        $request->session()->put('oauth2state', $this->provider->getState());

        return redirect()->away($authorizationUrl);
    }

    public function handleRedirect(Request $request): RedirectResponse
    {
        $state = $request->query('state');
        $expectedState = $request->session()->pull('oauth2state');

        if (empty($state) || ! is_string($expectedState) || ! hash_equals($expectedState, $state)) {
            return redirect('/')->withErrors(['oauth' => 'Invalid OAuth state. Please try logging in again.']);
        }

        $code = $request->query('code');
        if (empty($code)) {
            return redirect('/')->withErrors(['oauth' => 'Authorization code missing.']);
        }

        try {
            $accessToken = $this->provider->getAccessToken('authorization_code', [
                'code' => $code,
            ]);

            $userInfo = $this->provider->getResourceOwner($accessToken)->toArray();
        } catch (IdentityProviderException $e) {
            report($e);

            return redirect('/')->withErrors(['oauth' => 'Failed to authenticate with Authgear.']);
        }

        if (empty($userInfo['sub'])) {
            return redirect('/')->withErrors(['oauth' => 'Authgear did not return a user identifier.']);
        }

        $user = $this->findOrCreateUser($userInfo);

        Auth::guard('web')->login($user);
        $request->session()->regenerate();

        // Keep the tokens server-side for API calls and logout.
        $request->session()->put('authgear.token', $accessToken->jsonSerialize());
        $request->session()->put('authgear.id_token', $accessToken->getValues()['id_token'] ?? null);

        return redirect()->intended('/dashboard');
    }

    private function findOrCreateUser(array $userInfo): User
    {
        // Match on the stable Authgear subject identifier, never on email alone.
        $user = User::query()->where('oauth_uid', $userInfo['sub'])->first();

        if ($user) {
            return $user;
        }

        // Link to an existing local account by email ONLY when Authgear reports
        // the email as verified. Linking on an unverified email would allow
        // account takeover.
        if (! empty($userInfo['email']) && ($userInfo['email_verified'] ?? false) === true) {
            $existing = User::query()->where('email', $userInfo['email'])->first();

            if ($existing) {
                $existing->oauth_uid = $userInfo['sub'];
                $existing->save();

                return $existing;
            }
        }

        return User::create([
            'name' => $userInfo['email'] ?? $userInfo['sub'],
            'email' => $userInfo['email'] ?? null,
            'oauth_uid' => $userInfo['sub'],
            'password' => Hash::make(Str::random(40)),
        ]);
    }

    // logout() and accessToken() below
}
```

The `users.email` column is NOT NULL in a default Laravel app; make it nullable if users can sign in with a phone
number or username only.

## Logged-in state and user info

After the callback, use Laravel's normal auth: the `auth` middleware, `Auth::user()`, `@auth` in Blade. The local
`User` holds `oauth_uid` (the Authgear `sub`) and `email`. For fresh Authgear claims, call
`$provider->getResourceOwner(new AccessToken($stored))` with a valid token from `accessToken()` below.

## Log out

The logout route is `POST` (Laravel's CSRF protection applies; use a form with `@csrf`). End the Laravel session,
then the Authgear session. `id_token_hint` lets Authgear log out without a confirmation page;
`post_logout_redirect_uri` must be registered.

```php
public function logout(Request $request): RedirectResponse
{
    $idToken = $request->session()->get('authgear.id_token');

    Auth::guard('web')->logout();
    $request->session()->invalidate();
    $request->session()->regenerateToken();

    // End the Authgear session too, then return to the registered post-logout URI.
    $params = array_filter([
        'post_logout_redirect_uri' => config('authgear.post_logout_redirect_uri'),
        'id_token_hint' => $idToken,
    ]);

    return redirect()->away(config('authgear.end_session_endpoint').'?'.http_build_query($params));
}
```

## Settings page

Link to Authgear's hosted account settings (profile, password, MFA, sessions):

```blade
<a href="{{ config('authgear.project_url') }}/settings">Account settings</a>
```

It uses the user's Authgear browser session; if that has ended, Authgear asks them to sign in.

## Call your API

Add to `OAuthController` a helper that returns a valid access token, refreshing an expired one:

```php
public static function accessToken(Request $request, GenericProvider $provider): ?string
{
    $stored = $request->session()->get('authgear.token');
    if ($stored === null) {
        return null;
    }

    $token = new AccessToken($stored);
    if ($token->hasExpired()) {
        $refreshed = $provider->getAccessToken('refresh_token', [
            'refresh_token' => $token->getRefreshToken(),
        ]);
        // Authgear may rotate the refresh token; keep the old one if none is returned.
        $stored = $refreshed->jsonSerialize() + ['refresh_token' => $token->getRefreshToken()];
        $request->session()->put('authgear.token', $stored);
        $token = $refreshed;
    }

    return $token->getToken();
}
```

Use it with the HTTP client:

```php
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use League\OAuth2\Client\Provider\GenericProvider;

Route::get('/orders', function (Request $request, GenericProvider $provider) {
    $accessToken = OAuthController::accessToken($request, $provider);
    if ($accessToken === null) {
        return redirect()->route('login');
    }

    return Http::withToken($accessToken)
        ->get('https://api.example.com/orders')
        ->throw()
        ->json();
})->middleware('auth');
```

- A refresh that throws `IdentityProviderException` (`invalid_grant`) means the refresh token was revoked or
  expired: log the user out and send them to `login`.
- The API validates the token as in [backend-jwt.md](backend-jwt.md). Keep **Issue JWT as access token** on for this
  application.

## Platform setup

| Setting | Value (starter defaults) |
|---|---|
| Authorized Redirect URI | `http://localhost:8000/oauth/callback` |
| Post Logout Redirect URI | `http://localhost:8000/` |

`php artisan serve` listens on port 8000. The starter uses `SESSION_DRIVER=database`, so tokens stay on the server.
Use HTTPS URIs and `SESSION_SECURE_COOKIE=true` in production.

## Common errors

| Symptom | Cause |
|---|---|
| Redirected home with "Invalid OAuth state" | Session cookie lost between `/login` and `/oauth/callback` (different host, e.g. `127.0.0.1:8000` vs `localhost:8000`, or `APP_URL` mismatch). |
| Authgear shows "redirect URI is not allowed" | `AUTHGEAR_APP_REDIRECT_URI` is not in **Authorized Redirect URIs** exactly. |
| "Failed to authenticate with Authgear." and `invalid_client` in the log | Wrong client secret, or the application is not a Regular web app. |
| `Route [login] not defined` | The login route is not named `login`. |
| `Route [verification.send] not defined` after removing Breeze auth routes | Breeze profile views still link to removed routes; remove those links. |
| Logout lands on Authgear's settings page | `post_logout_redirect_uri` is not in **Post Logout Redirect URIs**. |

## Sources

- https://docs.authgear.com/get-started/regular-web-app/laravel
- https://github.com/authgear/authgear-example-laravel
