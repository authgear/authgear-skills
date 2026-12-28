# ASP.NET Core

Server-side OIDC authorization code flow (with PKCE) and a client secret, using
`Microsoft.AspNetCore.Authentication.OpenIdConnect`. The user session is the ASP.NET Core auth cookie;
`SaveTokens = true` keeps the access, refresh and ID tokens in it (encrypted with Data Protection).

## Requirements

- .NET 10 (the starter targets `net10.0`)
- `Microsoft.AspNetCore.Authentication.OpenIdConnect` with the same major version as .NET (10.x for .NET 10; the
  starter pins 10.0.16). Version 11 does not run on .NET 10.
- Authgear application of type **Regular web app** (Portal card **ASP.NET Core MVC**, **OIDC tokens**)

## Install

```sh
dotnet add package Microsoft.AspNetCore.Authentication.OpenIdConnect --version "10.*"
```

The snippets below assume `<ImplicitUsings>enable</ImplicitUsings>` and `<Nullable>enable</Nullable>` in the
`.csproj` (the `dotnet new` default).

## Configure

`appsettings.json` (section and key names from the starter):

```json
{
  "OpenIdConnect": {
    "Issuer": "https://myapp.authgear.cloud",
    "ClientId": "<client id>",
    "ClientSecret": "<client secret>",
    "Scope": "openid offline_access",
    "PostLogoutRedirectUri": "http://localhost:5002"
  },
  "Urls": "http://localhost:5002"
}
```

- `Issuer` is the project endpoint, no trailing slash.
- Endpoint, client ID and client secret: the application's **Settings** tab ([setup-portal.md](setup-portal.md)),
  created in the Portal because it has a client secret. Its URIs can be changed later through
  [setup-mcp.md](setup-mcp.md).
- Keep the secret out of source control: `dotnet user-secrets set "OpenIdConnect:ClientSecret" "<secret>"` in
  development, or the environment variable `OpenIdConnect__ClientSecret`.
- Register `http://localhost:5002/signin-oidc` under **Authorized Redirect URIs** and `http://localhost:5002` under
  **Post Logout Redirect URIs**.

`Program.cs`:

```csharp
using System.Globalization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

var builder = WebApplication.CreateBuilder(args);
var oidc = builder.Configuration.GetSection("OpenIdConnect");

builder.Services.AddAuthentication(options =>
    {
        options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
    })
    .AddCookie()
    .AddOpenIdConnect(options =>
    {
        options.Authority = oidc["Issuer"];
        options.ClientId = oidc["ClientId"];
        options.ClientSecret = oidc["ClientSecret"];
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.MapInboundClaims = false; // keep "sub", "email" as-is
        options.TokenValidationParameters.NameClaimType = "sub";
        options.Scope.Clear();
        foreach (var scope in oidc["Scope"]!.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            options.Scope.Add(scope);
        }
        options.GetClaimsFromUserInfoEndpoint = true;
        options.SaveTokens = true; // store access/refresh/id tokens in the auth cookie
        options.Events.OnRedirectToIdentityProviderForSignOut = context =>
        {
            context.ProtocolMessage.PostLogoutRedirectUri = oidc["PostLogoutRedirectUri"];
            return Task.CompletedTask;
        };
        // Only for a local Authgear on plain HTTP.
        options.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
    });

builder.Services.AddAuthorization();
builder.Services.AddHttpClient();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

// Endpoints from the sections below go here.

app.Run();
```

The handler reads all endpoints from `<Issuer>/.well-known/openid-configuration` and validates the ID token
(issuer, audience = client ID, signature via JWKS). Without `MapInboundClaims = false`, `sub` becomes a long
`http://schemas.xmlsoap.org/...` claim type.

## Log in

Any endpoint with `.RequireAuthorization()` or `[Authorize]` challenges unauthenticated users. Add an explicit login
endpoint for a "Log in" link:

```csharp
app.MapGet("/login", () => Results.Challenge(
    new AuthenticationProperties { RedirectUri = "/" },
    [OpenIdConnectDefaults.AuthenticationScheme]));
```

The handler serves the callback at `/signin-oidc` itself (`response_mode=form_post`); you write no callback code.

## Logged-in state and user info

`context.User` holds the ID token and UserInfo claims under their OIDC names:

```csharp
app.MapGet("/", (HttpContext context) =>
{
    if (context.User.Identity?.IsAuthenticated != true)
    {
        return Results.Content("<a href=\"/login\">Log in</a>", "text/html");
    }
    var sub = context.User.FindFirst("sub")?.Value;
    var email = context.User.FindFirst("email")?.Value;
    var settingsUrl = $"{oidc["Issuer"]}/settings";
    return Results.Content(
        $"""
        <p>Signed in as {System.Net.WebUtility.HtmlEncode(email ?? sub)}</p>
        <p><a href="{settingsUrl}">Account settings</a></p>
        <form method="post" action="/logout"><button>Log out</button></form>
        """,
        "text/html");
});
```

In Razor Pages / MVC use `User.FindFirst("sub")` the same way and `[Authorize]` on protected pages.

## Log out

Sign out of both schemes. The OIDC handler redirects to Authgear's `end_session_endpoint` with `id_token_hint` (from
the saved tokens) and the `post_logout_redirect_uri` set in `OnRedirectToIdentityProviderForSignOut`:

```csharp
app.MapPost("/logout", async (HttpContext context) =>
{
    await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    // Redirects to Authgear's end_session_endpoint with id_token_hint and post_logout_redirect_uri.
    await context.SignOutAsync(OpenIdConnectDefaults.AuthenticationScheme);
});
```

## Settings page

Link to `<Issuer>/settings` (Authgear's hosted account settings: profile, password, MFA, sessions), as in the home
page above. It uses the user's Authgear browser session; if that has ended, Authgear asks them to sign in.

## Call your API

Read the saved access token; refresh it with the refresh token when it is about to expire and write the new tokens
back to the cookie:

```csharp
app.MapGet("/orders", async (HttpContext context, IHttpClientFactory httpClientFactory) =>
{
    var accessToken = await GetAccessTokenAsync(context, httpClientFactory, oidc);
    var client = httpClientFactory.CreateClient();
    client.DefaultRequestHeaders.Authorization = new("Bearer", accessToken);
    var response = await client.GetAsync("https://api.example.com/orders");
    response.EnsureSuccessStatusCode();
    return Results.Content(await response.Content.ReadAsStringAsync(), "application/json");
}).RequireAuthorization();

// After app.Run():

// Returns a valid access token, refreshing it with the refresh token when it expires within a minute.
static async Task<string> GetAccessTokenAsync(HttpContext context, IHttpClientFactory httpClientFactory, IConfigurationSection oidc)
{
    var auth = await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    var properties = auth.Properties!;
    var expiresAt = DateTimeOffset.Parse(properties.GetTokenValue("expires_at")!, CultureInfo.InvariantCulture);
    if (expiresAt > DateTimeOffset.UtcNow.AddMinutes(1))
    {
        return properties.GetTokenValue("access_token")!;
    }

    var client = httpClientFactory.CreateClient();
    var response = await client.PostAsync($"{oidc["Issuer"]}/oauth2/token", new FormUrlEncodedContent(new Dictionary<string, string>
    {
        ["grant_type"] = "refresh_token",
        ["refresh_token"] = properties.GetTokenValue("refresh_token")!,
        ["client_id"] = oidc["ClientId"]!,
        ["client_secret"] = oidc["ClientSecret"]!,
    }));
    response.EnsureSuccessStatusCode();
    var tokens = await response.Content.ReadFromJsonAsync<TokenResponse>();

    properties.UpdateTokenValue("access_token", tokens!.access_token);
    properties.UpdateTokenValue("expires_at",
        DateTimeOffset.UtcNow.AddSeconds(tokens.expires_in).ToString("o", CultureInfo.InvariantCulture));
    if (tokens.refresh_token is not null)
    {
        properties.UpdateTokenValue("refresh_token", tokens.refresh_token);
    }
    await context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, auth.Principal!, properties);
    return tokens.access_token;
}

record TokenResponse(string access_token, int expires_in, string? refresh_token);
```

- Call it before the response starts: `SignInAsync` rewrites the cookie.
- A failed refresh (`invalid_grant`) means the refresh token was revoked or expired: sign the user out and challenge
  again.
- The API validates the token as in [backend-jwt.md](backend-jwt.md). Keep **Issue JWT as access token** on for this
  application.

## Platform setup

| Setting | Value (starter defaults) |
|---|---|
| Authorized Redirect URI | `http://localhost:5002/signin-oidc` |
| Post Logout Redirect URI | `http://localhost:5002` |

Behind a TLS-terminating proxy, call `app.UseForwardedHeaders()` (with `ForwardedHeaders.XForwardedProto`) before
`UseAuthentication()`, or the handler builds an `http://` redirect URI that does not match the registered one.

## Common errors

| Symptom | Cause |
|---|---|
| Authgear shows "redirect URI is not allowed" | `<app URL>/signin-oidc` is not in **Authorized Redirect URIs** exactly (scheme and port included). |
| `IDX20803: Unable to obtain configuration from ...` | `Issuer` is wrong or unreachable, or HTTP without `RequireHttpsMetadata = false`. |
| `Correlation failed.` / `Unable to unprotect the message.State.` on `/signin-oidc` | Correlation cookie lost: app opened on a different host than the redirect URI, or several instances without shared Data Protection keys. |
| `invalid_client` on the token request | Wrong client secret, or the application is not a Regular web app. |
| `User.FindFirst("sub")` is null | `MapInboundClaims` was left `true`. |
| Logout lands on Authgear's settings page | `PostLogoutRedirectUri` is not in **Post Logout Redirect URIs**. |

## Sources

- https://docs.authgear.com/get-started/regular-web-app/asp.net-core-mvc
- https://github.com/authgear/authgear-example-dotnet
