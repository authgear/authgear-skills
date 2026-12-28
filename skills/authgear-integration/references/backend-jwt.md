# Backend API: validate JWT access tokens

Your API checks the Authgear access token that a frontend (SPA, mobile app) sends as `Authorization: Bearer <token>`,
offline, against the project's JWKS. Token sessions only. For cookie sessions use
[backend-resolver.md](backend-resolver.md); for NestJS use [backend-nestjs.md](backend-nestjs.md).

## Requirements

| Language | Library (tested version) | Runtime |
|---|---|---|
| Python | `PyJWT[crypto]` 2.15 (`PyJWKClient`), Flask 3.1 or FastAPI 0.168 | Python 3.10+ |
| Node.js | `jsonwebtoken` 9.0, `jwks-rsa` 4.1, Express 5 | Node 20.19+ or 22.12+ |
| Go | `github.com/lestrrat-go/jwx/v3` 3.5, `github.com/lestrrat-go/httprc/v3` 3.0 | Go 1.25+ |
| Java | Spring Boot 4.2 `spring-boot-starter-security-oauth2-resource-server` (3.5: see its section) | Java 17+ |
| PHP | `firebase/php-jwt` 7.3, `guzzlehttp/guzzle` 7, `symfony/cache` | PHP 8.1+ |
| ASP.NET Core | `Microsoft.AspNetCore.Authentication.JwtBearer` 10.0 | .NET 10 |

## Prerequisites in Authgear

The backend uses the frontend application's tokens. It needs no application of its own.

1. Turn on **Issue JWT as access token** for the frontend's application (SPA or mobile app). Without it, access tokens
   are opaque and every request fails validation. New applications have it on.
   - Recommended: through the MCP server, set `issue_jwt_access_token: true` on that client
     ([setup-mcp.md](setup-mcp.md)).
   - In the Portal: open the application → **Settings** → **Access Token**, turn it on, then **Save**.
2. Note the project **Endpoint**, e.g. `https://myapp.authgear.cloud`.

Do not create an M2M application for this. M2M is only for service-to-service calls (see "Machine-to-machine tokens").

## Configure

| Variable | Value |
|---|---|
| `AUTHGEAR_ENDPOINT` | Project endpoint, no trailing slash: `https://myapp.authgear.cloud` (or your custom domain) |
| `AUTHGEAR_AUDIENCE` | Optional. Defaults to the endpoint. Set it to your API resource URI only if the frontend requests a `resource` |

## Validate the token

Every sample below checks the same things and returns `401` on any failure:

- `Authorization` header is exactly `Bearer <token>`; missing, other schemes, or extra spaces → 401.
- Signature: RS256 only, key picked by `kid` from `jwks_uri` in `<endpoint>/.well-known/openid-configuration`
  (Authgear serves it at `<endpoint>/oauth2/jwks`). Keys are cached; an unknown `kid` triggers a rate-limited refetch.
- `iss` = the endpoint.
- `aud` contains the endpoint. Authgear sets `aud` to `["<endpoint>"]`; the client ID is in `client_id`, never in
  `aud`. Exception: if the frontend requested a `resource` (e.g. `@authgear/web` `configure({ resource })`), `aud` is
  `["<resource URI>"]` instead and the backend must expect that URI. The frontend's application must be allowed on
  that API resource in the Portal, or login fails with `invalid_target`.
- `exp` (and `iat`).

Access token header: `{"alg": "RS256", "kid": "...", "typ": "at+jwt"}`. Payload (user token):

| Claim | Meaning |
|---|---|
| `sub` | User ID |
| `iss`, `aud`, `exp`, `iat`, `jti` | Standard |
| `client_id` | The frontend application's client ID |
| `scope` | Space-separated scopes |
| `auth_time`, `amr` | When and how the user authenticated |
| `https://authgear.com/claims/user/roles` | Array of the user's effective role keys (empty array when none) |
| `https://authgear.com/claims/user/is_verified` | Boolean |
| `https://authgear.com/claims/user/is_anonymous` | Boolean |
| `https://authgear.com/claims/user/can_reauthenticate` | Boolean |

Email, phone and other profile data are not in the token unless you add them with a JWT hook
(https://docs.authgear.com/admin/user-profiles/add-custom-fields-to-a-jwt-access-token). Fetch them from the frontend
(`fetchUserInfo()`) or the Admin API instead. A valid JWT stays valid until `exp` even if the user is disabled or logs
out; use the resolver when that matters.

## Python (Flask or FastAPI)

```bash
pip install "PyJWT[crypto]>=2.10" flask        # or: fastapi uvicorn
```

`authgear_auth.py`:

```python
import functools
import json
import os
import urllib.request

import jwt
from flask import abort, g, request

AUTHGEAR_ENDPOINT = os.environ["AUTHGEAR_ENDPOINT"].rstrip("/")  # e.g. https://myapp.authgear.cloud
# The endpoint, or your API resource URI if the frontend requests a `resource`.
AUTHGEAR_AUDIENCE = os.environ.get("AUTHGEAR_AUDIENCE", AUTHGEAR_ENDPOINT)
ROLES_CLAIM = "https://authgear.com/claims/user/roles"


@functools.cache
def _jwks_client() -> jwt.PyJWKClient:
    with urllib.request.urlopen(AUTHGEAR_ENDPOINT + "/.well-known/openid-configuration") as r:
        jwks_uri = json.load(r)["jwks_uri"]
    # Caches the key set for 5 minutes; an unknown kid forces a refetch (at most every 30 s).
    return jwt.PyJWKClient(jwks_uri)


def verify_access_token(authorization: str | None) -> dict:
    """Return the claims of a valid Authgear access token; raise jwt.PyJWTError otherwise."""
    if not authorization or not authorization.startswith("Bearer "):
        raise jwt.InvalidTokenError("missing bearer token")
    token = authorization.removeprefix("Bearer ")
    if not token or " " in token:
        raise jwt.InvalidTokenError("malformed bearer token")
    key = _jwks_client().get_signing_key_from_jwt(token)
    return jwt.decode(
        token,
        key.key,
        algorithms=["RS256"],
        issuer=AUTHGEAR_ENDPOINT,
        audience=AUTHGEAR_AUDIENCE,
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )


def require_auth(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        try:
            g.claims = verify_access_token(request.headers.get("Authorization"))
        except jwt.PyJWTError:
            abort(401)
        return view(*args, **kwargs)

    return wrapper
```

Flask route:

```python
from flask import Flask, g
from authgear_auth import ROLES_CLAIM, require_auth

app = Flask(__name__)

@app.get("/api/me")
@require_auth
def me():
    return {"sub": g.claims["sub"], "roles": g.claims.get(ROLES_CLAIM, [])}
```

FastAPI dependency (reuses `verify_access_token`; drop the Flask imports and `require_auth` if you only use FastAPI):

```python
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException
from authgear_auth import ROLES_CLAIM, verify_access_token

def current_claims(authorization: Annotated[str | None, Header()] = None) -> dict:
    try:
        return verify_access_token(authorization)
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, headers={"WWW-Authenticate": "Bearer"})

app = FastAPI()

@app.get("/api/me")
def me(claims: Annotated[dict, Depends(current_claims)]):
    return {"sub": claims["sub"], "roles": claims.get(ROLES_CLAIM, [])}
```

## Node.js (Express)

```bash
npm install jsonwebtoken@9 jwks-rsa@4 express@5
```

`authgear-auth.js` (ES module). The JWKS client is created once, from the discovered `jwks_uri`:

```js
import jwt from "jsonwebtoken";
import jwksRsa from "jwks-rsa";

const AUTHGEAR_ENDPOINT = process.env.AUTHGEAR_ENDPOINT.replace(/\/$/, ""); // e.g. https://myapp.authgear.cloud
// The endpoint, or your API resource URI if the frontend requests a `resource`.
const AUTHGEAR_AUDIENCE = process.env.AUTHGEAR_AUDIENCE ?? AUTHGEAR_ENDPOINT;
export const ROLES_CLAIM = "https://authgear.com/claims/user/roles";

let jwksClientPromise;
function getJwksClient() {
  jwksClientPromise ??= fetch(`${AUTHGEAR_ENDPOINT}/.well-known/openid-configuration`)
    .then((res) => {
      if (!res.ok) throw new Error(`OIDC discovery failed: ${res.status}`);
      return res.json();
    })
    .then(({ jwks_uri }) =>
      // Caches keys by kid; an unknown kid triggers a (rate-limited) refetch.
      jwksRsa({ jwksUri: jwks_uri, cache: true, rateLimit: true, jwksRequestsPerMinute: 10 }),
    )
    .catch((err) => {
      jwksClientPromise = undefined; // retry discovery on the next request
      throw err;
    });
  return jwksClientPromise;
}

export async function verifyAccessToken(authorization) {
  if (!authorization?.startsWith("Bearer ")) throw new Error("missing bearer token");
  const token = authorization.slice("Bearer ".length);
  if (!token || token.includes(" ")) throw new Error("malformed bearer token");

  const client = await getJwksClient();
  const getKey = (header, callback) => {
    client.getSigningKey(header.kid).then(
      (key) => callback(null, key.getPublicKey()),
      (err) => callback(err),
    );
  };
  return new Promise((resolve, reject) => {
    jwt.verify(
      token,
      getKey,
      { algorithms: ["RS256"], issuer: AUTHGEAR_ENDPOINT, audience: AUTHGEAR_AUDIENCE },
      (err, claims) => (err ? reject(err) : resolve(claims)),
    );
  });
}

// Express middleware: sets req.auth to the token claims, or responds 401.
export async function requireAuth(req, res, next) {
  try {
    req.auth = await verifyAccessToken(req.get("Authorization"));
  } catch {
    res.set("WWW-Authenticate", "Bearer").sendStatus(401);
    return;
  }
  next();
}
```

```js
import express from "express";
import { requireAuth, ROLES_CLAIM } from "./authgear-auth.js";

const app = express();
app.get("/api/me", requireAuth, (req, res) => {
  res.json({ sub: req.auth.sub, roles: req.auth[ROLES_CLAIM] ?? [] });
});
app.listen(process.env.PORT ?? 3001);
```

## Go (net/http)

```bash
go get github.com/lestrrat-go/jwx/v3 github.com/lestrrat-go/httprc/v3
```

`authgear.go`. `jwk.Cache` refreshes in the background but does not refetch on an unknown `kid`, so `Verify`
refreshes it once (at most every 30 s) when that happens:

```go
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

const RolesClaim = "https://authgear.com/claims/user/roles"

type claimsKey struct{}

type Verifier struct {
	issuer   string
	audience string
	cache    *jwk.Cache
	jwksURI  string
	keys     jwk.Set

	mu          sync.Mutex
	lastRefresh time.Time
}

// NewVerifier discovers the JWKS URI and starts a background-refreshing key cache.
// audience is the endpoint, or your API resource URI if the frontend requests a `resource`.
func NewVerifier(ctx context.Context, endpoint, audience string) (*Verifier, error) {
	endpoint = strings.TrimSuffix(endpoint, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/.well-known/openid-configuration", nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery: unexpected status %d", resp.StatusCode)
	}
	var doc struct {
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, err
	}

	cache, err := jwk.NewCache(ctx, httprc.NewClient())
	if err != nil {
		return nil, err
	}
	if err := cache.Register(ctx, doc.JWKSURI); err != nil {
		return nil, err
	}
	keys, err := cache.CachedSet(doc.JWKSURI)
	if err != nil {
		return nil, err
	}
	return &Verifier{issuer: endpoint, audience: audience, cache: cache, jwksURI: doc.JWKSURI, keys: keys}, nil
}

func (v *Verifier) Verify(authorization string) (jwt.Token, error) {
	token, ok := strings.CutPrefix(authorization, "Bearer ")
	if !ok || token == "" || strings.Contains(token, " ") {
		return nil, errors.New("missing or malformed bearer token")
	}
	parsed, err := v.parse(token)
	if err != nil && v.refreshIfUnknownKID(token) {
		parsed, err = v.parse(token)
	}
	return parsed, err
}

func (v *Verifier) parse(token string) (jwt.Token, error) {
	// WithKeySet matches the token's kid and uses the key's alg (RS256).
	return jwt.ParseString(token,
		jwt.WithKeySet(v.keys),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithValidate(true),
	)
}

// refreshIfUnknownKID refetches the JWKS (at most every 30 s) when the token's kid
// is not cached, so a rotated key works without waiting for the periodic refresh.
func (v *Verifier) refreshIfUnknownKID(token string) bool {
	msg, err := jws.ParseString(token)
	if err != nil || len(msg.Signatures()) != 1 {
		return false
	}
	kid, ok := msg.Signatures()[0].ProtectedHeaders().KeyID()
	if !ok {
		return false
	}
	if _, found := v.keys.LookupKeyID(kid); found {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if time.Since(v.lastRefresh) < 30*time.Second {
		return false
	}
	v.lastRefresh = time.Now()
	_, err = v.cache.Refresh(context.Background(), v.jwksURI)
	return err == nil
}

// Middleware responds 401 unless the request carries a valid access token.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := v.Verify(r.Header.Get("Authorization"))
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), claimsKey{}, token)))
	})
}

func TokenFromContext(ctx context.Context) (jwt.Token, bool) {
	token, ok := ctx.Value(claimsKey{}).(jwt.Token)
	return token, ok
}

// Roles returns the user's effective role keys; empty when the user has none.
func Roles(token jwt.Token) []string {
	var raw []any // JSON arrays decode to []any; Get into []string fails
	_ = token.Get(RolesClaim, &raw)
	roles := make([]string, 0, len(raw))
	for _, r := range raw {
		if s, ok := r.(string); ok {
			roles = append(roles, s)
		}
	}
	return roles
}
```

```go
verifier, err := NewVerifier(context.Background(), os.Getenv("AUTHGEAR_ENDPOINT"), audience)
if err != nil {
	log.Fatal(err)
}
mux := http.NewServeMux()
mux.Handle("GET /api/me", verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	token, _ := TokenFromContext(r.Context())
	sub, _ := token.Subject()
	_ = json.NewEncoder(w).Encode(map[string]any{"sub": sub, "roles": Roles(token)})
})))
```

## Java (Spring Boot)

Spring Boot 4 (start.spring.io: **Spring Web** + **OAuth2 Resource Server**):

```xml
<dependency>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-starter-security-oauth2-resource-server</artifactId>
</dependency>
<dependency>
  <groupId>org.springframework.boot</groupId>
  <artifactId>spring-boot-starter-webmvc</artifactId>
</dependency>
```

`application.properties`. `issuer-uri` makes Spring read the discovery document, check `iss` and use the JWKS
(cached; refetched on an unknown `kid`):

```properties
spring.security.oauth2.resourceserver.jwt.issuer-uri=${AUTHGEAR_ENDPOINT}
# The endpoint, or your API resource URI if the frontend requests a `resource`.
spring.security.oauth2.resourceserver.jwt.audiences=${AUTHGEAR_AUDIENCE:${AUTHGEAR_ENDPOINT}}
# Role "admin" -> authority ROLE_admin -> hasRole("admin")
spring.security.oauth2.resourceserver.jwt.authorities-claim-name=https://authgear.com/claims/user/roles
spring.security.oauth2.resourceserver.jwt.authority-prefix=ROLE_
```

`SecurityConfig.java`. The `JwtTypeValidator` bean is required: Spring Security 7 accepts only `typ: JWT` by default
and rejects every Authgear token (`typ: at+jwt`) with 401:

```java
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jwt.JwtTypeValidator;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    SecurityFilterChain api(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/admin/**").hasRole("admin")
                .anyRequest().authenticated())
            .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()))
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    // Authgear access tokens have "typ": "at+jwt". Spring Security 7 accepts only "JWT"
    // unless a JwtTypeValidator bean replaces its default.
    @Bean
    JwtTypeValidator authgearAccessTokenType() {
        return new JwtTypeValidator("at+jwt");
    }
}
```

Controller:

```java
@GetMapping("/api/me")
Map<String, Object> me(@AuthenticationPrincipal Jwt jwt) {
    List<String> roles = Objects.requireNonNullElse(
        jwt.getClaimAsStringList("https://authgear.com/claims/user/roles"), List.of());
    return Map.of("sub", jwt.getSubject(), "roles", roles);
}
```

Spring Boot 3.5 (Spring Security 6.5): starters are `spring-boot-starter-oauth2-resource-server` and
`spring-boot-starter-web`; the properties and the `JwtTypeValidator` bean are the same, and Nimbus's own type check
must also be turned off, or tokens fail with `JOSE header typ (type) at+jwt not allowed`:

```java
import org.springframework.boot.autoconfigure.security.oauth2.resource.servlet.JwkSetUriJwtDecoderBuilderCustomizer;

@Bean
JwkSetUriJwtDecoderBuilderCustomizer authgearSkipNimbusTypeCheck() {
    return builder -> builder.validateType(false);
}
```

## PHP

```bash
composer require firebase/php-jwt:^7 guzzlehttp/guzzle:^7 symfony/cache
```

`authgear_auth.php`. php-jwt checks the signature, `exp`, `nbf` and `iat`; `iss` and `aud` are checked by hand.
PHP keeps no state between requests, so the keys live in a PSR-6 cache:

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use Firebase\JWT\CachedKeySet;
use Firebase\JWT\JWT;
use GuzzleHttp\Client;
use GuzzleHttp\Psr7\HttpFactory;
use Symfony\Component\Cache\Adapter\FilesystemAdapter;

const ROLES_CLAIM = 'https://authgear.com/claims/user/roles';

/** Returns the claims of a valid Authgear access token, or throws. */
function verify_access_token(?string $authorization): stdClass
{
    $endpoint = rtrim(getenv('AUTHGEAR_ENDPOINT'), '/'); // e.g. https://myapp.authgear.cloud
    // The endpoint, or your API resource URI if the frontend requests a `resource`.
    $audience = getenv('AUTHGEAR_AUDIENCE') ?: $endpoint;

    if ($authorization === null || !str_starts_with($authorization, 'Bearer ')) {
        throw new UnexpectedValueException('missing bearer token');
    }
    $token = substr($authorization, strlen('Bearer '));
    if ($token === '' || str_contains($token, ' ')) {
        throw new UnexpectedValueException('malformed bearer token');
    }

    // jwks_uri from <endpoint>/.well-known/openid-configuration; fixed for every Authgear project.
    // Keys are cached across requests; an unknown kid triggers a rate-limited refetch.
    $keys = new CachedKeySet(
        $endpoint . '/oauth2/jwks',
        new Client(['timeout' => 5]),
        new HttpFactory(),
        new FilesystemAdapter('authgear-jwks'),
        3600,  // cache keys for 1 hour
        true,  // rate-limit refetches
        'RS256',
    );
    // Verifies the RS256 signature, exp, nbf and iat.
    $claims = JWT::decode($token, $keys);

    if (($claims->iss ?? null) !== $endpoint) {
        throw new UnexpectedValueException('wrong issuer');
    }
    if (!in_array($audience, (array) ($claims->aud ?? []), true)) {
        throw new UnexpectedValueException('wrong audience');
    }
    return $claims;
}
```

```php
<?php
require __DIR__ . '/authgear_auth.php';

header('Content-Type: application/json');
try {
    $claims = verify_access_token($_SERVER['HTTP_AUTHORIZATION'] ?? null);
} catch (Throwable $e) {
    http_response_code(401);
    header('WWW-Authenticate: Bearer');
    echo json_encode(['error' => 'unauthorized']);
    exit;
}
echo json_encode(['sub' => $claims->sub, 'roles' => $claims->{ROLES_CLAIM} ?? []]);
```

In Laravel, call `verify_access_token($request->header('Authorization'))` from a middleware and `abort(401)` on
exception.

## ASP.NET Core

```bash
dotnet add package Microsoft.AspNetCore.Authentication.JwtBearer
```

`Program.cs` (minimal API). JwtBearer reads `{Authority}/.well-known/openid-configuration` and caches the JWKS:

```csharp
using Microsoft.AspNetCore.Authentication.JwtBearer;

const string RolesClaim = "https://authgear.com/claims/user/roles";

var builder = WebApplication.CreateBuilder(args);

// e.g. https://myapp.authgear.cloud (no trailing slash)
var endpoint = builder.Configuration["AUTHGEAR_ENDPOINT"]
    ?? throw new InvalidOperationException("AUTHGEAR_ENDPOINT is not set");
// The endpoint, or your API resource URI if the frontend requests a `resource`.
var audience = builder.Configuration["AUTHGEAR_AUDIENCE"] ?? endpoint;

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        // Reads {Authority}/.well-known/openid-configuration and caches the JWKS (refetched on unknown kid).
        options.Authority = endpoint;
        options.Audience = audience;
        options.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
        options.MapInboundClaims = false; // keep "sub" and the roles claim names as issued
        options.TokenValidationParameters.ValidIssuer = endpoint;
        options.TokenValidationParameters.ValidAlgorithms = ["RS256"];
        options.TokenValidationParameters.NameClaimType = "sub";
        options.TokenValidationParameters.RoleClaimType = RolesClaim;
    });
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/api/me", (HttpContext context) => new
{
    sub = context.User.FindFirst("sub")?.Value,
    roles = context.User.FindAll(RolesClaim).Select(c => c.Value).ToArray(),
}).RequireAuthorization();

app.MapGet("/api/admin/ping", () => new { status = "ok" })
    .RequireAuthorization(policy => policy.RequireRole("admin"));

app.Run();
```

Controllers: `[Authorize]` / `[Authorize(Roles = "admin")]`. JwtBearer allows 5 minutes of clock skew by default
(`TokenValidationParameters.ClockSkew`).

## Read claims and roles

- User ID: `sub`. Roles: `https://authgear.com/claims/user/roles` (array of role keys). Not `roles`, not `scope`.
- Spring maps roles to `ROLE_<key>` authorities (`hasRole("admin")`); ASP.NET maps them to role claims
  (`RequireRole("admin")`); elsewhere check membership in the array (`"admin" in claims[ROLES_CLAIM]`).
- Roles in a JWT are as of issue time. A role change shows up after the frontend refreshes its access token.

## Test with a real token

Call the API from the frontend that already uses an Authgear SDK, after login. The SDK attaches the token, so nobody
has to copy it:

```js
// @authgear/web or @authgear/react-native
const res = await authgear.fetch("http://localhost:3001/api/me");
console.log(res.status); // 200
```

If the caller is a server-rendered web app (Flask, Express, …), call the API from one of its signed-in routes with the
session's access token, and show only the status code. Remove the route after testing.

You can run the unauthenticated check yourself: `curl -i http://localhost:3001/api/me` returns 401.

If the signed-in call fails and the token's claims are needed, **the user** does this in their own terminal: in the
browser's Network tab, copy the token from the request's `Authorization` header (without `Bearer `), then run the
commands below. They print only `typ`, `iss`, `aud` and the status code, which are safe to share.

```bash
read -rs ACCESS_TOKEN && export ACCESS_TOKEN   # paste the token, press Enter; it isn't shown
node -e 'const [h,p]=process.env.ACCESS_TOKEN.split(".").slice(0,2).map(s=>JSON.parse(Buffer.from(s,"base64url")));console.log({typ:h.typ,iss:p.iss,aud:p.aud})'
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:3001/api/me -H "Authorization: Bearer $ACCESS_TOKEN"
unset ACCESS_TOKEN
```

Decode tokens locally like this, not on a website. Authgear has no password grant; do not try to get user tokens with
`grant_type=password`.

## Machine-to-machine tokens

Only for a service (cron job, another backend, CLI) calling your API with no user. In the Portal: create an
**API Resource** (its identifier, e.g. `https://api.example.com`, becomes `aud`), then a **Machine-to-machine**
application allowed on it. The service requests a token at runtime, reading the secret from its own environment or
secret store. Write this call in the service's language; its HTTP form is:

```http
POST /oauth2/token HTTP/1.1
Host: myapp.authgear.cloud
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&resource=https%3A%2F%2Fapi.example.com&client_id=…&client_secret=…
```

Test it by running the service, and log only the response status, not the body: the body holds the access token.

M2M tokens: `aud = ["https://api.example.com"]`, `sub = "client_id_<CLIENT_ID>"`, `scope` = the granted scopes, no
user claims. Validate them with the same code and `AUTHGEAR_AUDIENCE=https://api.example.com`, then check `scope`.

## Common errors

| Symptom | Cause / fix |
|---|---|
| Every token 401; token is short and not three dot-separated parts | Opaque token: turn on **Issue JWT as access token** on the frontend's application, then log in again |
| Every token 401 with an audience error | `aud` is the endpoint (or the resource URI), not the client ID. Check `AUTHGEAR_AUDIENCE` and the token's `aud` |
| Every token 401 with an issuer error | `AUTHGEAR_ENDPOINT` uses a different host than the token's `iss` (custom domain vs `*.authgear.cloud`) |
| Spring: `The Issuer "https://…" provided in the configuration did not match the requested issuer "https://…/"` | Remove the trailing slash from `AUTHGEAR_ENDPOINT` |
| Spring: `the given typ value needs to be one of [JWT]` | Add the `JwtTypeValidator("at+jwt")` bean |
| Spring Boot 3.5: `JOSE header typ (type) at+jwt not allowed` | Add the `validateType(false)` customizer as well |
| ASP.NET: `User.FindFirst("sub")` is null | Set `MapInboundClaims = false` |
| ASP.NET: `The MetadataAddress or Authority must use HTTPS unless disabled for development` | `RequireHttpsMetadata` is true outside Development; use the `https://` endpoint |
| ASP.NET build: `NU1903 ... Microsoft.Bcl.Cryptography 10.0.2` (JwtBearer 10.0.16) | `dotnet add package Microsoft.Bcl.Cryptography` to take the patched version |
| Go: roles always empty | `token.Get` into `[]string` fails; decode into `[]any` as `Roles` does |
| Cookie-based web app: no `Authorization` header at all | Cookie sessions are not JWTs; use [backend-resolver.md](backend-resolver.md) |

## Sources

- https://docs.authgear.com/get-started/backend-api/jwt
- https://docs.authgear.com/reference/tokens/jwt-access-token
- https://docs.authgear.com/get-started/m2m-applications
- https://docs.authgear.com/reference/tokens/m2m-tokens
