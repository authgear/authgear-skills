# Java Spring Boot

Server-side OIDC authorization code flow (with PKCE) and a client secret, using Spring Security's OAuth2 Client
(`oauth2Login`). The user session is the servlet `HttpSession`; Spring keeps the tokens in its
`OAuth2AuthorizedClientService` and refreshes them with the refresh token.

## Requirements

- Java 17 or later (21 recommended)
- Spring Boot 4 (4.2.1 at the time of writing; Spring Security 7). The Boot 4 starter is
  `spring-boot-starter-security-oauth2-client`; Boot 3 used `spring-boot-starter-oauth2-client`.
- Authgear application of type **Regular web app** (Portal card **Java (Spring Boot)**, **OIDC tokens**)

## Install

New project: [Spring Initializr](https://start.spring.io/) with **Spring Web**, **OAuth2 Client** and **Thymeleaf**.
Existing project, add to `pom.xml` (versions come from the Boot parent):

```xml
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-webmvc</artifactId>
</dependency>
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-security-oauth2-client</artifactId>
</dependency>
<dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-thymeleaf</artifactId>
</dependency>
<dependency>
    <groupId>org.thymeleaf.extras</groupId>
    <artifactId>thymeleaf-extras-springsecurity6</artifactId>
</dependency>
```

Gradle: `implementation("org.springframework.boot:spring-boot-starter-security-oauth2-client")` and the same
artifacts.

## Configure

`src/main/resources/application.properties` (registration ID `authgear`, as in the docs):

```properties
spring.security.oauth2.client.registration.authgear.client-id=${AUTHGEAR_CLIENT_ID}
spring.security.oauth2.client.registration.authgear.client-secret=${AUTHGEAR_CLIENT_SECRET}
spring.security.oauth2.client.registration.authgear.authorization-grant-type=authorization_code
spring.security.oauth2.client.registration.authgear.scope=openid,offline_access
spring.security.oauth2.client.registration.authgear.redirect-uri={baseUrl}/login/oauth2/code/{registrationId}
spring.security.oauth2.client.provider.authgear.issuer-uri=${AUTHGEAR_ENDPOINT}
authgear.endpoint=${AUTHGEAR_ENDPOINT}
```

- Set `AUTHGEAR_ENDPOINT` (for example `https://myapp.authgear.cloud`, no trailing slash: it must equal the issuer),
  `AUTHGEAR_CLIENT_ID` and `AUTHGEAR_CLIENT_SECRET` as environment variables.
- Endpoint, client ID and client secret: the application's **Settings** tab ([setup-portal.md](setup-portal.md)),
  created in the Portal because it has a client secret. Its URIs can be changed later through
  [setup-mcp.md](setup-mcp.md).
- Register `http://localhost:8080/login/oauth2/code/authgear` under **Authorized Redirect URIs** and
  `http://localhost:8080/` under **Post Logout Redirect URIs**.
- `issuer-uri` makes Spring read the token, JWKS, UserInfo and end-session endpoints from the discovery document at
  startup; the app does not start if the endpoint is unreachable.

## Log in

`SecurityConfig.java`:

```java
package com.example.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.SecurityFilterChain;

import static org.springframework.security.config.Customizer.withDefaults;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, ClientRegistrationRepository clientRegistrations) throws Exception {
        // RP-initiated logout: redirects to Authgear's end_session_endpoint with id_token_hint.
        var logoutSuccessHandler = new OidcClientInitiatedLogoutSuccessHandler(clientRegistrations);
        logoutSuccessHandler.setPostLogoutRedirectUri("{baseUrl}/");

        http
            .authorizeHttpRequests(requests -> requests
                .requestMatchers("/").permitAll()
                .anyRequest().authenticated())
            .oauth2Login(withDefaults())
            .logout(logout -> logout.logoutSuccessHandler(logoutSuccessHandler));
        return http.build();
    }
}
```

- Login starts at `/oauth2/authorization/authgear`; any protected URL redirects there when signed out.
- Spring handles the callback at `/login/oauth2/code/authgear`: it checks `state` and `nonce`, exchanges the code with
  the client secret and validates the ID token. You write no callback code.

## Logged-in state and user info

Inject the `OidcUser` (ID token + UserInfo claims):

```java
package com.example.web;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class HomeController {

    @Value("${authgear.endpoint}")
    private String authgearEndpoint;

    @GetMapping("/")
    String home(@AuthenticationPrincipal OidcUser user, Model model) {
        if (user != null) {
            model.addAttribute("sub", user.getSubject());
            model.addAttribute("email", user.getEmail());
        }
        model.addAttribute("settingsUrl", authgearEndpoint + "/settings");
        return "home";
    }
}
```

`src/main/resources/templates/home.html`:

```html
<!DOCTYPE html>
<html xmlns:th="http://www.thymeleaf.org" xmlns:sec="http://www.thymeleaf.org/extras/spring-security">
<body>
<div sec:authorize="isAuthenticated()">
    <p>Signed in as <span th:text="${email} ?: ${sub}"></span></p>
    <p><a th:href="${settingsUrl}">Account settings</a></p>
    <form method="post" th:action="@{/logout}">
        <button type="submit">Log out</button>
    </form>
</div>
<div sec:authorize="!isAuthenticated()">
    <a th:href="@{/oauth2/authorization/authgear}">Log in</a>
</div>
</body>
</html>
```

`getSubject()` (`sub`) is always set; `getEmail()` is null for users without an email. Authgear does not send `name`
unless the user has one, so do not rely on it.

## Log out

`POST /logout` (Spring Security's default; the Thymeleaf form adds the CSRF token) ends the `HttpSession`, then
`OidcClientInitiatedLogoutSuccessHandler` redirects to Authgear's `end_session_endpoint` with `id_token_hint` and
`post_logout_redirect_uri` (`{baseUrl}/`, which must be registered). Do not hand-build a redirect to
`/oauth2/end_session` without `post_logout_redirect_uri`.

## Settings page

Link to `<AUTHGEAR_ENDPOINT>/settings` (Authgear's hosted account settings: profile, password, MFA, sessions), as
`settingsUrl` above. It uses the user's Authgear browser session; if that has ended, Authgear asks them to sign in.

## Call your API

`OAuth2ClientHttpRequestInterceptor` adds the user's access token to `RestClient` requests and refreshes it with the
refresh token when it has expired (Spring Boot provides the `OAuth2AuthorizedClientManager` bean):

```java
package com.example.web;

import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.client.OAuth2ClientHttpRequestInterceptor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

import static org.springframework.security.oauth2.client.web.client.RequestAttributeClientRegistrationIdResolver.clientRegistrationId;

@RestController
public class OrdersController {

    private final RestClient restClient;

    OrdersController(OAuth2AuthorizedClientManager authorizedClientManager) {
        // Adds "Authorization: Bearer <access token>", refreshing the token first when it has expired.
        this.restClient = RestClient.builder()
            .requestInterceptor(new OAuth2ClientHttpRequestInterceptor(authorizedClientManager))
            .build();
    }

    @GetMapping("/orders")
    String orders() {
        return restClient.get()
            .uri("https://api.example.com/orders")
            .attributes(clientRegistrationId("authgear"))
            .retrieve()
            .body(String.class);
    }
}
```

- Without `offline_access` there is no refresh token; the user must log in again when the access token expires.
- The API validates the token as in [backend-jwt.md](backend-jwt.md). Keep **Issue JWT as access token** on for this
  application.

## Platform setup

| Setting | Value (default port 8080) |
|---|---|
| Authorized Redirect URI | `http://localhost:8080/login/oauth2/code/authgear` |
| Post Logout Redirect URI | `http://localhost:8080/` |

Behind a TLS-terminating proxy set `server.forward-headers-strategy=framework` so `{baseUrl}` resolves to the public
`https://` URL.

## Common errors

| Symptom | Cause |
|---|---|
| Authgear shows "redirect URI is not allowed" | The registered URI differs from `{baseUrl}/login/oauth2/code/authgear` (a trailing slash, port or scheme difference counts). |
| App fails to start: `Unable to resolve Configuration with the provided Issuer` | `issuer-uri` is wrong, unreachable, or has a trailing slash. |
| `[invalid_id_token] ... iss` | `issuer-uri` does not exactly equal the project endpoint. |
| `[invalid_token_response]` / `invalid_client` | Wrong client secret, or the application is not a Regular web app. |
| `[authorization_request_not_found]` | Session lost between login and callback (different host, e.g. `127.0.0.1` vs `localhost`). |
| Logout lands on Authgear's settings page | `{baseUrl}/` is not in **Post Logout Redirect URIs**. |

## Sources

- https://docs.authgear.com/get-started/regular-web-app/java-spring-boot
- https://github.com/authgear/authgear-example-spring (Spring Boot 3.1 and an older logout handler; the code above
  follows the docs and Spring Boot 4)
