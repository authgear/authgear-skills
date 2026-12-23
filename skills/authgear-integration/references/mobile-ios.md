# iOS (Swift / SwiftUI)

Authgear iOS SDK (`Authgear` Swift package). Refresh-token session stored in the Keychain; login runs in `ASWebAuthenticationSession`.

## Requirements

- Authgear iOS SDK **4.0.0** (Swift Package Manager only; CocoaPods is not supported from 4.0.0).
- iOS **15.0+** for the SDK. The code below uses `@Observable`, which needs iOS **17.0+**; for iOS 15/16 use the same
  structure with `ObservableObject` + `@Published`.
- Xcode 16 or later, Swift 6 language mode (verified with Xcode 27.3, `SWIFT_VERSION = 6.0`).

## Install

Swift package URL: `https://github.com/authgear/authgear-sdk-ios.git`, rule **Up to Next Major Version from 4.0.0**,
product `Authgear`.

- Xcode project (`.xcodeproj`): File > Add Package Dependencies > paste the URL > add `Authgear` to the app target.
  Ask the user to do this in Xcode rather than hand-editing `project.pbxproj`.
- `Package.swift`:

  ```swift
  dependencies: [
      .package(url: "https://github.com/authgear/authgear-sdk-ios.git", from: "4.0.0"),
  ],
  targets: [
      .target(name: "MyApp", dependencies: [.product(name: "Authgear", package: "authgear-sdk-ios")]),
  ]
  ```

## Configure

Client type: **iOS** (Portal: Add Application > Mobile · Desktop > iOS). Values come from the Portal Quick Start of the client (see `setup-portal.md`), or
from `setup-mcp.md`. The starter keeps them in `Constants.swift`:

```swift
enum Constants {
    static let authgearClientId = "<AUTHGEAR_CLIENT_ID>"
    static let authgearEndpoint = "<AUTHGEAR_ENDPOINT>" // e.g. https://myapp.authgear.cloud
    static let authgearRedirectUri = "com.example.authgeardemo://host/path"
}
```

The redirect URI must be listed in the client's **Authorized Redirect URIs**, exactly as written here. Use a scheme
based on the bundle ID (e.g. `com.mycompany.myapp://host/path`).

## Log in

One `@MainActor @Observable` model owns the single `Authgear` instance. The SDK API is completion-handler based and its
result types are not `Sendable`, so each call is bridged with `withCheckedContinuation` and resumes with a small
`Sendable` value. This compiles cleanly under Swift 6 strict concurrency.

`AuthenticationModel.swift`:

```swift
import Authgear
import Foundation
import Observation

/// Sendable snapshots produced *inside* the SDK's completion handlers so that
/// no non-Sendable Authgear type ever crosses the `await` boundary.
private enum AuthOutcome: Sendable {
    case signedIn(userID: String)
    case cancelled
    case failed(message: String)
}

private enum VoidOutcome: Sendable {
    case ok
    case failed(message: String)
}

@MainActor
@Observable
final class AuthenticationModel {
    enum State: Equatable {
        case loading
        case signedOut
        case signedIn(userID: String)
    }

    private(set) var state: State = .loading

    /// Non-nil drives an error alert in the view.
    var errorMessage: String?

    private let authgear: Authgear
    private var didConfigure = false

    init() {
        authgear = Authgear(
            clientId: Constants.authgearClientId,
            endpoint: Constants.authgearEndpoint
        )
    }

    /// Configure the SDK once and restore any existing session.
    func configure() async {
        guard !didConfigure else { return }
        didConfigure = true

        let outcome: VoidOutcome = await withCheckedContinuation { continuation in
            authgear.configure { result in
                switch result {
                case .success:
                    continuation.resume(returning: .ok)
                case let .failure(error):
                    continuation.resume(returning: .failed(message: error.localizedDescription))
                }
            }
        }

        switch outcome {
        case .ok:
            if authgear.sessionState == .authenticated {
                await refreshCurrentUser()
            } else {
                state = .signedOut
            }
        case let .failed(message):
            errorMessage = message
            state = .signedOut
        }
    }

    /// Start the interactive login flow.
    func logIn() async {
        state = .loading

        let outcome: AuthOutcome = await withCheckedContinuation { continuation in
            authgear.authenticate(redirectURI: Constants.authgearRedirectUri) { result in
                switch result {
                case let .success(userInfo):
                    continuation.resume(returning: .signedIn(userID: userInfo.sub))
                case let .failure(error):
                    if let authgearError = error as? AuthgearError,
                       case .cancel = authgearError {
                        continuation.resume(returning: .cancelled)
                    } else {
                        continuation.resume(returning: .failed(message: error.localizedDescription))
                    }
                }
            }
        }

        apply(outcome)
    }

    /// Log out and clear the local session.
    func logOut() async {
        state = .loading

        let outcome: VoidOutcome = await withCheckedContinuation { continuation in
            authgear.logout { result in
                switch result {
                case .success:
                    continuation.resume(returning: .ok)
                case let .failure(error):
                    continuation.resume(returning: .failed(message: error.localizedDescription))
                }
            }
        }

        switch outcome {
        case .ok:
            state = .signedOut
        case let .failed(message):
            errorMessage = message
            // The SDK's session state is authoritative after a failed logout.
            if authgear.sessionState == .authenticated {
                await refreshCurrentUser()
            } else {
                state = .signedOut
            }
        }
    }

    /// Open the hosted user settings page.
    func openUserSettings() {
        authgear.open(page: .settings)
    }

    /// Refresh the signed-in user's info; downgrades to signed-out if the
    /// refresh token is no longer valid.
    private func refreshCurrentUser() async {
        let outcome: AuthOutcome = await withCheckedContinuation { continuation in
            authgear.fetchUserInfo { result in
                switch result {
                case let .success(userInfo):
                    continuation.resume(returning: .signedIn(userID: userInfo.sub))
                case let .failure(error):
                    continuation.resume(returning: .failed(message: error.localizedDescription))
                }
            }
        }

        apply(outcome)
    }

    private func apply(_ outcome: AuthOutcome) {
        switch outcome {
        case let .signedIn(userID):
            state = .signedIn(userID: userID)
        case .cancelled:
            state = .signedOut
        case let .failed(message):
            errorMessage = message
            state = .signedOut
        }
    }
}
```

`ContentView.swift`:

```swift
import SwiftUI

struct ContentView: View {
    @State private var model = AuthenticationModel()

    var body: some View {
        VStack(spacing: 16) {
            switch model.state {
            case .loading:
                ProgressView()
            case .signedOut:
                Button("Login") { Task { await model.logIn() } }
            case let .signedIn(userID):
                Text("Welcome user \(userID)")
                Button("User Settings") { model.openUserSettings() }
                Button("Logout") { Task { await model.logOut() } }
            }
        }
        .padding()
        .task { await model.configure() }
        .alert(
            "Something went wrong",
            isPresented: Binding(
                get: { model.errorMessage != nil },
                set: { if !$0 { model.errorMessage = nil } }
            ),
            presenting: model.errorMessage
        ) { _ in
            Button("OK", role: .cancel) {}
        } message: { message in
            Text(message)
        }
    }
}
```

- Create exactly one `Authgear` instance per app (here, one model owned by the root view). Do not create one per view.
- `authenticate(redirectURI:)` also accepts `prompt: [.login]`, `page: .signup`, `uiLocales:`, `resource:`/`scopes:`.
- `AuthgearError.cancel` means the user closed the login sheet; do not show it as an error.

## Logged-in state and user info

- `authgear.sessionState`: `.unknown` before `configure`, then `.authenticated` (a refresh token was found) or
  `.noSession`. It reflects local state only.
- After `configure`, call `fetchUserInfo` when the state is `.authenticated` (done in `configure()` above). It checks
  the session with the server; a revoked session turns `sessionState` into `.noSession` and the call fails.
- `UserInfo` has `sub`, `email`, `phoneNumber`, `preferredUsername`, `roles`, and the other standard claims.
- To react to session changes made by the SDK (e.g. refresh token revoked), set `authgear.delegate` to an
  `AuthgearDelegate` (held weakly; keep a strong reference) and implement
  `authgearSessionStateDidChange(_:reason:error:)`.

## Log out

`logOut()` above calls `authgear.logout`, which revokes the refresh token and clears the Keychain. No browser is opened
and nothing navigates; update the UI yourself. Use `logout(force: true)` to clear the local session even if the
revocation request fails. No **Post Logout Redirect URIs** entry is needed: logout never redirects.

## Settings page

`authgear.open(page: .settings)` (`SettingsPage.settings`) opens the pre-built user settings page (profile, password,
MFA, passkeys, sessions, delete account) in an in-app browser.

## Call your API

Call `refreshAccessTokenIfNeeded` before every request (it only hits the network when the token has expired), then send
`authgear.accessToken` as a Bearer token. Add to `AuthenticationModel`:

```swift
    /// Call your API with the access token. Refreshes the token first if it has expired.
    func callAPI(url: URL) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            authgear.refreshAccessTokenIfNeeded { result in
                continuation.resume(with: result)
            }
        }
        guard let accessToken = authgear.accessToken else {
            throw URLError(.userAuthenticationRequired)
        }
        var request = URLRequest(url: url)
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let (data, _) = try await URLSession.shared.data(for: request)
        return data
    }
```

For the backend side see `backend-jwt.md`.

## Platform setup

Register the redirect URI's **scheme** (the part before `://`, not the full URI) in the app's Info.plist:

```xml
<key>CFBundleURLTypes</key>
<array>
    <dict>
        <key>CFBundleTypeRole</key>
        <string>Editor</string>
        <key>CFBundleURLName</key>
        <string>CFBundleURLTypes</string>
        <key>CFBundleURLSchemes</key>
        <array>
            <string>com.example.authgeardemo</string>
        </array>
    </dict>
</array>
```

With `GENERATE_INFOPLIST_FILE = YES`, put these keys in the file named by `INFOPLIST_FILE` (the starter uses
`my-demo-app-Info.plist`), or add them in Xcode under Target > Info > URL Types.

Register in Authgear (Portal or MCP): `com.example.authgeardemo://host/path` as an Authorized Redirect URI.

## Common errors

| Symptom | Cause / fix |
|---|---|
| Login page opens but never returns to the app | Redirect URI in code differs from the Portal entry, or the scheme is missing from `CFBundleURLSchemes`. |
| `invalid_request` / redirect URI error page | The exact URI (including `://host/path`) is not in Authorized Redirect URIs. |
| Swift 6 "sending ... risks causing data races" on SDK result types | Resume continuations with `Sendable` values extracted inside the completion closure, as above. |
| `No such module 'Authgear'` | Package not added to the app target, or added via CocoaPods (unsupported from 4.0.0). |

## Sources

- https://docs.authgear.com/get-started/native-mobile-app/ios
- https://github.com/authgear/authgear-example-ios
- SDK reference: https://authgear.github.io/authgear-sdk-ios/
