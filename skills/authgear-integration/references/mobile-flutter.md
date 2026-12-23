# Flutter

Authgear Flutter SDK (`flutter_authgear`). Refresh-token session in secure platform storage; login runs in
`ASWebAuthenticationSession` (iOS) / Custom Tabs (Android).

## Requirements

- `flutter_authgear` **6.0.0**, Flutter **3.50.0+** (Dart 3).
- iOS: deployment target **15.0+** (the SDK supports 13, but Xcode 27 needs 15). The iOS side is a Swift package only;
  Swift Package Manager must be on (default in Flutter 3.50). CocoaPods is not supported.
- Android: `minSdk` **30**, `compileSdk` 35+, Android Gradle Plugin 9, Kotlin Gradle Plugin 2.0+, Java 17.
  A project made with `flutter create` on Flutter 3.50 already meets everything except `minSdk`.
- `package:http` if you call your API with `wrapHttpClient`.

## Install

```bash
flutter pub add flutter_authgear
flutter pub add http          # for wrapHttpClient
```

No `pod install`. If SPM was turned off: `flutter config --enable-swift-package-manager`.

## Configure

Client type: **Flutter** (Portal: Add Application > Mobile · Desktop > Flutter). Values come from the Portal Quick Start (see `setup-portal.md`) or
`setup-mcp.md`. The starter keeps them in `lib/constants.dart`:

```dart
const authgearClientId = "<CLIENT_ID>";
const authgearEndpoint = "<AUTHGEAR_ENDPOINT>"; // e.g. https://myapp.authgear.cloud
const authgearRedirectUri = "com.example.authgeardemo.flutter://host/path";
```

Pick one redirect scheme and use it on both platforms: lowercase, with no underscores (`_` isn't allowed in a URI
scheme), e.g. `com.example.myapp`. `flutter create` gives different IDs per platform (`com.example.my_app` on
Android, `com.example.myApp` on iOS), so don't derive it from them as is. Create one `Authgear` instance for the app and call
`configure()` once before any other call.

## Log in

`lib/main.dart` (the `_callApi` method is explained under "Call your API"). Projects made with Flutter 3.50+ import
`package:material_ui/material_ui.dart` instead of `package:flutter/material.dart` (the template adds the `material_ui`
package, and analysis flags the old import); keep whichever the project uses. If you replace `main.dart`, update or
delete `test/widget_test.dart`, which refers to the template's `MyApp`.

```dart
import 'package:authgearflutterexample/constants.dart';
import 'package:flutter/material.dart';
import 'package:flutter_authgear/flutter_authgear.dart';
import 'package:http/http.dart' as http;

void main() {
  runApp(const MaterialApp(home: HomePage()));
}

class HomePage extends StatefulWidget {
  const HomePage({super.key});

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  final Authgear _authgear =
      Authgear(endpoint: authgearEndpoint, clientID: authgearClientId);
  late final http.Client _apiClient = _authgear.wrapHttpClient(http.Client());
  bool _loading = true;
  UserInfo? _userInfo;

  @override
  void initState() {
    super.initState();
    _init();
  }

  Future<void> _init() async {
    UserInfo? userInfo;
    try {
      await _authgear.configure();
      if (_authgear.sessionState == SessionState.authenticated) {
        // Checks the session with the server; a revoked session becomes noSession.
        userInfo = await _authgear.getUserInfo();
      }
    } catch (e) {
      debugPrint("Authgear init failed: $e");
    }
    if (!mounted) return;
    setState(() {
      _userInfo = userInfo;
      _loading = false;
    });
  }

  Future<void> _login() async {
    try {
      final userInfo =
          await _authgear.authenticate(redirectURI: authgearRedirectUri);
      setState(() => _userInfo = userInfo);
    } on CancelException {
      // The user closed the login page.
    } catch (e) {
      debugPrint("Login failed: $e");
    }
  }

  Future<void> _logout() async {
    try {
      await _authgear.logout();
    } catch (e) {
      debugPrint("Logout failed: $e");
    }
    setState(() => _userInfo = null);
  }

  Future<void> _openSettings() async {
    try {
      await _authgear.open(page: SettingsPage.settings);
    } catch (e) {
      debugPrint("Open settings failed: $e");
    }
  }

  // The wrapped client adds "Authorization: Bearer <token>" and refreshes the token when needed.
  Future<String> _callApi() async {
    final response =
        await _apiClient.get(Uri.parse("https://api.example.com/me"));
    return response.body;
  }

  @override
  Widget build(BuildContext context) {
    final userInfo = _userInfo;
    return Scaffold(
      body: Center(
        child: _loading
            ? const CircularProgressIndicator()
            : userInfo == null
                ? TextButton(onPressed: _login, child: const Text("Login"))
                : Column(
                    mainAxisAlignment: MainAxisAlignment.center,
                    children: [
                      Text("Welcome user ${userInfo.sub}"),
                      TextButton(
                          onPressed: _openSettings,
                          child: const Text("User Settings")),
                      TextButton(
                          onPressed: _callApi, child: const Text("Call API")),
                      TextButton(
                          onPressed: _logout, child: const Text("Logout")),
                    ],
                  ),
      ),
    );
  }
}
```

Replace `authgearflutterexample` with the app's package name from `pubspec.yaml`. In a larger app, hold the `Authgear`
instance in your state management (Provider, Riverpod, a service locator) instead of a widget.

`authenticate` also accepts `prompt: [PromptOption.login]`, `page: AuthenticationPage.signup`, `uiLocales`,
`resource`/`scopes`.

## Logged-in state and user info

- `_authgear.sessionState`: `SessionState.unknown` before `configure()`, then `authenticated` or `noSession` from local
  storage only.
- Call `getUserInfo()` after `configure()` when `authenticated` (done in `_init`) to confirm the session with the
  server; a revoked session becomes `noSession` and the call throws.
- `UserInfo` has `sub`, `email`, `phoneNumber`, `preferredUsername`, `roles`, `customAttributes`, `raw`.
- Listen for changes made by the SDK (e.g. refresh token revoked):
  `_authgear.onSessionStateChange.listen((event) => setState(() {/* read event.instance.sessionState */}));`

## Log out

`logout()` revokes the refresh token and clears local storage. It does not open a browser or navigate; update the UI.
`logout(force: true)` clears locally even if revocation fails. No **Post Logout Redirect URIs** entry is needed: logout never redirects.

## Settings page

`_authgear.open(page: SettingsPage.settings)` opens the pre-built user settings page.

## Call your API

The Flutter SDK has no `refreshAccessTokenIfNeeded`. Use one of:

- `wrapHttpClient(http.Client())` (above): every request gets `Authorization: Bearer <token>`, refreshed when needed.
- Manually, for other HTTP clients (e.g. Dio):

  ```dart
  if (_authgear.shouldRefreshAccessToken) {
    await _authgear.refreshAccessToken();
  }
  final accessToken = _authgear.accessToken; // null when not logged in
  ```

For the backend side see `backend-jwt.md`.

## Platform setup

**Android** `android/app/src/main/AndroidManifest.xml`:

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application ...>
        <!-- ... MainActivity ... -->
        <activity android:name="com.authgear.flutter.OAuthRedirectActivity"
            android:exported="true"
            android:launchMode="singleTask">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <!-- Must match the redirect URI: com.example.authgeardemo.flutter://host/path -->
                <data android:scheme="com.example.authgeardemo.flutter"
                    android:host="host"
                    android:pathPrefix="/path" />
            </intent-filter>
        </activity>
    </application>
    <queries>
        <!-- keep the PROCESS_TEXT intent that flutter create adds -->
        <intent>
            <action android:name="android.support.customtabs.action.CustomTabsService" />
        </intent>
    </queries>
</manifest>
```

- Remove `android:taskAffinity=""` from `MainActivity` if present; it conflicts with the SDK.
- `android/app/build.gradle(.kts)`: `minSdk = 30` in `defaultConfig`.

**iOS** `ios/Runner/Info.plist` (inside the top-level `<dict>`):

```xml
<key>CFBundleURLTypes</key>
<array>
    <dict>
        <key>CFBundleTypeRole</key>
        <string>Editor</string>
        <key>CFBundleURLSchemes</key>
        <array>
            <string>com.example.authgeardemo.flutter</string>
        </array>
    </dict>
</array>
```

Set `IPHONEOS_DEPLOYMENT_TARGET = 15.0` (Runner target) if lower.

Register in Authgear (Portal or MCP): `com.example.authgeardemo.flutter://host/path` as an Authorized Redirect URI.

## Common errors

| Symptom | Cause / fix |
|---|---|
| `uses-sdk:minSdkVersion ... cannot be smaller than version 30` | Set `minSdk = 30`. |
| iOS build: plugin requires Swift Package Manager / CocoaPods error | Enable SPM (`flutter config --enable-swift-package-manager`); don't add the SDK through a Podfile. |
| Login page opens but the app never resumes (Android) | `<data>` doesn't match the redirect URI, or `android:taskAffinity=""` still on `MainActivity`. |
| Redirect URI error page | The exact URI is not in the client's Authorized Redirect URIs. |
| Build warning "plugins that apply Kotlin Gradle Plugin (KGP): flutter_authgear" | Warning only on Flutter 3.50 with 6.0.0; the build succeeds. |

## Sources

- https://docs.authgear.com/get-started/native-mobile-app/flutter
- https://github.com/authgear/authgear_example_flutter
- SDK reference: https://authgear.github.io/authgear-sdk-flutter/
