# React Native

Authgear React Native SDK (`@authgear/react-native`, a native module). Refresh-token session in secure platform
storage; login runs in `ASWebAuthenticationSession` (iOS) / Custom Tabs (Android). Bare React Native CLI apps.

## Requirements

- `@authgear/react-native` **7.3.0**.
- React Native 0.60+. iOS via **Swift Package Manager** needs React Native **0.87+** and SDK 7.3.0+; new apps from
  React Native **0.89** use SPM by default. CocoaPods projects keep working.
- iOS 15.1+ deployment target (SDK `Package.swift`), Android `compileSdk` 35+.
- The starter: React Native 0.89.1, React 19.3, Node 22.11+, `react-native-safe-area-context`, `react-native-dotenv`.

## Install

```bash
npm install --save-exact @authgear/react-native
```

Then for iOS, pick the path the project already uses:

- **SPM** (the project has `ios/<App>.xcodeproj/.spm-injected.json`): no `pod install`. `npm run ios` (or
  `npx react-native spm update`) adds the SDK to the Xcode project. A fresh clone of an SPM project needs
  `npx react-native spm update` once before building in Xcode; run it again after upgrading React Native.
- **CocoaPods** (no `.spm-injected.json`, a `Podfile` is in use): `(cd ios && pod install)`.

Android needs nothing beyond autolinking.

## Configure

Client type: **Native App**. Values come from the Portal Quick Start (see `setup-portal.md`) or
`setup-mcp.md`. The starter reads them from `.env` with `react-native-dotenv` (`.env.template`):

```bash
AUTHGEAR_CLIENT_ID=
AUTHGEAR_ENDPOINT=            # e.g. https://myapp.authgear.cloud
AUTHGEAR_REDIRECT_URI=com.authgear.example.rn://host/path
```

`babel.config.js`:

```js
module.exports = {
  presets: ['module:@react-native/babel-preset'],
  plugins: [['module:react-native-dotenv', { moduleName: '@env', path: '.env' }]],
};
```

`env.d.ts` (so `tsc` resolves `@env`):

```ts
declare module "@env" {
  export const AUTHGEAR_CLIENT_ID: string;
  export const AUTHGEAR_ENDPOINT: string;
  export const AUTHGEAR_REDIRECT_URI: string;
}
```

Hard-coded constants are fine too; nothing here is secret. Use a scheme based on the app ID.

## Log in

The default export `authgear` is a singleton. Set `authgear.delegate` **before** `configure()` so the session state
restored by `configure()` reaches React state.

`App.tsx`:

```tsx
import React, { useCallback, useEffect, useState } from "react";
import { Alert, Button, StatusBar, Text, View } from "react-native";
import { SafeAreaProvider, SafeAreaView } from "react-native-safe-area-context";
import authgear, { CancelError, Page, SessionState } from "@authgear/react-native";
import { AUTHGEAR_CLIENT_ID, AUTHGEAR_ENDPOINT, AUTHGEAR_REDIRECT_URI } from "@env";

function App(): React.JSX.Element {
  const [sessionState, setSessionState] = useState<SessionState>(authgear.sessionState);
  const loggedIn = sessionState === SessionState.Authenticated;

  useEffect(() => {
    // Set the delegate before configure() so the restored session state reaches React.
    authgear.delegate = {
      onSessionStateChange: (container) => setSessionState(container.sessionState),
    };
    (async () => {
      try {
        await authgear.configure({ clientID: AUTHGEAR_CLIENT_ID, endpoint: AUTHGEAR_ENDPOINT });
        if (authgear.sessionState === SessionState.Authenticated) {
          // Checks the session with the server; a revoked session becomes NoSession.
          await authgear.fetchUserInfo();
        }
      } catch (e) {
        console.error("Authgear configure failed", e);
      }
    })();
    return () => {
      authgear.delegate = undefined;
    };
  }, []);

  const login = useCallback(async () => {
    try {
      await authgear.authenticate({ redirectURI: AUTHGEAR_REDIRECT_URI });
    } catch (e) {
      if (!(e instanceof CancelError)) console.error("Login failed", e);
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await authgear.logout();
    } catch (e) {
      console.error("Logout failed", e);
    }
  }, []);

  const showUserInfo = useCallback(async () => {
    const userInfo = await authgear.fetchUserInfo();
    Alert.alert("User Info", JSON.stringify(userInfo, null, 2));
  }, []);

  const openSettings = useCallback(() => {
    authgear.open(Page.Settings);
  }, []);

  // authgear.fetch adds "Authorization: Bearer <token>" and refreshes the token when needed.
  const callApi = useCallback(async () => {
    const response = await authgear.fetch("https://api.example.com/me");
    Alert.alert("API", await response.text());
  }, []);

  return (
    <SafeAreaProvider>
      <SafeAreaView>
        <StatusBar />
        <View style={{ alignItems: "center", gap: 8, paddingTop: 50 }}>
          {!loggedIn ? (
            <Button onPress={login} title="Login" />
          ) : (
            <>
              <Button onPress={showUserInfo} title="Show User Info" />
              <Button onPress={openSettings} title="User Settings" />
              <Button onPress={callApi} title="Call API" />
              <Button onPress={logout} title="Logout" />
            </>
          )}
        </View>
      </SafeAreaView>
    </SafeAreaProvider>
  );
}

export default App;
```

In a larger app, put the `sessionState` + delegate + configure effect in a context provider at the root and read it
from screens. `authenticate` also accepts `prompt: PromptOption.Login`, `page: "signup"`, `uiLocales`,
`resource`/`scopes` (resource/scopes can also be set once in `configure`).

## Logged-in state and user info

- `SessionState` enum: `SessionState.Unknown` (`"UNKNOWN"`, before `configure`), `SessionState.NoSession`
  (`"NO_SESSION"`), `SessionState.Authenticated` (`"AUTHENTICATED"`). Compare against the enum members.
- `configure()` reads local storage only. Call `fetchUserInfo()` when `Authenticated` (done above) to confirm the
  session with the server; a revoked session becomes `NoSession` (the delegate fires) and the call rejects.
- `UserInfo` has `sub`, `email`, `phoneNumber`, `preferredUsername`, `roles`, `customAttributes`, `raw`.

## Log out

`authgear.logout()` revokes the refresh token and clears local storage. It does not open a browser or navigate; the
delegate sets `NoSession` and the UI updates. `logout({ force: true })` clears locally even if revocation fails. No **Post Logout Redirect URIs** entry is needed: logout never redirects.

## Settings page

`authgear.open(Page.Settings)` opens the pre-built user settings page.

## Call your API

- `authgear.fetch(input, init)` (above): same signature as `fetch`, adds the Bearer token and refreshes it when needed.
- For axios or other clients:

  ```ts
  await authgear.refreshAccessTokenIfNeeded();
  const accessToken = authgear.accessToken; // undefined when not logged in
  // headers: { Authorization: `Bearer ${accessToken}` }
  ```

For the backend side see `backend-jwt.md`.

## Platform setup

**Android** `android/app/src/main/AndroidManifest.xml`:

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application ...>
        <!-- ... MainActivity ... -->
        <activity android:name="com.authgear.reactnative.OAuthRedirectActivity"
            android:exported="true"
            android:launchMode="singleTask">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <!-- Must match the redirect URI: com.authgear.example.rn://host/path -->
                <data android:scheme="com.authgear.example.rn"
                    android:host="host"
                    android:pathPrefix="/path" />
            </intent-filter>
        </activity>
    </application>
    <queries>
        <intent>
            <action android:name="android.support.customtabs.action.CustomTabsService" />
        </intent>
    </queries>
</manifest>
```

**iOS** `ios/<App>/Info.plist` (inside the top-level `<dict>`):

```xml
<key>CFBundleURLTypes</key>
<array>
    <dict>
        <key>CFBundleTypeRole</key>
        <string>Editor</string>
        <key>CFBundleURLSchemes</key>
        <array>
            <string>com.authgear.example.rn</string>
        </array>
    </dict>
</array>
```

Register in Authgear (Portal or MCP): `com.authgear.example.rn://host/path` as an Authorized Redirect URI.

## Common errors

| Symptom | Cause / fix |
|---|---|
| UI stays logged out after relaunch although a session exists | `authgear.delegate` set after `configure()` resolved; set it first. |
| iOS build fails in a fresh clone (Swift packages missing) | SPM project: run `npx react-native spm update` (the generated packages are not committed). CocoaPods project: `cd ios && pod install`. |
| `Cannot find module '@env'` in `tsc` | Add the `env.d.ts` declaration above. |
| Login page opens but the app never resumes (Android) | `<data>` doesn't match the redirect URI exactly. |
| Redirect URI error page | The exact URI is not in Authorized Redirect URIs. |

## Sources

- https://docs.authgear.com/get-started/native-mobile-app/react-native
- https://github.com/authgear/authgear-example-react-native
- SDK reference: https://authgear.github.io/authgear-sdk-js/docs/react-native/
