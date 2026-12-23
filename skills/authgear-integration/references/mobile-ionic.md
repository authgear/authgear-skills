# Ionic (Capacitor + React)

Authgear Capacitor SDK (`@authgear/capacitor`) on iOS/Android, plus the web SDK (`@authgear/web`) when the same app runs
in a browser (`ionic serve`). Both use refresh-token sessions; configure the one that matches the platform.

## Requirements

- `@authgear/capacitor` **7.3.0** and `@authgear/web` **7.3.0**.
- Capacitor **6, 7 or 8** (peer dependency `@capacitor/core ^6 || ^7 || ^8`). Capacitor 9 is not supported yet: pin
  `@8`. Capacitor 8 needs iOS **15**, Android 7 (API 24), Node **22+**.
- iOS: Swift Package Manager (Capacitor 8 default) or CocoaPods. Android Studio Otter+ / Xcode 26+.
- The starter: Ionic React 8, Vite, Capacitor 8.7, React 19, react-router 5.

## Install

`ionic start` may install a Capacitor version newer than the SDK supports, so pin 8:

```bash
npm i @capacitor/core@8 @capacitor/app@8 @capacitor/haptics@8 @capacitor/keyboard@8 @capacitor/status-bar@8
npm i -D @capacitor/cli@8
npm i @capacitor/android@8 @capacitor/ios@8
npm i @authgear/capacitor @authgear/web
```

Set `appId` in `capacitor.config.json`/`.ts` **before** `npx cap add android` / `npx cap add ios` (it becomes the
package name / bundle ID). After any install or web build: `npm run build && npx cap sync`. With SPM, `cap sync`
updates the Swift packages; no `pod install`.

## Configure

Client type: **Native App**. Values come from the Portal (see `setup-portal.md`) or `setup-mcp.md`. The
starter uses Vite env vars (`.env.example` → `.env`):

```bash
VITE_AUTHGEAR_CLIENT_ID=
VITE_AUTHGEAR_ENDPOINT=                      # e.g. https://myapp.authgear.cloud
VITE_AUTHGEAR_REDIRECT_URI_WEB=http://localhost:8100/oauth-redirect
VITE_AUTHGEAR_REDIRECT_URI_CAPACITOR=com.authgear.example.capacitor://host/path
```

Authorized Redirect URIs to register (the starter's list):

- `com.authgear.example.capacitor://host/path` (native login; scheme = `appId`)
- `http://localhost:8100/oauth-redirect` (web login with `ionic serve`)
- `capacitor://localhost`, `https://localhost` (the native WebView origins on iOS / Android)
- plus the production web URL of `/oauth-redirect` if the app is also deployed to the web.

## Log in

Pick the SDK by platform. Native: `authgearCapacitor.configure` + `authenticate` (in-app browser, returns when done).
Web: `authgearWeb.configure({ sessionType: "refresh_token" })` + `startAuthentication` (full-page redirect) and
`finishAuthentication` on the redirect route. Set the delegate before `configure()`.

`src/pages/Home.tsx`:

```tsx
import { IonButton, IonContent, IonPage } from "@ionic/react";
import { useCallback, useEffect, useState } from "react";
import { Capacitor } from "@capacitor/core";
import authgearWeb, { SessionState, WebContainer } from "@authgear/web";
import authgearCapacitor, { CapacitorContainer, Page } from "@authgear/capacitor";
import "./Home.css";

const CLIENT_ID = import.meta.env.VITE_AUTHGEAR_CLIENT_ID;
const ENDPOINT = import.meta.env.VITE_AUTHGEAR_ENDPOINT;
const REDIRECT_URI_WEB = import.meta.env.VITE_AUTHGEAR_REDIRECT_URI_WEB;
const REDIRECT_URI_CAPACITOR = import.meta.env.VITE_AUTHGEAR_REDIRECT_URI_CAPACITOR;

const isWeb = Capacitor.getPlatform() === "web";
// Methods with the same signature on both SDKs can go through this.
const authgear = isWeb ? authgearWeb : authgearCapacitor;

function AuthenticationScreen() {
  const [sessionState, setSessionState] = useState<SessionState>(SessionState.Unknown);
  const loggedIn = sessionState === SessionState.Authenticated;

  useEffect(() => {
    // Set the delegate before configure() so the restored session state reaches React.
    const delegate = {
      onSessionStateChange: (container: WebContainer | CapacitorContainer) =>
        setSessionState(container.sessionState),
    };
    if (isWeb) {
      authgearWeb.delegate = delegate;
    } else {
      authgearCapacitor.delegate = delegate;
    }

    (async () => {
      try {
        if (isWeb) {
          await authgearWeb.configure({
            clientID: CLIENT_ID,
            endpoint: ENDPOINT,
            sessionType: "refresh_token",
            isSSOEnabled: false,
          });
        } else {
          await authgearCapacitor.configure({ clientID: CLIENT_ID, endpoint: ENDPOINT });
        }
        if (authgear.sessionState === SessionState.Authenticated) {
          // Checks the session with the server; a revoked session becomes NoSession.
          await authgear.fetchUserInfo();
        }
      } catch (e) {
        console.error("Authgear configure failed", e);
      }
    })();

    return () => {
      authgearWeb.delegate = undefined;
      authgearCapacitor.delegate = undefined;
    };
  }, []);

  const login = useCallback(async () => {
    try {
      if (isWeb) {
        // Navigates away; /oauth-redirect finishes the login.
        await authgearWeb.startAuthentication({ redirectURI: REDIRECT_URI_WEB });
      } else {
        await authgearCapacitor.authenticate({ redirectURI: REDIRECT_URI_CAPACITOR });
      }
    } catch (e) {
      console.error("Login failed", e);
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      // force: clear the local session even if revoking the token fails.
      if (isWeb) {
        await authgearWeb.logout({ force: true, redirectURI: window.location.origin + "/" });
      } else {
        await authgearCapacitor.logout({ force: true });
      }
    } catch (e) {
      console.error("Logout failed", e);
    } finally {
      // Logout never navigates. Reload at "/" so the app starts logged out.
      window.location.replace("/");
    }
  }, []);

  const showUserInfo = useCallback(async () => {
    const userInfo = await authgear.fetchUserInfo();
    alert(JSON.stringify(userInfo, null, 2));
  }, []);

  const openSettings = useCallback(async () => {
    if (isWeb) {
      await authgearWeb.open(Page.Settings);
    } else {
      await authgearCapacitor.open(Page.Settings);
    }
  }, []);

  // fetch() adds "Authorization: Bearer <token>" and refreshes the token when needed.
  const callApi = useCallback(async () => {
    const response = await authgear.fetch("https://api.example.com/me");
    alert(await response.text());
  }, []);

  if (!loggedIn) {
    return <IonButton onClick={login}>Login</IonButton>;
  }
  return (
    <>
      <IonButton onClick={showUserInfo}>Fetch User Info</IonButton>
      <IonButton onClick={openSettings}>User Settings</IonButton>
      <IonButton onClick={callApi}>Call API</IonButton>
      <IonButton onClick={logout}>Logout</IonButton>
    </>
  );
}

export default function Home() {
  return (
    <IonPage>
      <IonContent fullscreen>
        <AuthenticationScreen />
      </IonContent>
    </IonPage>
  );
}
```

`src/pages/OAuthRedirect.tsx` (web only; native logins never reach it):

```tsx
import { useCallback, useEffect } from "react";
import authgearWeb from "@authgear/web";
import { useIonRouter } from "@ionic/react";

export default function OAuthRedirect() {
  const router = useIonRouter();

  const finishAuthentication = useCallback(async () => {
    const CLIENT_ID = import.meta.env.VITE_AUTHGEAR_CLIENT_ID;
    const ENDPOINT = import.meta.env.VITE_AUTHGEAR_ENDPOINT;

    try {
      await authgearWeb.configure({
        clientID: CLIENT_ID,
        endpoint: ENDPOINT,
        sessionType: "refresh_token",
      });
      await authgearWeb.finishAuthentication();
      router.push("/", "root", "replace");
    } catch (e) {
      console.error(e);
    }
  }, [router]);

  useEffect(() => {
    finishAuthentication();
  }, [finishAuthentication]);

  return (
    <div>
      Finishing authentication. Open the inspector to see if there is any error.
    </div>
  );
}
```

Route in `src/App.tsx`, inside `<IonRouterOutlet>`:

```tsx
<Route exact path="/oauth-redirect">
  <OAuthRedirect />
</Route>
```

`authenticate` / `startAuthentication` also accept `page: "signup"`, `prompt`, `uiLocales`, `resource`/`scopes`.

## Logged-in state and user info

- `SessionState.Unknown` before `configure`, then `Authenticated` or `NoSession` from local storage only.
- Call `fetchUserInfo()` when `Authenticated` after `configure` (done above) to confirm the session with the server; a
  revoked session becomes `NoSession` (the delegate fires) and the call rejects.
- `UserInfo` has `sub`, `email`, `phoneNumber`, `preferredUsername`, `roles`, `customAttributes`, `raw`.

## Log out

Native: `authgearCapacitor.logout()`. Web (refresh-token session): `authgearWeb.logout({ redirectURI })`;
`redirectURI` is required by the type but the call only revokes the token and clears storage. Neither navigates. Pass
`force: true` (a failed revoke otherwise throws before the session is cleared) and reload at `/` in `finally`, as in
`Home.tsx`, so the screen never stays on the logged-in view. No **Post Logout Redirect URIs** entry is needed on either platform.

## Settings page

`open(Page.Settings)` on the SDK for the platform (`Page` from `@authgear/capacitor`; the web SDK's `Page` has the same
values). Call it on the right container, as above: the two `open` signatures don't unify in TypeScript.

## Call your API

Both SDKs have `fetch(input, init)`: it adds `Authorization: Bearer <token>` and refreshes the token when needed (see
`callApi` above). For other HTTP clients: `await authgear.refreshAccessTokenIfNeeded()` then read
`authgear.accessToken`.

For the backend side see `backend-jwt.md`.

## Platform setup

**Android** `android/app/src/main/AndroidManifest.xml`:

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application ...>
        <!-- ... MainActivity ... -->
        <activity
            android:name="com.authgear.capacitor.OAuthRedirectActivity"
            android:launchMode="singleTask"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <!-- Must match the redirect URI: com.authgear.example.capacitor://host/path -->
                <data
                    android:host="host"
                    android:pathPrefix="/path"
                    android:scheme="com.authgear.example.capacitor" />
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

**iOS**: nothing Authgear-specific (the SDK uses `ASWebAuthenticationSession`). Building with the iOS 27 SDK requires
the UIScene lifecycle; with Capacitor 8 the app's `SceneDelegate` creates the `CAPBridgeViewController` and forwards
scene events to Capacitor, as in the starter:

```swift
import UIKit
import Capacitor

class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }

        window = UIWindow(windowScene: windowScene)
        window?.rootViewController = CAPBridgeViewController()
        window?.makeKeyAndVisible()

        SceneDelegateProxy.shared.scene(scene, willConnectTo: session, options: connectionOptions)
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        SceneDelegateProxy.shared.scene(scene, openURLContexts: URLContexts)
    }

    func scene(_ scene: UIScene, continue userActivity: NSUserActivity) {
        SceneDelegateProxy.shared.scene(scene, continue: userActivity)
    }
}
```

`AppDelegate` returns it from `application(_:configurationForConnecting:options:)` (`config.delegateClass =
SceneDelegate.self`) and Info.plist's `UIApplicationSceneManifest` names `$(PRODUCT_MODULE_NAME).SceneDelegate`.
Don't change a project that already has this.

## Common errors

| Symptom | Cause / fix |
|---|---|
| `npm i @authgear/capacitor` peer-dependency conflict on `@capacitor/core` | Capacitor 9 installed by `ionic start`; pin all `@capacitor/*` to `@8`. |
| Native app built with the old web bundle | Run `npm run build && npx cap sync` after every change. |
| Login works in the browser but not on device (or the reverse) | Wrong SDK for the platform; check `Capacitor.getPlatform()` branching and the redirect URI each SDK uses. |
| Web login lands on `/oauth-redirect` and stays there | Route missing, or `configure` on that page uses a different client ID / endpoint / `sessionType`. |
| TS error `Argument of type 'Page.Settings' is not assignable to parameter of type 'never'` | Calling `open` on the `authgearWeb | authgearCapacitor` union; branch per platform. |
| Redirect URI error page | The exact URI is not in the client's Authorized Redirect URIs. |

## Sources

- https://docs.authgear.com/get-started/native-mobile-app/ionic
- https://github.com/authgear/authgear-example-ionic
- SDK reference: https://authgear.github.io/authgear-sdk-js/docs/capacitor/
