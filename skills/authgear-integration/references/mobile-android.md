# Android (Kotlin)

Authgear Android SDK (`com.authgear:android-sdk`, package `com.oursky.authgear`). Refresh-token session in encrypted
storage; login runs in a Custom Tab. Works with Jetpack Compose and Views.

## Requirements

- `com.authgear:android-sdk:4.2.0` from **Maven Central** (not JitPack).
- `compileSdk` **35** or higher (the starter uses 37, `minSdk` 24, AGP 9.2, Kotlin 2.4, JDK 17 target).
- Core library desugaring enabled.
- App window theme descends from `Theme.AppCompat` (the SDK's activities are `AppCompatActivity`).

## Install

`settings.gradle(.kts)` must have `mavenCentral()` in `dependencyResolutionManagement.repositories` (new projects do).

App module, Kotlin DSL (`app/build.gradle.kts`):

```kotlin
android {
    compileSdk = 35 // or higher
    compileOptions {
        isCoreLibraryDesugaringEnabled = true
    }
}

dependencies {
    implementation("com.authgear:android-sdk:4.2.0")
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.4")
}
```

Groovy (`app/build.gradle`): `coreLibraryDesugaringEnabled true` in `compileOptions`, and
`implementation 'com.authgear:android-sdk:4.2.0'` / `coreLibraryDesugaring 'com.android.tools:desugar_jdk_libs:2.1.4'`.
With a version catalog, add `authgear = { group = "com.authgear", name = "android-sdk", version = "4.2.0" }`.

Compose projects: make sure `res/values/themes.xml` uses an AppCompat parent:

```xml
<style name="Theme.MyApp" parent="Theme.AppCompat.DayNight.NoActionBar" />
```

## Configure

Client type: **Android** (Portal: Add Application > Mobile · Desktop > Android). Values come from the Portal Quick Start (see `setup-portal.md`) or
`setup-mcp.md`. The starter keeps them in `Constants.kt`:

```kotlin
object Constants {
    const val AUTHGEAR_CLIENT_ID = "<AUTHGEAR_CLIENT_ID>"
    const val AUTHGEAR_ENDPOINT = "<AUTHGEAR_ENDPOINT>" // e.g. https://myapp.authgear.cloud
    const val AUTHGEAR_REDIRECT_URI = "com.example.authgeardemo://host/path"
}
```

Use a scheme based on the application ID. Create the `Authgear` instance once per process, in the `Application`
(register it with `android:name` on `<application>`):

```kotlin
class DemoApplication : Application() {
    lateinit var authgear: Authgear
        private set

    override fun onCreate() {
        super.onCreate()
        authgear = Authgear(this, Constants.AUTHGEAR_CLIENT_ID, Constants.AUTHGEAR_ENDPOINT)
    }
}
```

## Log in

Use the SDK's `suspend` extension functions (`import com.oursky.authgear.configure`, `.authenticate`, `.logout`,
`.fetchUserInfo`, `.refreshTokenIfNeeded`). `authenticate`, `logout` and `refreshTokenIfNeeded` do network I/O on the
calling dispatcher, so run them on `Dispatchers.IO`, not on the main thread.

`MainViewModel.kt` (state class: `enum class Phase { Configuring, LoggedOut, LoggedIn }` and
`data class UiState(val phase: Phase, val email: String? = null, val isBusy: Boolean = false, val errorMessage: String? = null)`):

```kotlin
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.oursky.authgear.AuthenticateOptions
import com.oursky.authgear.Authgear
import com.oursky.authgear.Page
import com.oursky.authgear.SessionState
import com.oursky.authgear.authenticate
import com.oursky.authgear.configure
import com.oursky.authgear.fetchUserInfo
import com.oursky.authgear.logout
import com.oursky.authgear.refreshTokenIfNeeded
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainViewModel(private val authgear: Authgear) : ViewModel() {
    private val _uiState = MutableStateFlow(UiState(phase = Phase.Configuring))
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            try {
                authgear.configure()
                if (authgear.sessionState == SessionState.AUTHENTICATED) {
                    // Checks the session with the server; a revoked session becomes NO_SESSION.
                    val userInfo = withContext(Dispatchers.IO) { authgear.fetchUserInfo() }
                    _uiState.update { it.copy(phase = Phase.LoggedIn, email = userInfo.email) }
                } else {
                    _uiState.update { it.copy(phase = Phase.LoggedOut) }
                }
            } catch (t: Throwable) {
                _uiState.update { it.copy(phase = Phase.LoggedOut, errorMessage = t.message) }
            }
        }
    }

    fun login() = runBusy {
        val userInfo = withContext(Dispatchers.IO) {
            authgear.authenticate(AuthenticateOptions(Constants.AUTHGEAR_REDIRECT_URI))
        }
        _uiState.update { it.copy(phase = Phase.LoggedIn, email = userInfo.email) }
    }

    fun logout() = runBusy {
        withContext(Dispatchers.IO) { authgear.logout() }
        _uiState.update { it.copy(phase = Phase.LoggedOut, email = null) }
    }

    fun openSettings() {
        authgear.open(Page.SETTINGS)
    }

    fun errorShown() {
        _uiState.update { it.copy(errorMessage = null) }
    }

    private fun runBusy(block: suspend () -> Unit) {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            try {
                block()
            } catch (t: Throwable) {
                _uiState.update { it.copy(errorMessage = t.message) }
            } finally {
                _uiState.update { it.copy(isBusy = false) }
            }
        }
    }

    // callApi(...) — see "Call your API"

    companion object {
        fun factory(app: DemoApplication) = viewModelFactory {
            initializer { MainViewModel(app.authgear) }
        }
    }
}
```

In the Activity: `private val viewModel: MainViewModel by viewModels { MainViewModel.factory(application as DemoApplication) }`,
then in Compose `val state by viewModel.uiState.collectAsStateWithLifecycle()` and render a Login button for
`Phase.LoggedOut`, and the email plus User Settings / Logout buttons for `Phase.LoggedIn`.

- A `CancelException` from `authenticate` means the user closed the login page; don't show it as an error.
- `AuthenticateOptions` also takes `prompt`, `page`, `uiLocales`, `resource`, `scopes` (named arguments).
- Views/XML apps can use the listener API instead (`authgear.configure(OnConfigureListener)`,
  `authgear.authenticate(options, OnAuthenticateListener)`, `authgear.logout(true, OnLogoutListener)`); listeners run on
  the main thread.

## Logged-in state and user info

- `authgear.sessionState`: `UNKNOWN` before `configure`, then `AUTHENTICATED` or `NO_SESSION` from local storage only.
- Call `fetchUserInfo()` after `configure` when `AUTHENTICATED` (done in `init` above) to confirm the session with the
  server; a revoked session becomes `NO_SESSION` and the call throws.
- `UserInfo` has `sub`, `email`, `phoneNumber`, `preferredUsername`, `roles`, and other standard claims.
- To observe changes made by the SDK, set `authgear.delegate = object : AuthgearDelegate { override fun
  onSessionStateChanged(container: Authgear, reason: SessionStateChangeReason, error: Throwable?) { ... } }`
  (called on the main thread).

## Log out

`authgear.logout()` revokes the refresh token and clears local storage. It does not open a browser or navigate; update
the UI. Pass `force = true` to clear the local session even when revocation fails. No **Post Logout Redirect URIs** entry is needed: logout never redirects.

## Settings page

`authgear.open(Page.SETTINGS)` opens the pre-built user settings page. Call it on the main thread.

## Call your API

`refreshTokenIfNeeded()` refreshes the access token only when it has expired and returns it (`null` when not logged
in). Run it off the main thread. Add to `MainViewModel`:

```kotlin
    // Refreshes the access token if it has expired, then calls your API with it.
    suspend fun callApi(url: String): String = withContext(Dispatchers.IO) {
        val accessToken = authgear.refreshTokenIfNeeded()
            ?: throw IllegalStateException("Not logged in")
        val connection = URL(url).openConnection() as HttpURLConnection
        try {
            connection.setRequestProperty("Authorization", "Bearer $accessToken")
            connection.inputStream.bufferedReader().use { it.readText() }
        } finally {
            connection.disconnect()
        }
    }
```

From Java or a worker thread, `authgear.refreshAccessTokenIfNeededSync()` does the same but blocks; it is `@WorkerThread`
and must never run on the main thread. The OkHttp `AuthgearInterceptor` described in the docs is not part of
`com.authgear:android-sdk:4.2.0` on Maven Central; add the header yourself as above (or in your own OkHttp interceptor
that calls `refreshAccessTokenIfNeededSync()`, since interceptors run on OkHttp's worker threads).

For the backend side see `backend-jwt.md`.

## Platform setup

`app/src/main/AndroidManifest.xml`: register the redirect activity and the Custom Tabs query.

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />

    <application android:name=".DemoApplication" ...>
        <!-- ... MainActivity ... -->
        <activity android:name="com.oursky.authgear.OAuthRedirectActivity"
            android:exported="true"
            android:launchMode="singleTask">
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <!-- Must match the redirect URI: com.example.authgeardemo://host/path -->
                <data android:scheme="com.example.authgeardemo"
                    android:host="host"
                    android:pathPrefix="/path" />
            </intent-filter>
        </activity>
    </application>

    <!-- Needed for targetSdk 30+ so the SDK can find a Custom Tabs browser. -->
    <queries>
        <intent>
            <action android:name="android.support.customtabs.action.CustomTabsService" />
        </intent>
    </queries>
</manifest>
```

Register in Authgear (Portal or MCP): `com.example.authgeardemo://host/path` as an Authorized Redirect URI.

## Common errors

| Symptom | Cause / fix |
|---|---|
| `You need to use a Theme.AppCompat theme (or descendant) with this activity` on login | App theme is a plain framework/Compose theme; use an AppCompat or Material Components parent in `themes.xml`. |
| `Could not find com.authgear:android-sdk` | `mavenCentral()` missing, or an old JitPack coordinate (`com.github.authgear:...`). Use `com.authgear:android-sdk:4.2.0`. |
| Build error about `compileSdk` / AAR metadata | Raise `compileSdk` to 35+. |
| `Library desugaring` / `java.time` errors | Enable `isCoreLibraryDesugaringEnabled` and add `desugar_jdk_libs`. |
| `NetworkOnMainThreadException` | `authenticate`/`logout`/`refreshTokenIfNeeded`/`refreshAccessTokenIfNeededSync` called on the main thread; wrap in `withContext(Dispatchers.IO)`. |
| Browser shows the redirect URI but the app doesn't resume | `<data>` scheme/host/pathPrefix don't match the redirect URI, or `android:exported="true"` missing. |

## Sources

- https://docs.authgear.com/get-started/native-mobile-app/android
- https://docs.authgear.com/get-started/native-mobile-app/android/okhttp-interceptor-extension
- https://github.com/authgear/authgear-example-android
- SDK reference: https://authgear.github.io/authgear-sdk-android/
