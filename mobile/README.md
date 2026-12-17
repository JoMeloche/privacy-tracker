# Privacy Trace Scanner mobile app

One app for **Android and iOS**, built with [Expo](https://expo.dev) (React Native, TypeScript).
It connects to your Privacy Trace Scanner server, either the hosted service or a single install,
and covers the same work as the web app:

- **Sign in** with Authentik (or any SSO the server uses) or with email and password
- **Scans**: start username, OSINT and file metadata scans, follow them live and read the findings
- **Photo check**: pick a photo or file on the phone and see what metadata it leaks
- **Data removal**: start a campaign, follow each broker's status, retry, and work through the to-do list
  (captchas, ID checks, confirmations)

## How sign-in works

The app never sees your SSO password and Authentik needs no change.

1. **SSO**: the app opens `https://<server>/auth/mobile/authorize` in the phone's browser with a PKCE
   challenge. You sign in on the normal server login page (Authentik or password), confirm
   "Connect the mobile app?", and the server sends a one-time code back to `ptscanner://auth`.
   The app trades the code and its PKCE verifier for a token.
2. **Email and password**: `POST /api/auth/token`.

Tokens are stored in the iOS Keychain or Android Keystore, expire after 30 days
(`PTS_API_TOKEN_DAYS`), and stop working when you sign out or an admin disables the user.
Sign-ins from the app appear in the audit log as `login.token`.

The server must be reachable from the phone over `https://`. Plain `http://` is accepted only for
home-network addresses (192.168.x.x, 10.x.x.x, `*.local` and similar). To use the app with the
single install, start it with `pts serve --host 0.0.0.0`; anyone on your network can then use it,
because local mode has no login.

## Run it in development

```bash
cd mobile
npm install
npm run android     # needs Android Studio, or:
npm run ios         # needs Xcode on a Mac
```

The app uses native modules (secure storage, the system browser for sign-in), so it runs as a
development build rather than in Expo Go. `npm run web` gives a quick browser preview of the
screens (the web preview needs the server on the same origin, or a proxy).

Checks: `npm run typecheck`, `npm test`.

## Builds

**GitHub Actions** (`.github/workflows/mobile.yml`) runs on every change under `mobile/` and
produces:

- `privacy-trace-scanner-android`: an installable APK (signed with a debug key, fine for
  sideloading and testing)
- `privacy-trace-scanner-ios-simulator`: an unsigned simulator build, which proves the iOS app compiles

**Store builds** go through EAS, which handles signing:

```bash
npx eas-cli@latest login
npx eas-cli@latest build --profile preview --platform android   # APK to share
npx eas-cli@latest build --profile production --platform all    # Play Store and App Store
npx eas-cli@latest submit --platform ios                        # TestFlight / App Store
```

iOS builds for real devices need an Apple Developer account. The bundle and package id is
`io.github.jomeloche.pts`; change it in `app.json` before the first store upload if you want another.

## Layout

```
src/app/            screens (Expo Router: every file is a route)
  connect.tsx       server address
  login.tsx         SSO and password sign-in
  (tabs)/           Scans, New scan, Data removal, Account
  scan/[id].tsx     scan results, refreshed while running
  campaign/         removal campaign detail and the new-campaign form
src/lib/api.ts      typed API client
src/lib/auth.tsx    session, token storage, browser sign-in (PKCE)
src/lib/url.ts      server address checks and PKCE encoding (unit tested)
```
