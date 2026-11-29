# Push ping (preview)

> **Applies to:** portnook 0.40 (push) · [Versions](Versions)

> Preview only: image tag `ghcr.io/ghostgw-nook/portnook:push`, pre-releases `v0.40.0-push.N`. `latest` does not
> have it yet. The matching app is not released yet.

Apps can get the current address of the media server (`https://<sub>.<name>.myaddr.tools:<port>`) without asking
the redirect host each time. portnook keeps one **encrypted, signed file per device** on any WebDAV storage you
choose and nudges Android devices by push after a change. The storage only ever sees encrypted bytes.

## How it works

1. **Sign in once.** In the app, enter the entry address (your redirect host) and sign in to the media server as
   usual (password or Quick Connect). The app follows the 302 to the VPN port, your proxy passes `/_pn/` to
   portnook, and portnook checks the app's media server token against the media server (`/Users/Me`). Only the
   user id is kept, never the token.
2. **Device file.** portnook gives the device a random file name and writes `<random>.bin` to the storage,
   sealed for the device's own key and signed with portnook's key.
3. **After a change** of exit IP or port portnook rewrites the files. Android devices then get
   an empty Firebase message ("fetch again"); the message carries no address.
4. **On every app start** the app fetches its file and checks the signature.

Uploads and Firebase requests go through the VPN tunnel only, never through the home line. Removed devices get
their file deleted.

## 1. Reverse proxy: path `/_pn/`

The device API listens on its own port (default **8099**) and answers only `/_pn/hello`, `/_pn/register` and
`/_pn/device`. The portnook web UI stays internal. Add the path to the **media server's proxy host**, the one the
redirect points to.

**Nginx Proxy Manager:** proxy host of the media server → **Custom locations** → **Add location**:

- Location: `/_pn/`
- Scheme `http`, forward hostname `<portnook LAN IP>`, port `8099`.

**Zoraxy:** HTTP proxy rule of the media server → **Virtual directories** → add `/_pn/` with target
`<portnook LAN IP>:8099`, TLS to target off.

The API accepts the path with or without the `/_pn` prefix, so it does not matter whether the proxy keeps it.

Check: `https://<sub>.<name>.myaddr.tools:<port>/_pn/hello` answers `{"ok": true, "service": "portnook push"}`.

## 2. Storage (WebDAV)

Any WebDAV folder with https works (a web host, Nextcloud, a storage box). portnook needs `PUT` and `DELETE`.
The apps need to read the files over https; give the fetch address if it differs from the upload address (e.g.
a public web folder on the same host).

## 3. Settings in portnook

Page **Redirect** → **Push ping for apps**:

- **Turn on push ping**, **Device API port** (8099),
- **Media server on the LAN**, e.g. `http://192.168.1.30:8096` (for the login check),
- **Upload again without a change every (hours)**: `0` (default) uploads only when IP or port change. A number
  also rewrites the files at that interval, in case the storage loses files; there is no push for that,
- **WebDAV folder**, **User**, **Password** (write-only), **Fetch address** (optional),
- **Neutral entry** (optional): tick an entry so its start page shows the neutral sign-in page `/_pn/` in a
  browser instead of the media server. Every other path is redirected as before, so apps keep working. Works with
  the script provider (`.htaccess`, `index.php`) and the Cloudflare Worker, not with a single Cloudflare redirect rule,
- **Save**. The card **Status** shows the device API, the last upload and Firebase.

## Gate (optional)

With **Let only set-up devices through**, the reverse proxy asks portnook before every request
(Zoraxy: **SSO / Forward Auth**, address `http://<portnook>:<port>/_pn/auth`, ignored path `/_pn/`, request
headers empty; then **Forward Auth** on the media server's proxy rule). portnook lets a request through when it
carries the app's signed device header or the cookie a browser gets after signing in on `/_pn/`. Everyone else
gets the neutral sign-in page (browsers) or 401. Save the settings first with the switch off, set up the proxy,
then switch it on. Apps without push ping and casting do not get through while the gate is on.

## 4. Firebase (Android push)

Every portnook uses **its own** Firebase project. Nothing is shared with other users or with the app's makers, and
the push message carries no address, only "fetch again". Firebase is free for this (the no-cost Spark plan).

**Names are not unique, so you can use the same ones as everyone else:**

| Name | Unique? | What to enter |
|---|---|---|
| Project name | no, any name | e.g. `portnook` |
| Project ID | yes, worldwide | Firebase adds a suffix itself (`portnook-1a2b3`); just accept it |
| Android package name | no, any number of projects may register the same one | exactly the package name of the app you install, see below |

The package name must match the app exactly, otherwise the app gets no push token:

- Moonfin test build with push ping: `org.moonfin.androidtv.test`
- a build of your own: the `applicationId` of that build (with any suffix such as `.test`)

You can register several package names in the same project (step 2 again); portnook picks the one that matches
the device.

Steps in the [Firebase console](https://console.firebase.google.com):

1. **Create a project**. Google Analytics is not needed, switch it off.
2. On the project page click the **Android** icon (**Add app**). Enter the package name. App nickname and
   SHA-1 are optional, leave them empty. **Register app**, then **Download google-services.json**. Skip the
   remaining steps (SDK, Gradle); the app does not need them.
3. **Project settings** (gear icon) → **Service accounts** → **Generate new private key** → **Generate key**.
   A second JSON file is downloaded. Keep it private: it lets anyone send push messages in your project.

In portnook, **Push ping** → card **Firebase (Android push)**:

4. Paste the content of **google-services.json** into **App configuration (google-services.json)** and click
   **Save app configuration**. The package names it contains are shown next to the label. These values are
   public; portnook hands them to Android devices at registration so the app can get a push token without a
   Firebase setup of its own.
5. Paste the content of the **private key file** into **Service account (JSON)** and click **Save service
   account**. It is stored write-only (`/data/push/fcm-key.pem`, mode 600) and never shown again. The card then
   shows `Project: <project ID>`. You can delete the downloaded key file afterwards.
6. Sign the device in again (or delete it under **Devices** and sign in), so it registers with the new
   configuration. The **Push** column in **Devices** then shows a token.

**Check:** change the port (or switch the tunnel) while the app is open. The log shows `push ping: 1 drop(s) published` and
`push ping: 1 of 1 device(s) pinged`, and the app follows without a restart.

If the app was built with its own Firebase project (its own `google-services.json`), its tokens belong to that
project and portnook cannot reach them; the app then sees a new address only at the next start.

Without a service account everything works, but Android devices only see a new address at the next app start.
iOS and tvOS follow later.

## Devices

The table lists each device with name, media server user, platform, whether it has a push token and when its
file was last published. **Delete** removes the device and its file; the app has to sign in again.

## Limits

- The 302 shows name and port to anyone who calls the entry address; push ping only spares the apps from asking
  it. See [Redirect host](Redirect-host).
- Sign-ins arrive from portnook's LAN IP unless the proxy passes the real visitor IP
  ([PROXY protocol](PROXY-protocol)); failed sign-ins are rate limited per address.
- The certificate is the normal Let's Encrypt certificate of the name; a pinned self-signed certificate is planned.
