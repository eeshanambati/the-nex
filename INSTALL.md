# Installing The Nex

The Nex is a local endpoint protection app for Windows and macOS: it stops zip bombs before
extraction, scores new programs with a small on-device AI model, kills malicious
PowerShell/shell one-liners, and catches ransomware with decoy "canary" files. Detection runs
entirely on the device. Signing in is optional: the app opens and protects without an account.
While you are signed in, the app talks to Supabase (sign-in, a small device-status summary when it
changes, at most every 2 minutes and otherwise every 15 minutes, and a command check every 30 seconds
to 5 minutes, which reveals your IP address and activity times to Supabase); signed out, it sends
nothing to Supabase. A pasted wallpaper URL contacts that page's host and then the image host it
points to, following redirects. Device rows and command history stay on Supabase after sign-out or
uninstall until removed from the Computers page or the account is deleted. The assistant's local AI
is set up only if you say yes: it then downloads Ollama from ollama.com (and Ollama's official
GitHub release) and an AI model from Ollama's library, which those sites see; what you type to the
assistant stays on the computer. See Settings → Privacy in the app for the full list.

## Windows 10 / 11 (64-bit)

1. Download **TheNexSetup.exe** from the latest release
   (repository page → **Releases** on the right).
2. Double-click it and choose **Yes** on the administrator prompt.
3. That's it. The installer copies The Nex to `C:\ProgramData\TheNex`, starts the background
   service, puts the gyroscope icon in the system tray, and adds **The Nex** to the Start menu and
   desktop.

**"Windows protected your PC"?** The installer is not code-signed yet. Click **More info →
Run anyway**. If **Smart App Control** is turned on, Windows blocks unsigned programs
completely and The Nex cannot be installed on that PC until the builds are signed.

**Uninstall:** Settings → Apps → Installed apps → **The Nex** → Uninstall (or Start menu →
The Nex → Uninstall The Nex). Logs and quarantined files stay in `C:\ProgramData\TheNex`;
delete that folder too if you want them gone.

## macOS (Apple Silicon)

1. Download **TheNex.pkg** from the latest release.
2. Double-click it. macOS will say it is from an unidentified developer (the package is not
   notarized yet): open **System Settings → Privacy & Security**, click **Open Anyway** next to
   TheNex.pkg, then confirm.
3. Click through the installer and enter your Mac password when asked. It installs
   **TheNex.app** in Applications and starts the background daemon.
4. When System Settings opens **Full Disk Access**, click **+**, press **Cmd-Shift-G**, paste
   `/Library/Application Support/TheNex/engine/the-nex` and switch it on. The background daemon
   runs from that root-only copy, not from the app. Without this macOS hides Desktop,
   Documents and Downloads from it.

**Uninstall:** in Terminal run

    sudo /Applications/TheNex.app/Contents/Resources/uninstall_mac.sh --purge

then drag TheNex.app to the Trash.

## NexWard (optional, separate app)

NexWard is a silent SOS helper: a secret tap rhythm on the screen or in front of the webcam, or a
hand sign, sends an encrypted alert to a computer you paired on the same network. It is also the
**NexWard** page inside The Nex, so you only need this app if you want NexWard on its own. It never
calls emergency services or the police, has no GPS, and does not work with real rings or bracelets
yet (those are a simulation in the app).

**Windows 10 / 11 (64-bit)**

1. Download **NexWardSetup.exe** from the same release.
2. Double-click it. It installs for your account only and adds **NexWard** to the Start menu.
   "Windows protected your PC"? Click **More info → Run anyway** (it is not code-signed yet).
   If **Smart App Control** is turned on, Windows blocks it completely, as it does The Nex.
3. Windows may ask to allow NexWard: choose **Private networks**.

**macOS (Apple Silicon)**

1. Download **NexWard.dmg**, open it and drag **NexWard** to **Applications**.
2. The first time you open it, macOS warns you, because it is not signed with a paid Apple developer
   certificate: open **System Settings → Privacy & Security**, click **Open Anyway** next to
   NexWard, then confirm.
3. When you first use the webcam (camera tap rhythm or hand signs), macOS asks for camera access:
   choose **Allow**. Camera pictures stay on your Mac.

## Before you rely on it

- A first install starts in **Look-only mode (dry run)**: The Nex tells you what it finds but
  never stops, moves or deletes anything. A reinstall keeps your earlier settings. When you are
  happy with what it reports, switch Look-only mode off in **Settings → Protection**.
- With Look-only mode off, The Nex acts on what it detects: it moves files into quarantine and
  stops malicious script commands. It stops a newly started program only when the AI is at
  least 90% sure; for anything less, or for programs already running when it starts, it alerts
  you instead.
- If you write code, trust your project folders in **Settings → Exceptions → Trusted work
  folders**: The Nex then reports what it finds there but never stops, moves or deletes it.
- **NexWard** never contacts emergency services, the police or any server. Only while sending is
  switched on, it sends an encrypted alert and a small heartbeat over your local network to the
  computer you paired; delivery is not guaranteed. Its ring, bracelet and tag are a simulation.
  Its camera watch asks for camera access the first time; video stays on your device.
- Quarantined files can be restored from the **Quarantine** page.
- Your wallpaper and theme are under **Settings → Appearance & Wallpaper**.

## Sign-in setup (Supabase)

Signing in needs a Supabase project. Put its project URL and its **publishable** key
(`sb_publishable_…`, or the legacy anon key) into `ui/supabase-config.js`. Never put the
service_role or secret key there. While either value is empty, the app still opens and protects
the computer; only sign-in and the Computers page are unavailable.
