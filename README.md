# The Nex

The Nex is a security app for Windows 10/11 (64-bit) and macOS on Apple Silicon that runs on
your own computer. It checks new files and programs, watches for tricks that malware uses, and
moves suspicious files to a safe place (quarantine) where you can get them back.

It is a student project. It is not a replacement for Microsoft Defender or another full
antivirus: keep that switched on.

## Install

- Windows: `TheNexSetup.exe`, macOS: `TheNex.pkg` (or `TheNex.dmg`), from the
  [Releases page](https://github.com/eeshanambati/the-nex/releases) (current version: v0.6.0).
  Step by step: [INSTALL.md](INSTALL.md). v0.6.0 is the first release with Look-only first start,
  trusted work folders, purge keeping quarantined files, optional sign-in and a local AI that asks
  before downloading.
- NexWard, the optional silent-SOS app (see below): `NexWardSetup.exe` (Windows) or `NexWard.dmg`
  (Mac), on the same Releases page from v0.6.0.
- A first install starts in **Look-only mode (dry run)**: The Nex tells you what it finds but
  never stops, moves or deletes anything. A reinstall keeps your earlier settings. When you are
  happy with what it reports, switch Look-only mode off in Settings > Protection.
- No account is needed: the app opens straight to its dashboard. Signing in is optional and only adds
  the Computers page (see "What The Nex cannot do").

## The five checks

| Check | What it does |
|---|---|
| Known threats check | Compares every file and program with a list of malware that is already known. |
| Compressed file check | Spots zip files (and zip-based ones such as .jar or .docx) built to fill up the computer, before anything opens them. |
| New program check (AI) | An AI on this computer gives programs from unknown makers a risk score. |
| Sneaky command guard | Stops built-in tools such as PowerShell when they are started the way attacks use them. |
| Ransomware tripwire | Hidden decoy files: when two change within two minutes, The Nex stops the program writing the most at that moment (a signed app other than a script interpreter is only reported). |

Each can be switched off on its own in Settings > Protection.

## The assistant (Nex)

A chat panel in the app. Questions about your protection (am I protected, the latest threats,
quarantine, what a warning means) are answered from the app's own data, never guessed by an AI.
Everything else can go to a local AI (Ollama) that runs on your own computer, so what you type
never leaves it. The local AI is optional: the app asks before downloading or installing anything,
and installs it only if it is signed by Ollama itself. The assistant cannot change settings, scans
or files; anything it offers to open (a page of the app, a program) happens only when you click.

## NexWard

NexWard (called AegisMesh before v0.6.0) is a silent SOS helper. You teach it a secret tap rhythm,
on the screen or tapped in front of the webcam, or a hand sign. When it recognises one, it sends an
encrypted alert over your local network to a computer you paired with it, only while sending is
switched on, plus a small heartbeat so that computer knows the link works. Rhythms and hand signs
are recognised on the computer (hand signs with MediaPipe); camera pictures are never recorded or
sent. It is a separate app (`NexWardSetup.exe`, `NexWard.dmg`) and also the NexWard page inside
The Nex.

What it never does:

- It does not contact emergency services, the police or anyone else, and sends nothing to any
  server.
- It has no GPS.
- It does not work with real rings, bracelets or clothing tags, or over Bluetooth: those wearables
  are a simulation in the app.
- It cannot guarantee delivery: both computers must be on, awake and on the same network, and
  school or public Wi-Fi often blocks this. Other devices on the network can see that something
  is sent, but cannot read it.
- Its encryption is the project's own design and has not been checked by an outside expert.

## If you write code

Trust your project folders: Settings > Exceptions > **Trusted work folders**. From a terminal
opened as administrator: `"C:\ProgramData\TheNex\the-nex.exe" --trust-folder <folder>` on
Windows, `sudo /Applications/TheNex.app/Contents/MacOS/the-nex --trust-folder <folder>` on a Mac.
The Nex still checks them and tells you what it finds, but it never stops, moves or deletes
anything in them, or any program that runs from them: a program of yours kept there, or a script
there that a properly installed (signed) Python, Node, PowerShell or shell runs by its full path.
Packages and environments inside the project (`node_modules`, `site-packages`, `.venv`, `venv`,
`env`, `vendor`) are not your own code and are not trusted. The ransomware tripwire spares only a
program of yours kept there, not a script. Only folders can be trusted, one project at a time. A
whole drive, your home folder, Desktop, Documents or OneDrive themselves, anything inside
Downloads, AppData or ~/Library, program, system and temporary folders, USB sticks, CDs, network
drives and other Mac disks cannot be trusted (an external disk that Windows reports as a fixed disk
is not recognised as removable).

- Start your app with the script's full path, drive letter included
  (`python C:\code\jarvis\main.py`), not `python main.py`. Python from uv, pyenv or conda is
  usually not signed, so a script it runs is not trusted that way.
- `PYTHONPATH` or `NODE_PATH` entries outside your work folders, and `NODE_OPTIONS` that load a
  module (`--require`, `--import`), switch the trust off for that program.
- On Windows, a command your app starts is judged on its own. Put PowerShell commands in a `.ps1`
  file in the project and run them with `powershell -NoProfile -File <full path>`, or start
  PowerShell without a visible window using the `CREATE_NO_WINDOW` flag instead of
  `-WindowStyle Hidden`.
- Python apps built with PyInstaller: use `--onedir`, so the app's files stay in your project
  folder. A one-file build unpacks itself into the temporary folder on every start, and those
  files are not protected by trusting the project.

## Your files

- Quarantine moves a file; it never deletes it. **Restore** puts it back where it was.
- Only you can delete a quarantined file, one at a time, with two clicks and, when needed, an
  administrator's approval.
- Uninstalling keeps quarantined files, even with the purge option.

## What The Nex cannot do

- It has not been tested against live malware on a real computer. The automatic tests use
  harmless stand-ins. The AI was measured on the public EMBER2024 research data (results in
  [docs/TECHNICAL.md](docs/TECHNICAL.md)); no detection rate on real computers has been measured.
- No list of known threats comes with this version, so the Known threats check says "Not active
  yet: no threat list installed" and finds nothing. An administrator can import a signed list
  (`--import-list`), but this version has no list-signing key built in yet, so every list is refused.
- It cannot block a program before it runs: it sees a new program about half a second after it
  starts. Programs that were already running when The Nex started are only reported.
- It cannot clean up malware that is already running deep in the system: there is no kernel
  driver, boot-time scan or rootkit removal.
- It does not check email, web traffic or USB drives. New files are checked in Downloads, Desktop,
  the top of Documents and the temporary folders (on a Mac only after you give it Full Disk
  Access, see INSTALL.md). Every program that starts is scored by the AI wherever its file is,
  and at 90% or more it is stopped and its file goes to quarantine. A Full Scan looks everywhere
  else, and only reports.
- Signing in (Supabase) is optional. Signed out, the app sends nothing to that service. While you
  are signed in it sends a short device summary when it changes (at most every 2 minutes, otherwise
  every 15 minutes) and checks for commands every 30 seconds to 5 minutes, so the service sees your
  IP address and when you use it. A command from another computer can take up to 5 minutes to
  start. Device records stay after you uninstall until you remove them; asking to delete your
  account needs a server function that is written but not deployed yet. Protection itself runs on
  your computer, signed in or not.
- It is not signed with a paid code-signing certificate, so Windows SmartScreen, macOS
  Gatekeeper and school or work security tools may warn about it or block it.
- It cannot update itself. New versions are on the Releases page.
- It has no firewall, does not inspect network traffic and has no phishing protection in
  browsers (that needs a network driver and a browser extension).
- It has not been tested by an independent lab.
- It keeps no backups and cannot roll back what ransomware changed.
- It is not a VPN, password manager, parental-control app or PC cleaner.
- Anything in a trusted work folder is only reported, even if it turns out to be harmful. That
  includes your project's own tools told to run other code (a framework's shell, a test runner
  told to load a module).
- The ransomware tripwire stops the program writing the most at that moment, which may not be the
  one that touched the decoys. That is why it waits until two decoy files change.

## More

- [docs/TECHNICAL.md](docs/TECHNICAL.md): how it works, in detail.
- [FEATURES.md](FEATURES.md): every feature, and how well each one is tested.
- [UPGRADE_LOG.md](UPGRADE_LOG.md): what changed, and why.
