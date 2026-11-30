# The Nex

The Nex is a security app for Windows and macOS that runs on your own computer. It checks new
files and programs, watches for tricks that malware uses, and moves suspicious files to a safe
place (quarantine) where you can get them back.

It is a student project. It is not a replacement for Microsoft Defender or another full
antivirus: keep that switched on.

## Install

- Windows: `TheNexSetup.exe`, macOS: `TheNex.pkg`, from the
  [Releases page](https://github.com/eeshanambati/the-nex/releases). Step by step:
  [INSTALL.md](INSTALL.md).
- A new install starts in **Look-only mode (dry run)**: The Nex tells you what it finds but never
  stops, moves or deletes anything. When you are happy with what it reports, switch Look-only mode
  off in Settings > Protection.

## The five checks

| Check | What it does |
|---|---|
| Known threats check | Compares every file and program with a list of malware that is already known. |
| Compressed file check | Spots zip and other compressed files built to fill up the computer, before anything opens them. |
| New program check (AI) | An AI on this computer gives programs from unknown makers a risk score. |
| Sneaky command guard | Stops built-in tools such as PowerShell when they are started the way attacks use them. |
| Ransomware tripwire | Hidden decoy files: when several change at once, The Nex stops the program changing them. |

Each can be switched off on its own in Settings > Protection.

## If you write code

Trust your project folders: Settings > Exceptions > **Trusted work folders**, or
`the-nex --trust-folder <folder>` as an administrator. The Nex still checks them and tells you what
it finds, but it never stops, moves or deletes anything in them, or any program that runs from
them: a program kept there, or a script there that Python, Node or PowerShell runs by its full
path. A whole drive, your home folder, Downloads, Desktop or Documents themselves, and a USB or
network drive cannot be trusted: choose one project at a time.

- Start your app with the script's full path (`python C:\code\jarvis\main.py`), not
  `python main.py`.
- On Windows, a command your app starts is judged on its own. Put PowerShell commands in a `.ps1`
  file in the project and run them with `powershell -NoProfile -File <full path>`, or start
  PowerShell without a visible window using the `CREATE_NO_WINDOW` flag instead of
  `-WindowStyle Hidden`.
- Python apps built with PyInstaller: use `--onedir`, so the app's files stay in your project
  folder instead of being unpacked into the temporary folder.

## Your files

- Quarantine moves a file; it never deletes it. **Restore** puts it back where it was.
- Only you can delete a quarantined file, one at a time, with two clicks.
- Uninstalling keeps quarantined files, even with the purge option.

## What The Nex cannot do

- It has not been tested against live malware on a real computer. The automatic tests use
  harmless stand-ins, and the AI is checked against a public research data set. No detection
  rate has been measured.
- No list of known threats comes with it, so the Known threats check finds nothing until a list
  is installed.
- It cannot clean up malware that is already running deep in the system: there is no kernel
  driver, boot-time scan or rootkit removal.
- It does not check email, web traffic or USB drives. It watches Downloads, Desktop, the top of
  Documents and the temporary folders. Elsewhere, only a Full Scan looks, and a Full Scan only
  reports.
- It is not signed with a paid code-signing certificate, so Windows SmartScreen, macOS
  Gatekeeper and school or work security tools may warn about it or block it.
- It cannot update itself. New versions are on the Releases page.
- Anything in a trusted work folder is only reported, even if it turns out to be harmful.
- The ransomware tripwire stops the program writing the most at that moment, which may not be the
  one that touched the decoys. That is why it waits until two decoy files change.

## More

- [docs/TECHNICAL.md](docs/TECHNICAL.md): how it works, in detail.
- [FEATURES.md](FEATURES.md): every feature, and how well each one is tested.
- [UPGRADE_LOG.md](UPGRADE_LOG.md): what changed, and why.
