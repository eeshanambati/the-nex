; NexWard - Windows installer (NSIS 3, Unicode). Per-user: no administrator prompt.
;
; Build (CI does this):
;   makensis /DVERSION=0.6.0 /DSRCDIR=<folder> /DOUTFILE=<path>\NexWardSetup.exe nexward.nsi
; where <folder> holds nexward-gui.exe and icon.ico (crates\nexward-gui\icons\icon.ico).
;
; Double-click -> files go to %LOCALAPPDATA%\Programs\NexWard (nexward-gui.exe is installed as
; NexWard.exe), a Start menu shortcut "NexWard" and an Apps & Features uninstaller for this
; Windows account are created. Nothing runs in the background. Silent: NexWardSetup.exe /S
;
; WebView2: like The Nex's installer (installer.nsi), this one does not bundle or download the
; Microsoft Edge WebView2 Runtime that the window is drawn with; Windows 10 and 11 normally have
; it already. If it is missing, the installer says so and where to get it, and installs anyway.

Unicode true
ManifestDPIAware true
RequestExecutionLevel user
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.6.0"
!endif
!ifndef SRCDIR
  !error "Pass /DSRCDIR=<folder with nexward-gui.exe and icon.ico>"
!endif
!ifndef OUTFILE
  !define OUTFILE "NexWardSetup.exe"
!endif

!define APPNAME "NexWard"
!define EXE "NexWard.exe"
!define UNINSTALLER "Uninstall NexWard.exe"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\NexWard"
; The WebView2 Runtime's fixed product id (Microsoft's documented way to see whether it is installed).
!define WEBVIEW2_ID "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

Name "${APPNAME}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\NexWard"
ShowInstDetails show
ShowUninstDetails show
BrandingText "${APPNAME} ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APPNAME}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "FileDescription" "${APPNAME} installer"
VIAddVersionKey "LegalCopyright" "The Nex"

!define MUI_ICON "${SRCDIR}\icon.ico"
!define MUI_UNICON "${SRCDIR}\icon.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_TITLE "NexWard is installed"
!define MUI_FINISHPAGE_TEXT "Open NexWard from the Start menu.$\r$\n$\r$\nNexWard is a practice app for a silent SOS. It does not contact emergency services or the police. Anything it simulates is labelled as simulated in the app."
!define MUI_FINISHPAGE_RUN "$INSTDIR\${EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Open NexWard"

; One click, like The Nex: no welcome, licence or folder pages.
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "NexWard needs 64-bit Windows 10 or 11." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext current
FunctionEnd

!macro StopNexWard
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /T /IM ${EXE}'
  Pop $0
  Sleep 500
!macroend

Function CheckWebView2
  ; Installed for the whole computer (64-bit Windows keeps it in the 32-bit part of the
  ; registry) or for this account only. "0.0.0.0" means it was removed.
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\${WEBVIEW2_ID}" "pv"
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\${WEBVIEW2_ID}" "pv"
  ${EndIf}
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    DetailPrint "Microsoft Edge WebView2 Runtime was not found."
    MessageBox MB_ICONINFORMATION "NexWard draws its window with Microsoft Edge WebView2 Runtime, which this computer does not seem to have. NexWard is installed anyway; if its window stays empty, get the free WebView2 Runtime from Microsoft's website." /SD IDOK
  ${Else}
    DetailPrint "Microsoft Edge WebView2 Runtime $0 found."
  ${EndIf}
FunctionEnd

Section "NexWard" SecMain
  SetShellVarContext current

  DetailPrint "Closing NexWard if it is open..."
  !insertmacro StopNexWard

  SetOutPath "$INSTDIR"
  SetOverwrite on
  File "/oname=${EXE}" "${SRCDIR}\nexward-gui.exe"
  File "${SRCDIR}\icon.ico"
  WriteUninstaller "$INSTDIR\${UNINSTALLER}"

  CreateShortcut "$SMPROGRAMS\NexWard.lnk" "$INSTDIR\${EXE}" "" "$INSTDIR\icon.ico"

  WriteRegStr HKCU "${UNINSTKEY}" "DisplayName" "${APPNAME}"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTKEY}" "Publisher" "The Nex"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\icon.ico"
  WriteRegStr HKCU "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTKEY}" "UninstallString" '"$INSTDIR\${UNINSTALLER}"'
  WriteRegStr HKCU "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\${UNINSTALLER}" /S'
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoRepair" 1

  Call CheckWebView2
SectionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext current
FunctionEnd

Section "Uninstall"
  SetShellVarContext current

  !insertmacro StopNexWard

  Delete "$INSTDIR\${EXE}"
  Delete "$INSTDIR\icon.ico"
  Delete "$INSTDIR\${UNINSTALLER}"
  Delete "$SMPROGRAMS\NexWard.lnk"
  DeleteRegKey HKCU "${UNINSTKEY}"

  ; Removed only if empty: nothing else is put in this folder.
  RMDir "$INSTDIR"
SectionEnd
