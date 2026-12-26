; Inno Setup installer for Tirion Hearth.
; Defaults to Program Files (elevated once at install so standard-user malware cannot
; overwrite hearth-*.exe on disk; daemons still run strictly unprivileged as the signed-in user).
; Non-admin users can still pick user-scope install via the built-in Inno Setup dialog.
; Bundles: hearth-desktop.exe, hearth-guard.exe, hearth-vault.exe, hearth-radar.exe
; Build with: iscc /DMyAppVersion=0.3.0 packaging\windows\hearth.iss

#ifndef MyAppVersion
  #define MyAppVersion "0.3.0"
#endif

[Setup]
AppId={{C3E9A214-7B4F-4E91-9A63-52D81F0C4E77}
AppName=Tirion Hearth
AppVersion={#MyAppVersion}
AppPublisher=Tirion
AppPublisherURL=https://tirion.tools/hearth
AppSupportURL=https://github.com/tirion-tools/hearth
DefaultDirName={autopf}\Tirion Hearth
DefaultGroupName=Tirion Hearth
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog
OutputBaseFilename=hearth-{#MyAppVersion}-windows-x86_64-setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes

[Tasks]
Name: "autostart"; Description: "Start Hearth Clipboard Guard automatically when signing in"; GroupDescription: "Protection:"; Flags: checkedonce
Name: "vaultwatch"; Description: "Start Hearth Password Vault & Remote-Access Scam Guard automatically when signing in"; GroupDescription: "Protection:"; Flags: checkedonce

[Files]
Source: "..\..\target\release\hearth-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\hearth-guard.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\hearth-vault.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\target\release\hearth-radar.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Tirion Hearth"; Filename: "{app}\hearth-desktop.exe"
Name: "{group}\Hearth Clipboard Guard"; Filename: "{app}\hearth-guard.exe"
Name: "{group}\Uninstall Tirion Hearth"; Filename: "{uninstallexe}"

[Registry]
; User-scope autostart (HKCU\...\Run — no admin required)
Root: HKCU; Subkey: "Software\Microsoft\CurrentVersion\Run"; ValueType: string; ValueName: "TirionHearthGuard"; ValueData: """{app}\hearth-guard.exe"" run"; Tasks: autostart; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Microsoft\CurrentVersion\Run"; ValueType: string; ValueName: "TirionHearthVault"; ValueData: """{app}\hearth-vault.exe"" watch"; Tasks: vaultwatch; Flags: uninsdeletevalue

[Run]
Filename: "{app}\hearth-guard.exe"; Parameters: "run"; Description: "Launch Hearth Clipboard Guard now"; Flags: nowait postinstall skipifsilent
Filename: "{app}\hearth-vault.exe"; Parameters: "watch"; Description: "Launch Hearth Password Vault Guard now"; Flags: nowait postinstall skipifsilent
Filename: "{app}\hearth-desktop.exe"; Description: "Open Tirion Hearth Dashboard"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/IM hearth-guard.exe /F"; Flags: runhidden; RunOnceId: "StopHearthGuard"
Filename: "taskkill.exe"; Parameters: "/IM hearth-vault.exe /F"; Flags: runhidden; RunOnceId: "StopHearthVault"
Filename: "taskkill.exe"; Parameters: "/IM hearth-desktop.exe /F"; Flags: runhidden; RunOnceId: "StopHearthDesktop"
