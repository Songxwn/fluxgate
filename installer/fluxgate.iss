; Inno Setup 6 script for FluxGate (Windows AMD64 only).
; The version is passed by CI; defaults match Cargo.toml for local runs.
#ifndef AppVersion
#define AppVersion "1.2.0"
#endif
#ifndef AppFileVersion
#define AppFileVersion "1.2.0.0"
#endif
#define AppName "FluxGate"
#define ExeName "FluxGate.exe"

[Setup]
AppId={{B4F6C8D2-9E3A-4F7B-8C1D-5A2E6F0B7C93}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
VersionInfoVersion={#AppFileVersion}
VersionInfoDescription={#AppName} Setup
VersionInfoProductName={#AppName}
VersionInfoProductVersion={#AppFileVersion}
AppPublisher={#AppName}
; Install per user by default; choosing a protected folder needs an elevated installer.
DefaultDirName={userpf}\{#AppName}
DefaultGroupName={#AppName}
UninstallDisplayIcon={app}\{#ExeName}
SetupIconFile=..\assets\icon.ico
WizardStyle=modern dynamic
; Always show the destination page so the install location can be chosen.
DisableDirPage=no
PrivilegesRequired=lowest
ArchitecturesInstallIn64BitMode=x64compatible
ArchitecturesAllowed=x64compatible
OutputBaseFilename=FluxGate-windows-amd64-setup
Compression=lzma2
SolidCompression=yes
OutputDir=..

[Languages]
Name: en; MessagesFile: "compiler:Default.isl"
Name: zh; MessagesFile: "build\ChineseSimplified.isl"

[Tasks]
Name: desktopicon; Description: {cm:CreateDesktopIcon}; GroupDescription: {cm:AdditionalIcons}

[Files]
Source: "..\build\{#ExeName}"; DestDir: "{app}"; DestName: "{#ExeName}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: isreadme
Source: "..\FONT-LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#ExeName}"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#ExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#ExeName}"; Description: {cm:LaunchProgram,{#AppName}}; Flags: nowait postinstall skipifsilent
