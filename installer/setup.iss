; Waypoint installer (Inno Setup 6). Build with /DAppVersion=x.y.z
; Installs into Program Files: the app runs with administrator rights, so its exe must not be user-writable.
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{B7D3A1F4-2C69-4E0B-9F57-8A41C6D2E915}
AppName=Waypoint
AppVersion={#AppVersion}
AppPublisher=JustSad42
AppPublisherURL=https://github.com/JustSad42/waypoint
PrivilegesRequired=admin
DefaultDirName={autopf}\Waypoint
DisableProgramGroupPage=yes
DisableDirPage=yes
OutputDir=..\dist
OutputBaseFilename=Waypoint-{#AppVersion}-setup
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\Waypoint.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
CloseApplications=no

[Files]
Source: "..\target\release\waypoint.exe"; DestDir: "{app}"; DestName: "Waypoint.exe"; Flags: ignoreversion
; Mullvad's signed driver for the optional per-program routing (fetched by driver-fetch.ps1), loaded only if switched on
Source: "..\driver\mullvad-split-tunnel.sys"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "..\third-party\split-tunnel\*"; DestDir: "{app}\third-party\split-tunnel"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Waypoint"; Filename: "{app}\Waypoint.exe"

[Run]
; start with Windows, on the first install only: an update must not undo the user's choice
Filename: "{app}\Waypoint.exe"; Parameters: "--setup"; Flags: runhidden waituntilterminated; Check: FirstInstall
Filename: "{app}\Waypoint.exe"; Description: "Open Waypoint"; Flags: nowait postinstall skipifsilent runascurrentuser
; after an in-app update (silent install), start routing again
Filename: "{app}\Waypoint.exe"; Parameters: "--agent"; Flags: nowait skipifnotsilent

[UninstallRun]
Filename: "{app}\Waypoint.exe"; Parameters: "--remove"; Flags: runhidden waituntilterminated; RunOnceId: "Remove"
Filename: "{sys}\taskkill.exe"; Parameters: "/f /im Waypoint.exe"; Flags: runhidden; RunOnceId: "Stop"
Filename: "{sys}\sc.exe"; Parameters: "delete waypoint-split"; Flags: runhidden; RunOnceId: "Driver"

[Code]
var Fresh: Boolean;

function FirstInstall: Boolean;
begin
  Result := Fresh;
end;

// Ask the running copy to remove its routes, then make sure its file can be replaced.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
  Old: String;
begin
  Old := ExpandConstant('{app}\Waypoint.exe');
  Fresh := not FileExists(Old);
  if not Fresh then
    Exec(Old, '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/f /im Waypoint.exe', '', SW_HIDE, ewWaitUntilTerminated, Code);
  // a copy that was killed may have left the driver loaded, which would hold its file
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop waypoint-split', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Sleep(500);
  Result := '';
end;
