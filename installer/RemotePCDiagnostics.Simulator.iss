; Inno Setup 6 script for the Remote PC Diagnostics Simulator (docs/simulation.md): a simulated PC for demos, training and tests.
; Build via: pwsh -NoProfile -File installer/Build-Installer.ps1 -Edition Simulator -AgentExePath <Agent exe> ...
;
; A separate installer, so the real Setup (RemotePCDiagnostics.iss) is untouched. It installs for the signed-in user only, with
; no administrator rights: the app and the Agent in %LOCALAPPDATA%\Programs, the Agent started at sign-in from HKCU\...\Run
; (Agent.exe simulate-install), and the simulated PC's own folder in %LOCALAPPDATA%\RemotePCDiagnostics\Simulated\<name>.
; It has its own AppId and app/Agent mutexes, so it can sit next to a real install. Nothing on the PC's hardware is touched.
;
; Setup command line: /NAME=<name in Admin> (default "<computer name> (simulated)"), /PROFILE=<profile folder name>
; (default sample-laptop), /AGENTSERVER=<relay> (CI smoke tests use a loopback address so nothing enrols).

#ifndef AppVersion
  #define AppVersion "1.4.0"
#endif
#ifndef AppNumericVersion
  #define AppNumericVersion "1.4.0.0"
#endif
#ifndef RepoRoot
  #define RepoRoot ".."
#endif
#ifndef PublishDir
  #define PublishDir "..\artifacts\installer-stage"
#endif
#ifndef OutputDir
  #define OutputDir "..\artifacts\installer"
#endif
#ifndef Rid
  #define Rid "win-x64"
#endif
#ifndef OutputBaseName
  #define OutputBaseName "RemotePCDiagnostics-Simulator-Setup-" + AppVersion + "-" + Rid
#endif
#ifndef RemoteServerUrl
  #define RemoteServerUrl "https://relay.peakswc.com:34544"
#endif
#ifndef ShopGroup
  #define ShopGroup ""
#endif
#ifndef AgentExePath
  #define AgentExePath ""
#endif
#ifndef AgentServerUrl
  #define AgentServerUrl "https://relay.peakswc.com:34544"
#endif
#ifndef AgentEnrollmentKey
  #define AgentEnrollmentKey ""
#endif
#ifndef Compression
  #define Compression "lzma2/ultra64"
#endif
#if AgentExePath == ""
  #error The Simulator needs the Agent: pass /DAgentExePath=<RemotePCDiagnostics.Agent.exe>.
#endif

#define AppName "Remote PC Diagnostics Simulator"
#define AppPublisher "Peak Software Consulting, LLC"
#define AppExeName "RemotePCDiagnostics.Host.exe"
#define AgentExeName "RemotePCDiagnostics.Agent.exe"
#define DefaultProfile "sample-laptop"
#if ShopGroup != ""
  #define RemoteParameters "-u=" + RemoteServerUrl + " -g=" + ShopGroup + " --voice"
#else
  #define RemoteParameters "-u=" + RemoteServerUrl + " --voice"
#endif
#define AgentShopParams ""
#if AgentEnrollmentKey != ""
  #define AgentShopParams AgentShopParams + " --key=" + AgentEnrollmentKey
#endif
#if ShopGroup != ""
  #define AgentShopParams AgentShopParams + " --group=" + ShopGroup
#endif

[Setup]
AppId={{9B7962A7-446F-46EB-B8DE-F28E22ACCB75}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
VersionInfoVersion={#AppNumericVersion}
VersionInfoProductName={#AppName}
VersionInfoProductTextVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\Programs\Remote PC Diagnostics Simulator
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
#if Rid == "win-arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
MinVersion=10.0.19041
; The signed-in user only, never elevated: the simulated PC must not need (or touch) anything administrators own.
PrivilegesRequired=lowest
; The simulated app and Agent hold files in {app}; Restart Manager closes them for an upgrade or uninstall.
CloseApplications=force
RestartApplications=no
SetupIconFile={#RepoRoot}\src\RemotePCDiagnostics.Host\Assets\diagnostics.ico
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName={#AppName}
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseName}
Compression={#Compression}
SolidCompression=yes
LZMANumBlockThreads=4
LZMABlockSize=65536
LZMAUseSeparateProcess=yes
WizardStyle=modern
WizardImageFile={#RepoRoot}\installer\WizardImage.bmp
WizardSmallImageFile={#RepoRoot}\installer\WizardSmallImage.bmp
DisableWelcomePage=yes
DisableDirPage=yes
DisableReadyPage=yes
DisableFinishedPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#AgentExePath}"; DestDir: "{app}"; DestName: "{#AgentExeName}"; Flags: ignoreversion
; Profiles: recordings the simulated PC plays, with the fixes they simulate (fix-effects.json).
Source: "{#RepoRoot}\tests\RemotePCDiagnostics.Tests\Replay\Recordings\sample-laptop\*"; DestDir: "{app}\profiles\sample-laptop"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Parameters: "{#RemoteParameters} {code:HostSimulateArgs}"; WorkingDir: "{app}"; Comment: "The simulated PC: nothing on this computer's hardware is touched"
Name: "{userdesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Parameters: "{#RemoteParameters} {code:HostSimulateArgs}"; WorkingDir: "{app}"; Comment: "The simulated PC: nothing on this computer's hardware is touched"

[Run]
; Writes the simulated PC's agent.json (its own machine id, the name in Admin), adds the HKCU Run value, and starts the Agent.
Filename: "{app}\{#AgentExeName}"; Parameters: "simulate-install ""--recording={code:ProfileFolder}"" ""--name={code:SimName}"" ""--state={code:StateFolder}"" --server={param:AGENTSERVER|{#AgentServerUrl}} --consent=unattended{#AgentShopParams}"; StatusMsg: "Setting up the simulated PC..."; Flags: runhidden waituntilterminated
Filename: "{app}\{#AppExeName}"; Parameters: "{#RemoteParameters} {code:HostSimulateArgs}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: files; Name: "{app}\simulated-pc.txt"

[Code]
const
  SettingsFile = 'simulated-pc.txt';

{ Characters a folder name can hold, as AgentSimulation.SafeFolderName keeps them; anything else becomes '_'. }
function SafeFolderName(const Name: String): String;
var
  I: Integer;
  C: Char;
begin
  Result := '';
  for I := 1 to Length(Name) do
  begin
    C := Name[I];
    if ((C >= 'a') and (C <= 'z')) or ((C >= 'A') and (C <= 'Z')) or ((C >= '0') and (C <= '9')) or
       (C = ' ') or (C = '-') or (C = '_') or (C = '.') or (C = '(') or (C = ')') then
      Result := Result + C
    else
      Result := Result + '_';
  end;
  Result := Trim(Result);
  if Result = '' then Result := 'simulated';
end;

{ A value for the command line: no double quotes (they would end the argument). }
function NoQuotes(const Value: String): String;
begin
  Result := Value;
  StringChangeEx(Result, '"', '''', True);
end;

function SimName(Param: String): String;
begin
  Result := Trim(ExpandConstant('{param:NAME|}'));
  if Result = '' then Result := GetComputerNameString() + ' (simulated)';
  Result := NoQuotes(Result);
end;

function ProfileFolder(Param: String): String;
var
  Profile: String;
begin
  Profile := SafeFolderName(ExpandConstant('{param:PROFILE|{#DefaultProfile}}'));
  Result := ExpandConstant('{app}\profiles\') + Profile;
end;

function StateFolder(Param: String): String;
begin
  Result := ExpandConstant('{localappdata}\RemotePCDiagnostics\Simulated\') + SafeFolderName(SimName(''));
end;

{ The app's switches for this simulated PC (SimulationOptions in the app). }
function HostSimulateArgs(Param: String): String;
begin
  Result := '--simulate --simulate-recording "' + ProfileFolder('') + '" --simulate-name "' + SimName('') + '" --simulate-state "' + StateFolder('') + '"';
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if ExpandConstant('{param:PROFILE|}') <> '' then
    if SafeFolderName(ExpandConstant('{param:PROFILE|}')) <> ExpandConstant('{param:PROFILE|}') then
    begin
      SuppressibleMsgBox('/PROFILE must be a profile folder name, such as {#DefaultProfile}.', mbError, MB_OK, IDOK);
      Result := False;
    end;
end;

{ Remembers which simulated PC this copy is, so uninstall can find its agent.json. }
procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    SaveStringToFile(ExpandConstant('{app}\') + SettingsFile, StateFolder('') + '\agent\agent.json', False);
end;

function CmdLineParamExists(const Value: String): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
    if CompareText(ParamStr(I), Value) = 0 then
    begin
      Result := True;
      Exit;
    end;
end;

function CleanStateArg(Param: String): String;
begin
  if CmdLineParamExists('/CLEANSTATE') then Result := ' --remove-saved-state' else Result := '';
end;

function ConfigPath(Param: String): String;
var
  Saved: AnsiString;
begin
  Result := '';
  if LoadStringFromFile(ExpandConstant('{app}\') + SettingsFile, Saved) then
    Result := Trim(String(Saved));
end;

// Removes the Run value and stops the simulated Agent. The simulated PC's folder stays, so a reinstall is the same computer in Admin,
// unless the uninstaller was started with /CLEANSTATE (a remote uninstall with "remove saved state" passes it).
// Done here, not in [UninstallRun]: Inno expands that section's code constants and params at install time, before simulated-pc.txt
// exists and long before anyone passes /CLEANSTATE, so it ran simulate-uninstall with an empty --config and left the Run value.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Config: String;
  ResultCode: Integer;
begin
  if CurUninstallStep <> usUninstall then Exit;
  Config := ConfigPath('');
  if Config = '' then
  begin
    Log('No ' + SettingsFile + ': no simulated PC to remove.');
    Exit;
  end;
  if not Exec(ExpandConstant('{app}\{#AgentExeName}'), 'simulate-uninstall "--config=' + Config + '"' + CleanStateArg(''),
    ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    Log('simulate-uninstall did not start: ' + SysErrorMessage(ResultCode))
  else if ResultCode <> 0 then
    Log('simulate-uninstall exited with ' + IntToStr(ResultCode));
end;
