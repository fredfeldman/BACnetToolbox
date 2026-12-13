; Inno Setup script for BACnet Tool Box. Built by build.ps1, which passes AppVersion, SourceDir and OutputDir.
; Per-user or per-machine install (the user chooses), Start menu entry, optional bactb on PATH.
; Npcap is not bundled: it has its own licence and is installed separately when IP capture is wanted.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\..\out\BACnetToolBox-win-x64"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\out"
#endif

[Setup]
AppId={{6C3C1E0B-5A55-4B2B-9C55-BAC0BAC0BAC0}
AppName=BACnet Tool Box
AppVersion={#AppVersion}
AppPublisher=BACnet Tool Box contributors
DefaultDirName={autopf}\BACnet Tool Box
DefaultGroupName=BACnet Tool Box
DisableProgramGroupPage=yes
PrivilegesRequiredOverridesAllowed=dialog
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
LicenseFile={#SourceDir}\LICENSE
OutputDir={#OutputDir}
OutputBaseFilename=BACnetToolBox-{#AppVersion}-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\BACnetToolBox.exe
SetupIconFile=..\..\src\BACnetToolbox.App\Assets\BACnetToolBox.ico
ChangesEnvironment=yes

[Tasks]
Name: "path"; Description: "Add the command-line tool (bactb) to PATH"; Flags: unchecked
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\BACnet Tool Box"; Filename: "{app}\BACnetToolBox.exe"
Name: "{group}\BACnet Tool Box command prompt"; Filename: "{cmd}"; Parameters: "/k ""set PATH={app};%PATH% && bactb --help"""; WorkingDir: "{userdocs}"
Name: "{group}\Third-party notices"; Filename: "{app}\THIRD-PARTY-NOTICES.md"
Name: "{autodesktop}\BACnet Tool Box"; Filename: "{app}\BACnetToolBox.exe"; Tasks: desktopicon

[Registry]
; bactb on PATH: per-user (HKCU) or per-machine (HKLM) to match the install mode.
Root: HKA; Subkey: "{code:EnvKey}"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: path; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\BACnetToolBox.exe"; Description: "{cm:LaunchProgram,BACnet Tool Box}"; Flags: nowait postinstall skipifsilent

[Messages]
FinishedLabel=BACnet Tool Box is installed.%n%nIP packet capture needs Npcap (npcap.com), installed separately under its own licence. Everything else works without it.

[Code]
function EnvKey(Param: String): String;
begin
  if IsAdminInstallMode then
    Result := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
  else
    Result := 'Environment';
end;

function NeedsAddPath(Dir: String): Boolean;
var
  Paths: String;
  RootKey: Integer;
begin
  if IsAdminInstallMode then RootKey := HKEY_LOCAL_MACHINE else RootKey := HKEY_CURRENT_USER;
  if not RegQueryStringValue(RootKey, EnvKey(''), 'Path', Paths) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Dir) + ';', ';' + Uppercase(Paths) + ';') = 0;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Paths, Dir: String;
  RootKey, P: Integer;
begin
  if CurUninstallStep <> usPostUninstall then exit;
  if IsAdminInstallMode then RootKey := HKEY_LOCAL_MACHINE else RootKey := HKEY_CURRENT_USER;
  if not RegQueryStringValue(RootKey, EnvKey(''), 'Path', Paths) then exit;
  Dir := ExpandConstant('{app}');
  P := Pos(';' + Uppercase(Dir), Uppercase(Paths));
  if P > 0 then
  begin
    Delete(Paths, P, Length(Dir) + 1);
    RegWriteExpandStringValue(RootKey, EnvKey(''), 'Path', Paths);
  end;
end;
