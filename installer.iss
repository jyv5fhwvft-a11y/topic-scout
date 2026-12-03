[Setup]
AppName=Topic-Scout Cinematic Studio
AppVersion=12.0
AppPublisher=Axiom Foundry
DefaultDirName={localappdata}\Programs\Topic-Scout
DefaultGroupName=Topic-Scout
UninstallDisplayIcon={app}\Topic-Scout.exe
SetupIconFile=topic_scout.ico
OutputDir=installer_output
OutputBaseFilename=Topic-Scout-Setup-v12.0
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "dist\Topic-Scout\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Topic-Scout"; Filename: "{app}\Topic-Scout.exe"; IconFilename: "{app}\topic_scout.ico"
Name: "{autodesktop}\Topic-Scout"; Filename: "{app}\Topic-Scout.exe"; IconFilename: "{app}\topic_scout.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\Topic-Scout.exe"; Description: "Launch Topic-Scout Studio"; Flags: nowait postinstall skipifsilent
