; CYBERNEX installer (Inno Setup 6)
; Build first:  .\build_exe.ps1
; Compile:      "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\CYBERNEX.iss

#define AppName "CYBERNEX"
#define AppVersion "1.0.0"
#define AppPublisher "CYBERNEX Project"
#define AppExe "CYBERNEX.exe"

[Setup]
AppId={{B7E3F1A2-6C4D-4E8B-9F21-3D5A7C9E1B42}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
UninstallDisplayIcon={app}\{#AppExe}
SetupIconFile=..\assets\logo.ico
OutputDir=..\installer_output
OutputBaseFilename=CYBERNEX_Setup_{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"
Name: "installnmap"; Description: "Install Nmap + Npcap if missing (needs internet, recommended)"; GroupDescription: "Scanner dependency:"; Flags: checkedonce

[Files]
Source: "..\dist\CYBERNEX\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "ensure_nmap.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\ensure_nmap.ps1"""; StatusMsg: "Checking/installing Nmap + Npcap..."; Flags: waituntilterminated runhidden; Tasks: installnmap
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}"
