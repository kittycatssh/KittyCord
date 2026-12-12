
#define MyAppName "KittyCord"
#define MyAppVersion "1.0.0"
#define MyPublisher "kittycatssh"

[Setup]
AppId={{A4D74E19-2C51-4C19-9B87-8C1D5E60A731}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyPublisher}
DefaultDirName={tmp}\KittyCord
PrivilegesRequired=lowest
Uninstallable=no
OutputDir=Output
OutputBaseFilename=KittyCordSetup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
CloseApplications=yes

[Files]
; Bundle the complete custom Vencord build
Source: "..\dist\*"; DestDir: "{userappdata}\Vencord\dist"; Flags: recursesubdirs createallsubdirs ignoreversion

; Temporary launcher
Source: "install.cmd"; DestDir: "{tmp}\KittyCord"; Flags: deleteafterinstall

[Run]
Filename: "{cmd}"; Parameters: "/C ""{tmp}\KittyCord\install.cmd"""; \
    Description: "Install Custom Vencord into Discord"; \
    Flags: waituntilterminated
