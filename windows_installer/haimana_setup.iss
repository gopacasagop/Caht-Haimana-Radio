; Script Inno Setup pentru Chat Haimana Radio
; Compileaza acest fisier cu Inno Setup Compiler (https://jrsoftware.org/isinfo.php)
; pentru a obtine: HaimanaRadioChat_Setup.exe

#define MyAppName "Haimana Radio Chat"
#define MyAppVersion "2.0"
#define MyAppPublisher "Haimana Radio"
#define MyAppURL "http://haimanaradio.go.ro/"
#define MyAppExeName "haimana-chat.exe"

[Setup]
AppId={{8A9F4E2B-7C1D-4E5F-9A3B-2026HAIMANA01}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
DefaultDirName={autopf}\HaimanaRadioChat
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
OutputDir=output
OutputBaseFilename=HaimanaRadioChat_Setup
Compression=lzma
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest

[Languages]
Name: "romanian"; MessagesFile: "compiler:Languages\Romanian.isl"

[Tasks]
Name: "desktopicon"; Description: "Creează pictogramă pe Desktop"; GroupDescription: "Pictograme:"
Name: "autostart"; Description: "Pornește automat serverul la pornirea Windows"; GroupDescription: "Pornire automată:"; Flags: unchecked

[Files]
Source: "..\haimana-chat.exe"; DestDir: "{app}"; Flags: ignoreversion
; Daca ai si config.txt langa executabil, il copiaza doar daca nu exista deja:
; Source: "..\config.txt"; DestDir: "{app}"; Flags: onlyifdoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Deschide Chat în Browser"; Filename: "http://localhost:3080"
Name: "{group}\Dezinstalează {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
Name: "{userstartup}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: autostart

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Pornește {#MyAppName} acum"; Flags: nowait postinstall skipifsilent
