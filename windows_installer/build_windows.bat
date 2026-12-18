@echo off
chcp 65001 >nul
echo ============================================
echo  Construire haimana-chat.exe + Installer
echo ============================================
cd /d "%~dp0\.."

echo [1/2] Compilare main.go -> haimana-chat.exe ...
set GOOS=windows
set GOARCH=amd64
go build -ldflags="-s -w" -o haimana-chat.exe main.go
if errorlevel 1 (
    echo EROARE: Nu s-a putut compila main.go. Verifica daca Go este instalat.
    pause
    exit /b 1
)
echo OK: haimana-chat.exe creat!

echo [2/2] Creare HaimanaRadioChat_Setup.exe cu Inno Setup ...
set ISCC="C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
if exist %ISCC% (
    %ISCC% windows_installer\haimana_setup.iss
    echo GATA! Gasesti kitul de instalare in: windows_installer\output\HaimanaRadioChat_Setup.exe
) else (
    echo Inno Setup 6 nu a fost gasit la %ISCC%.
    echo Instaleaza Inno Setup de la https://jrsoftware.org/isinfo.php si ruleaza din nou.
)
pause
