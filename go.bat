@echo off
REM DnsCacheInspector - Script de compilation
REM Ayi NEDJIMI Consultants - https://www.ayinedjimi-consultants.fr

echo Compilation de DnsCacheInspector...
cl /EHsc /nologo /W4 /MD /O2 /DUNICODE /D_UNICODE DnsCacheInspector.cpp /link dnsapi.lib iphlpapi.lib comctl32.lib user32.lib gdi32.lib shell32.lib comdlg32.lib ws2_32.lib

if errorlevel 1 (
    echo Erreur de compilation!
    pause
    exit /b 1
)

echo Compilation reussie: DnsCacheInspector.exe
pause
