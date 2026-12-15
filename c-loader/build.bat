@echo off
setlocal

set "MSVC=C:/Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207"
set "SDK=C:/Program Files (x86)\Windows Kits\10"
set "SDKVER=10.0.26100.0"

set "INCLUDE=%MSVC%\include;%SDK%\Include\%SDKVER%\ucrt;%SDK%\Include\%SDKVER%\shared;%SDK%\Include\%SDKVER%\um;%SDK%\Include\%SDKVER%\winrt"
set "LIB=%MSVC%\lib\x64;%SDK%\Lib\%SDKVER%\ucrt\x64;%SDK%\Lib\%SDKVER%\um\x64"
set "PATH=%MSVC%\bin\Hostx64\x64;%PATH%"

cd /d "%~dp0"

cl /nologo /O2 /W3 /utf-8 /MT /D_CRT_SECURE_NO_WARNINGS ^
   /Fe:ydc.exe ^
   src\main.c src\payload.c src\ed25519.c src\sha256.c src\crypt.c src\beat.c src\cli.c src\net.c src\json.c src\util.c ^
   /link /SUBSYSTEM:CONSOLE bcrypt.lib winhttp.lib shell32.lib

echo EXITCODE=%ERRORLEVEL%
