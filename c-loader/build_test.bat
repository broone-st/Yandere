@echo off
setlocal

set "MSVC=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207"
set "SDK=C:\Program Files (x86)\Windows Kits\10"
set "SDKVER=10.0.26100.0"

set "INCLUDE=%MSVC%\include;%SDK%\Include\%SDKVER%\ucrt;%SDK%\Include\%SDKVER%\shared;%SDK%\Include\%SDKVER%\um;%SDK%\Include\%SDKVER%\winrt"
set "LIB=%MSVC%\lib\x64;%SDK%\Lib\%SDKVER%\ucrt\x64;%SDK%\Lib\%SDKVER%\um\x64"
set "PATH=%MSVC%\bin\Hostx64\x64;%PATH%"

cd /d "%~dp0"

cl /nologo /O2 /W3 /utf-8 /DYD_SELFTEST /Fe:test_prims.exe src\test_prims.c src\ed25519.c
cl /nologo /O2 /W3 /utf-8 /Fe:test_sign.exe src\test_sign.c src\ed25519.c src\sha256.c src\util.c
cl /nologo /O2 /W3 /utf-8 /Fe:test_sha.exe src\test_sha.c src\sha256.c src\util.c
cl /nologo /O2 /W3 /utf-8 /Fe:test_ed.exe src\test_ed.c src\ed25519.c src\sha256.c src\util.c bcrypt.lib ws2_32.lib winhttp.lib advapi32.lib user32.lib

echo EXITCODE=%ERRORLEVEL%
