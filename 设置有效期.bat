@echo off
chcp 936 >nul
title 病娇 · 设置心跳有效期
setlocal enabledelayedexpansion

set "KEYDIR=%~dp0_keys"
set "CFG=%KEYDIR%\days.txt"

cls
echo ============================================================
echo   病娇 · 设置心跳有效期
echo ============================================================
echo.

if exist "%CFG%" (
  set /p CUR=<"%CFG%"
  echo   当前设置：每 !CUR! 天需要重新签名一次
  echo.
)

echo   输入你希望的间隔天数，然后回车。
echo.
echo     7    每周签一次      （最严格，失联 7 天就失效）
echo     16   默认            （半个月）
echo     30   每月一次
echo     90   每季一次        （推荐，省事又保留保护）
echo     180  半年一次
echo.
echo   这个数字越大，你越省事；
echo   但你也越久不作声，对方才失效。
echo.
set "DAYS="
set /p DAYS=请输入天数（直接回车 = 16）:

if "%DAYS%"=="" set "DAYS=16"
set "DAYS=%DAYS: =%"

rem 只允许纯数字
set "BAD="
for /f "delims=0123456789" %%A in ("%DAYS%") do set "BAD=1"
if defined BAD (
  echo.
  echo   [错误] 只能输入数字，比如 30。
  echo.
  pause
  exit /b 1
)
if not exist "%KEYDIR%" mkdir "%KEYDIR%" >nul 2>&1

if %DAYS% LSS 1 (
  echo.
  echo   [错误] 至少 1 天。
  echo.
  pause
  exit /b 1
)
if %DAYS% GTR 3650 (
  echo.
  echo   [错误] 最多 3650 天（10 年）。
  echo.
  pause
  exit /b 1
)

> "%CFG%" echo %DAYS%

echo.
echo   已保存：每 %DAYS% 天签一次
echo.
echo   下次双击「一键签名.bat」时生效。
echo   想让新周期立刻起作用，现在就双击一次「一键签名.bat」。
echo.
pause
endlocal
