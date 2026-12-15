@echo off
chcp 936 >nul
title 病娇 · 续签心跳
setlocal enabledelayedexpansion

set "YD=%~dp0yd.exe"
set "KEY=%~dp0_keys\yd.key"
set "CFG=%~dp0_keys\days.txt"
set "HB=%~dp0heartbeat.json"

rem 有效期：优先读设置文件，没有就用 16 天
set "DAYS=16"
if exist "%CFG%" (
  set /p DAYS=<"%CFG%"
  set "DAYS=!DAYS: =!"
)
if "!DAYS!"=="" set "DAYS=16"

cls
echo ============================================================
echo   病娇 · 续签心跳
echo ============================================================
echo.

if not exist "%YD%" (
  echo   [错误] 本文件旁边找不到 yd.exe
  goto end
)

if not exist "%KEY%" (
  echo   还没有私钥。
  echo   请先双击「生成密钥.bat」，再回来运行本文件。
  goto end
)

if exist "%HB%" (
  echo [1/3] 心跳文件已存在，将续期并把 seq 加一
) else (
  echo [1/3] 首次创建 heartbeat.json
)
echo.

echo [2/3] 签名（有效期 !DAYS! 天）
"%YD%" sign "%HB%" --key "%KEY%" --days !DAYS!
if errorlevel 1 (
  echo.
  echo   [错误] 签名失败。
  goto end
)
echo.

echo [3/3] 本地验签
"%YD%" probe "%HB%" --key "%KEY%"
if errorlevel 1 (
  echo.
  echo   [错误] 验签没通过，先别上传。
  goto end
)
echo.

type "%HB%" | clip 2>nul
if errorlevel 1 (
  echo [提示] 请手动打开下面的文件，复制里面的全部内容
) else (
  echo [提示] 内容已复制到剪贴板，粘贴到网页里覆盖旧内容即可
)
echo        %HB%
echo.
echo ------------------------------------------------------------
echo   把它覆盖到 Gitee / 对象存储上的那份文件，续期就完成了
echo   想改间隔天数：双击「设置有效期.bat」
echo ------------------------------------------------------------

:end
echo.
pause
endlocal
