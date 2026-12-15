@echo off
chcp 936 >nul
title 病娇 · 解密文件
setlocal

if "%~1"=="" (
  echo.
  echo   用法：用鼠标把 .yd 文件，拖到本文件的图标上松手。
  echo.
  pause
  exit /b 1
)

set "YD=%~dp0yd.exe"
if not exist "%YD%" (
  echo.
  echo   错误：本文件旁边找不到 yd.exe。
  echo.
  pause
  exit /b 1
)

rem 去掉结尾的 .yd 得到输出文件名
set "OUT=%~dp1%~n1"

rem 同名文件已存在时加 .out 后缀，避免覆盖已有内容
if exist "%OUT%" set "OUT=%OUT%.out"

echo.
echo   正在解密：%~nx1
echo   输出到：%OUT%
echo.
"%YD%" open "%~1" "%OUT%"
if errorlevel 1 (
  echo.
  echo   解密失败。常见原因：
  echo     - 口令输错了（口令区分大小写）
  echo     - 文件被改动过
  echo     - 这个文件绑定过心跳，而心跳已经失效
  echo.
  pause
  exit /b 1
)
echo.
echo   已解出：%OUT%
echo.
pause
endlocal
