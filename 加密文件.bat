@echo off
chcp 936 >nul
title 病娇 · 加密文件
setlocal

if "%~1"=="" (
  echo.
  echo   用法：用鼠标把要加密的文件，拖到本文件的图标上松手。
  echo.
  pause
  exit /b 1
)

set "YD=%~dp0yd.exe"
if not exist "%YD%" (
  echo.
  echo   错误：本文件旁边找不到 yd.exe。
  echo   请把 yd.exe 和这个 bat 放在同一个文件夹里。
  echo.
  pause
  exit /b 1
)

echo.
echo   正在加密：%~nx1
echo   接下来要输入两次口令。输入时屏幕上不会显示字符，
echo   这是正常的，输完按回车即可。
echo.
"%YD%" pack "%~1" "%~1.yd"
if errorlevel 1 (
  echo.
  echo   加密失败，原因见上面一行。
  echo.
  pause
  exit /b 1
)
echo.
echo   加密完成，生成：%~nx1.yd
echo.
echo   ★ 原文件还在。确认新文件能用之后，请手动删除原文件，
echo     否则加密就没有意义了。
echo.
pause
endlocal
