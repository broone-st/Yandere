@echo off
chcp 936 >nul
title 病娇 · 生成签名密钥
setlocal

set "YD=%~dp0yd.exe"
set "KEYDIR=%~dp0_keys"
set "KEY=%KEYDIR%\yd.key"

cls
echo ============================================================
echo   病娇 · 生成签名密钥
echo ============================================================
echo.

if not exist "%YD%" (
  echo   [错误] 本文件旁边找不到 yd.exe
  echo          请把 yd.exe 和这个 bat 放在同一个文件夹里。
  echo.
  pause
  exit /b 1
)

if exist "%KEY%" (
  echo   已经有一把私钥了，不会重复生成：
  echo     %KEY%
  echo.
  echo   重复生成会得到一把新钥匙，之前交付出去的东西就再也续不了期。
  echo   如果你确实想换新钥匙，先把 _keys 文件夹改名备份，再运行本文件。
  echo.
  pause
  exit /b 1
)

echo   接下来会生成两个文件：
echo.
echo     私钥   %KEY%        ^<-- 绝对不能给任何人
echo     公钥   %KEY%.pub    ^<-- 可以公开
echo.
echo   按任意键继续；不想生成就直接关掉这个窗口。
pause >nul

echo.
"%YD%" keygen --out "%KEY%"
if errorlevel 1 (
  echo.
  echo   [错误] 生成失败，原因见上面一行。
  echo.
  pause
  exit /b 1
)

echo.
echo ============================================================
echo   现在必须做一件事：备份私钥
echo ============================================================
echo.
echo   马上会弹出一个记事本，里面就是你的私钥（45 个字符）。
echo   请把它抄到至少两个地方：密码管理器 + 纸上 或 离线 U 盘。
echo.
echo   丢了私钥 = 你再也没法给东西续期，
echo   所有交付出去的东西会在 16 天后全部失效，无法挽回。
echo.
echo   不要发给任何人，不要上传到 GitHub，不要放进聊天软件。
echo.
start "" notepad "%KEY%"
echo.
pause
endlocal
