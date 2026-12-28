@echo off
chcp 65001 >nul
title Anbo Alert 一键安装工具
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" -InteractiveMenu
echo.
pause
