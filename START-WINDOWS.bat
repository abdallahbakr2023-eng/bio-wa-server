@echo off
chcp 65001 >nul
title Bio WhatsApp Server (v12.9)
cd /d "%~dp0"
if not exist node_modules (
  echo جاري تثبيت مكتبات واتساب لأول مرة...
  call npm install --omit=dev
)
if "%SUPABASE_URL%"=="" set SUPABASE_URL=https://wacsvktvjjhrkskfpatp.supabase.co
echo.
echo تشغيل سيرفر واتساب المجاني على المنفذ 7860...
echo افتح المنصة واكتب رابط السيرفر أو افتح http://127.0.0.1:7860
node server.js
pause
