@echo off
title Floral Blossom Server
cd /d "%~dp0"
echo Starting Floral Blossom Website...
echo Storefront: http://localhost:3000
echo Admin Login: http://localhost:3000/admin/login
start "" http://localhost:3000
node src/server.js
pause
