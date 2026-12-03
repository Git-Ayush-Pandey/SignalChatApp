@echo off
title Signal Untrusted Relay Server (Port 3001)
cd /d "%~dp0server"
echo Starting Signal Relay Server on http://localhost:3001...
node dist/server.js
pause

