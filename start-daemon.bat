@echo off
title Signal Quantum-Secure C Crypto Daemon (Port 5005)
cd /d "%~dp0crypto\bin"
echo Starting C Cryptographic Engine Daemon on http://127.0.0.1:5005...
client_daemon.exe 5005
pause

