@echo off
title ZYREX SRC BUILDER
cd /d "%~dp0"
echo Starting ZYREX SRC BUILDER at http://127.0.0.1:8000 ...
start "" http://127.0.0.1:8000
python server.py
pause
