@echo off
cd /d "%~dp0"
set "CYBERSHIELD_MODEL=qwen2.5:0.5b"
python server.py --open
pause
