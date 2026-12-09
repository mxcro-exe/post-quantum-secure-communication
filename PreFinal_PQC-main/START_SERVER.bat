@echo off
title PQC Secure Communication Platform Server
echo.
echo  ==================================================================
echo     STARTING POST-QUANTUM SECURE COMMUNICATION PLATFORM          
echo  ==================================================================
echo.
echo   [+] Preparing QUANT Server on port 5000...
echo   [!] Note: Devices on your Wi-Fi can connect via your LAN IP.
echo.
cd /d "%~dp0"
set FLASK_ENV=development
set FLASK_DEBUG=false
python run.py
echo.
echo  Server stopped. Press any key to close...
pause
