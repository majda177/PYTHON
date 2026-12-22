@echo off
cd /d "%~dp0"
title CarRent - Creer le premier compte Admin
echo Cette action cree un compte Admin prive sur cet ordinateur.
echo Utilise cette commande une seule fois pour le premier compte.
echo.
python AutoRent_tout_en_un.py create-admin
echo.
pause
