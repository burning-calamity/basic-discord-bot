@echo off
color 02
python -m pip install -U -r requirements_full_bot.txt
tree
color 04
echo.
echo ------------------------------
echo.
color 02
python discord_bot_full.py