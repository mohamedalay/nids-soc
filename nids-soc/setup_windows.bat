@echo off
REM Installation complète sous Windows 11 (double-clic ou : setup_windows.bat)
cd /d "%~dp0"
where py >nul 2>nul || (echo Python 3.10+ introuvable. Installez-le depuis python.org en cochant "Add to PATH". & pause & exit /b 1)
if not exist .venv ( py -m venv .venv || exit /b 1 )
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt || exit /b 1
if not exist .env ( python scripts\setup_env.py || exit /b 1 )
python scripts\init_db.py || exit /b 1
python scripts\train_models.py || exit /b 1
echo.
echo Installation terminee. Lancez run_windows.bat puis ouvrez http://127.0.0.1:5000
pause
