@echo off
setlocal
cd /d "%~dp0"

set "PYTHON=python"
if exist ".venv\Scripts\python.exe" set "PYTHON=%~dp0.venv\Scripts\python.exe"
if not exist ".venv\Scripts\python.exe" if exist "venv\Scripts\python.exe" set "PYTHON=%~dp0venv\Scripts\python.exe"

"%PYTHON%" --version >nul 2>&1
if errorlevel 1 (
    echo Python was not found. Install Python or create the project .venv first.
    exit /b 1
)

"%PYTHON%" -c "import fastapi, uvicorn, pandas, sklearn, joblib, prometheus_client" >nul 2>&1
if errorlevel 1 (
    echo Required packages are missing. Run:
    echo   "%PYTHON%" -m pip install -r backend\requirements.txt
    exit /b 1
)

if not exist "models\iforest.joblib" (
    echo Warning: models\iforest.joblib is missing; the analyzer will use rule detection only.
    echo To enable ML, collect verified normal traffic and run:
    echo   "%PYTHON%" -m backend.ml.train_model
)

curl.exe -fsS --max-time 2 http://127.0.0.1:8000/ >nul 2>&1
if not errorlevel 1 goto api_ready

rem No --reload: a reload restart kills requests mid-write. The graceful
rem shutdown timeout lets in-flight requests finish logging their events.
start "NIGRAANI API" "%ComSpec%" /k ""%PYTHON%" -m uvicorn backend.main:app --timeout-graceful-shutdown 10"
set /a ATTEMPT=0

:wait_for_api
curl.exe -fsS --max-time 2 http://127.0.0.1:8000/ >nul 2>&1
if not errorlevel 1 goto api_ready
set /a ATTEMPT+=1
if %ATTEMPT% GEQ 30 goto api_timeout
timeout /t 1 /nobreak >nul
goto wait_for_api

:api_timeout
echo API did not become ready at http://127.0.0.1:8000 within 30 seconds.
exit /b 1

:api_ready
echo API is ready at http://127.0.0.1:8000

curl.exe -fsS --max-time 3 http://127.0.0.1:8000/openapi.json | findstr.exe /c:"/api/incidents/{detection_id}/investigate" >nul
if errorlevel 1 goto api_stale

start "NIGRAANI Analyzer" "%ComSpec%" /k ""%PYTHON%" -m backend.analyzer"

echo Started the analyzer after confirming the API is ready.
echo The analyzer allows only one running instance per database.
echo API docs: http://127.0.0.1:8000/docs
endlocal
exit /b 0

:api_stale
echo The API on port 8000 is running, but it does not expose the Gemini investigation route.
echo Stop the existing API terminal with Ctrl+C, then run run_all.bat again.
echo The current route should appear in http://127.0.0.1:8000/openapi.json as:
echo   /api/incidents/{detection_id}/investigate
endlocal
exit /b 1
