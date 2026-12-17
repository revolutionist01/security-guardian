@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if not exist "sg-worker.exe" goto failed
if not exist "fixtures\known.txt" goto failed
set "session=.local\demo-%RANDOM%-%RANDOM%"
mkdir "%session%" || goto failed
mkdir "%session%\samples" || goto failed
copy /y "fixtures\known.txt" "%session%\samples\" >nul || goto failed
copy /y "fixtures\review.txt" "%session%\samples\" >nul || goto failed
copy /y "fixtures\pattern.txt" "%session%\samples\" >nul || goto failed
copy /y "fixtures\variant.txt" "%session%\samples\" >nul || goto failed
echo Ordinary text for the offline demo.>"%session%\samples\notes.txt" || goto failed

echo Security Guardian - SHA-256 and YARA-X on five harmless text files
sg-worker.exe "%session%\state" init-demo || goto failed
sg-worker.exe "%session%\state" activate fixtures || goto failed
sg-worker.exe "%session%\state" scan "%session%\samples" > "%session%\scan.json"
if not "%ERRORLEVEL%"=="1" goto failed
sg-worker.exe "%session%\state" status 1 || goto failed
sg-worker.exe "%session%\state" report 1 --html > "%session%\report.html" || goto failed
echo Report saved in %session%\report.html
echo Use the YARA-X hits button to compare pattern.txt with variant.txt.
if /i "%~1"=="--check" exit /b 0
start "" "%session%\report.html"
exit /b 0

:failed
echo Demo failed. Extract the complete archive into a writable local folder.
if /i not "%~1"=="--check" pause
exit /b 1
