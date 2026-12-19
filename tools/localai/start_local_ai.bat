@echo off
rem Starts the local model, queues pre-reading of the next targets, and runs the reader, in one go
rem (tools\localai\watch_ai.py). Double-click it, or run it from any folder. Leave both windows open during a
rem decompilation session; close them when done. The model is only reachable from this PC (127.0.0.1).
rem The model window restarts llama-server by itself if it stops, and keeps the reason on screen and in
rem tools\localai\out\llama-server.log / llama-stops.txt.

rem --- change these lines if your setup differs -----------------------------------------------------
set LLAMA=C:\llama.cpp\llama-server.exe
rem a Hugging Face model (user/repo:quant, downloaded once) - any instruct model with tool-free chat works
set MODEL=Qwen/Qwen3-8B-GGUF:Q4_K_M
rem context in tokens: 32768 reads about 80 KB at once; 16384 needs less video memory if the server crashes
set CTX=32768
rem where the model's layers go. -ngl 99 = all on the graphics card (right for a 7-9B model on an 8 GB card).
rem For a mixture-of-experts model larger than the card (e.g. Qwen3.6-35B-A3B on 8 GB): set OFFLOAD=--n-cpu-moe 26 -ctk q8_0 -ctv q8_0
rem (lower the number while it still loads = faster), or leave it empty (set OFFLOAD=) to let llama-server fit it itself.
set OFFLOAD=-ngl 99
rem ---------------------------------------------------------------------------------------------------

cd /d "%~dp0..\.."
if not exist "%LLAMA%" (
    where %LLAMA% >nul 2>nul || (
        echo Cannot find %LLAMA%. Edit the LLAMA= line in tools\localai\start_local_ai.bat to its full path.
        pause & exit /b 1
    )
)
if not exist "tools\localai\out" mkdir "tools\localai\out"
start "local model (llama-server)" cmd /c call "tools\localai\run_llama.bat"
rem pre-read the next targets (tools\next.py) so the next session starts from short digests
py tools\localai\preread.py
py tools\localai\watch_ai.py --url http://127.0.0.1:8080
pause
