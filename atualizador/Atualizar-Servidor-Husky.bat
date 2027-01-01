@echo off
title Atualizar servidor Husky sync-leve-13
set "ESPERADO=sync-leve-13"
set "BASE=%~dp0"
set "SERVER=%BASE%server"

echo Atualizador do servidor Husky - versao %ESPERADO%
echo Este pacote e completo: nao precisa da pasta husky-app.
echo.

rem --- Conferencia 1: pacote completo junto deste atualizador? ---
if not exist "%SERVER%\wrangler.toml" goto :pacote_incompleto
if not exist "%SERVER%\src\index.js" goto :pacote_incompleto
if not exist "%SERVER%\src\parser.js" goto :pacote_incompleto
if not exist "%SERVER%\src\push.js" goto :pacote_incompleto
if not exist "%SERVER%\src\optical.js" goto :pacote_incompleto
if not exist "%SERVER%\migrations\0020_sync_leve_indices.sql" goto :pacote_incompleto
if not exist "%SERVER%\migrations\0021_proxy_roteador.sql" goto :pacote_incompleto
if not exist "%SERVER%\migrations\0022_proxy_rb_real.sql" goto :pacote_incompleto
if not exist "%SERVER%\package.json" goto :pacote_incompleto
findstr /C:"const SERVER_VERSION = \"%ESPERADO%\"" "%SERVER%\src\index.js" >nul
if errorlevel 1 goto :versao_errada
findstr /C:"name = \"husky-telecom-api\"" "%SERVER%\wrangler.toml" >nul
if errorlevel 1 goto :toml_errado
findstr /C:"database_name = \"husky-telecom\"" "%SERVER%\wrangler.toml" >nul
if errorlevel 1 goto :toml_errado
findstr /C:"REPLACE_WITH_D1_DATABASE_ID" "%SERVER%\wrangler.toml" >nul
if not errorlevel 1 goto :toml_errado
echo Pacote %ESPERADO% conferido.
echo.

rem --- Conferencia 2: acha o Wrangler neste PC ---
set "WRANGLER="
for /f "delims=" %%W in ('where wrangler.cmd 2^>nul') do if not defined WRANGLER set "WRANGLER="%%W""
if not defined WRANGLER if exist "%APPDATA%\npm\wrangler.cmd" set "WRANGLER="%APPDATA%\npm\wrangler.cmd""
if not defined WRANGLER if exist "%SERVER%\node_modules\.bin\wrangler.cmd" set "WRANGLER="%SERVER%\node_modules\.bin\wrangler.cmd""
if defined WRANGLER goto :tem_wrangler
where npx.cmd >nul 2>nul
if errorlevel 1 goto :sem_wrangler
set "WRANGLER=npx.cmd -y wrangler@3"
echo Wrangler nao estava instalado; vou usar pelo npx (baixa na hora).
:tem_wrangler

rem --- Conferencia 3: login Cloudflare ja existente ---
echo Conferindo login da Cloudflare...
call %WRANGLER% whoami >nul 2>nul
if not errorlevel 1 goto :logado
echo Nao achei login. Vou abrir o login da Cloudflare no navegador...
call %WRANGLER% login
call %WRANGLER% whoami >nul 2>nul
if errorlevel 1 goto :sem_login
:logado
echo Login OK.
echo.

cd /d "%SERVER%"
echo 1/3 Aplicando a atualizacao do banco...
echo y| call %WRANGLER% d1 migrations apply husky-telecom --remote
if errorlevel 1 goto :banco_falhou
echo.
echo 2/3 Publicando o servidor %ESPERADO%...
call %WRANGLER% deploy
if errorlevel 1 goto :deploy_falhou
echo.
echo 3/3 Conferindo se o servidor novo entrou no ar...
powershell -NoProfile -Command "$ok=$false; for($i=1;$i -le 6;$i++){ try { $r = Invoke-RestMethod -Uri ('https://husky-telecom-api.huskytelecom.workers.dev/v1/health?ts=' + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -TimeoutSec 20; Write-Host ('Tentativa ' + $i + ': servidor respondeu ' + $r.serverVersion); if ($r.ok -eq $true -and $r.serverVersion -eq '%ESPERADO%') { $ok=$true; break } } catch { Write-Host ('Tentativa ' + $i + ': ' + $_.Exception.Message) }; Start-Sleep -Seconds 5 }; if (-not $ok) { exit 2 }; Write-Host 'Servidor confirmado: %ESPERADO%'"
if errorlevel 1 goto :health_falhou
echo.
echo PRONTO. Servidor %ESPERADO% publicado e confirmado.
echo Agora abre o app e confere: clientes online atualizaram
echo e a ultima sincronizacao ficou recente.
echo Depois: importa husky-proxy.rsc na RB e instala o HuskyApp-4.3.5.apk.
pause
exit /b 0

:pacote_incompleto
echo ERRO: pacote incompleto junto deste atualizador.
echo Baixa o Husky-Atualizar-Servidor.exe de novo e tenta de novo.
echo Nada foi publicado.
pause
exit /b 1

:versao_errada
echo ERRO: a fonte neste pacote NAO e a %ESPERADO%.
echo Baixa o Husky-Atualizar-Servidor.exe de novo e tenta de novo.
echo Nada foi publicado.
pause
exit /b 1

:toml_errado
echo ERRO: o wrangler.toml deste pacote nao e o do servidor Husky.
echo Manda print desta tela. Nada foi publicado.
pause
exit /b 1

:sem_wrangler
echo ERRO: nao achei o Wrangler nem o Node neste PC.
echo Manda print desta tela. Nada foi publicado.
pause
exit /b 1

:sem_login
echo ERRO: o Wrangler nao ficou logado na Cloudflare.
echo Tenta de novo e autoriza no navegador. Nada foi publicado.
pause
exit /b 1

:banco_falhou
echo.
echo A atualizacao do banco falhou. Manda print desta tela.
pause
exit /b 1

:deploy_falhou
echo.
echo Deu erro ao publicar. Manda print desta tela.
pause
exit /b 1

:health_falhou
echo.
echo Publicou, mas o servidor ainda nao respondeu %ESPERADO%.
echo Espera 1 minuto e roda este atualizador de novo. Se repetir, manda print.
pause
exit /b 1
