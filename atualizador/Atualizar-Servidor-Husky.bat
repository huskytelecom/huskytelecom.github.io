@echo off
title Atualizar servidor Husky sync-leve-26-remoto-rapido
set "ESPERADO=sync-leve-26-remoto-rapido"
set "HOST_ESPERADO=husky-telecom-api.huskytelecom.workers.dev"
set "BASE=%~dp0"
set "SERVER=%BASE%server"
set "LOG=%USERPROFILE%\Desktop\husky-atualizar-log.txt"
if not exist "%USERPROFILE%\Desktop" set "LOG=%USERPROFILE%\husky-atualizar-log.txt"
> "%LOG%" echo HUSKY ATUALIZAR - LOG
>>"%LOG%" echo Versao: %ESPERADO%
>>"%LOG%" echo Data: %DATE% %TIME%
call :log Atualizador do servidor Husky - versao %ESPERADO%
if not exist "%SERVER%\wrangler.toml" goto :pacote_incompleto
if not exist "%SERVER%\src\index.js" goto :pacote_incompleto
if not exist "%SERVER%\src\parser.js" goto :pacote_incompleto
if not exist "%SERVER%\src\push.js" goto :pacote_incompleto
if not exist "%SERVER%\src\optical.js" goto :pacote_incompleto
if not exist "%SERVER%\migrations\0020_sync_leve_indices.sql" goto :pacote_incompleto
if not exist "%SERVER%\migrations\0021_proxy_roteador.sql" goto :pacote_incompleto
if not exist "%SERVER%\migrations\0022_proxy_rb_real.sql" goto :pacote_incompleto
if not exist "%SERVER%\migrations\0023_porta_remoto.sql" goto :pacote_incompleto
if not exist "%SERVER%\migrations\0024_conta_teste_bullet.sql" goto :pacote_incompleto
if not exist "%SERVER%\migrations\0025_auditoria_conta_teste_token.sql" goto :pacote_incompleto
if not exist "%SERVER%\MANIFEST-SHA256.txt" goto :pacote_incompleto
if not exist "%SERVER%\package.json" goto :pacote_incompleto
findstr /C:"const SERVER_VERSION = \"%ESPERADO%\"" "%SERVER%\src\index.js" >nul
if errorlevel 1 goto :versao_errada
findstr /C:"name = \"husky-telecom-api\"" "%SERVER%\wrangler.toml" >nul
if errorlevel 1 goto :toml_errado
findstr /C:"database_name = \"husky-telecom\"" "%SERVER%\wrangler.toml" >nul
if errorlevel 1 goto :toml_errado
findstr /C:"REPLACE_WITH_D1_DATABASE_ID" "%SERVER%\wrangler.toml" >nul
if not errorlevel 1 goto :toml_errado
findstr /C:"main = \"src/index.js\"" "%SERVER%\wrangler.toml" >nul
if errorlevel 1 goto :toml_errado
findstr /C:"migrations_dir = \"migrations\"" "%SERVER%\wrangler.toml" >nul
if errorlevel 1 goto :toml_errado
rem Traversal + SHA-256 + tamanho de cada arquivo do pacote.
rem Caminho do manifesto nao pode sair da pasta server, nem ser
rem absoluto, nem conter .. ; host do health e fixo conferido aqui.
powershell -NoProfile -Command "$base=(Resolve-Path -LiteralPath '%BASE%').Path; $srv=(Resolve-Path -LiteralPath '%SERVER%').Path; if (-not $srv.StartsWith($base,[StringComparison]::OrdinalIgnoreCase)) { Write-Host 'pasta server fora do pacote'; exit 3 }; if ('%HOST_ESPERADO%' -ne 'husky-telecom-api.huskytelecom.workers.dev') { Write-Host 'host inesperado'; exit 3 }; $lines=Get-Content -LiteralPath (Join-Path $srv 'MANIFEST-SHA256.txt'); if ($lines.Count -lt 10) { Write-Host 'manifesto curto demais'; exit 3 }; foreach ($line in $lines) { if (-not $line.Trim()) { continue }; $parts=$line -split '\s+',3; if ($parts.Count -ne 3) { Write-Host ('linha invalida: '+$line); exit 3 }; $sha=$parts[0].ToLower(); $size=[int64]$parts[1]; $rel=$parts[2].Trim(); if ($sha -notmatch '^[a-f0-9]{64}$' -or $size -le 0 -or $size -gt 5242880) { Write-Host ('sha/tamanho invalido: '+$rel); exit 3 }; if ([IO.Path]::IsPathRooted($rel) -or $rel -match '(^|[\\/])\.\.([\\/]|$)') { Write-Host ('caminho proibido: '+$rel); exit 3 }; $full=[IO.Path]::GetFullPath((Join-Path $srv $rel)); if (-not $full.StartsWith($srv,[StringComparison]::OrdinalIgnoreCase)) { Write-Host ('fora do pacote: '+$rel); exit 3 }; if (-not (Test-Path -LiteralPath $full)) { Write-Host ('faltando: '+$rel); exit 3 }; $item=Get-Item -LiteralPath $full; if ($item.Length -ne $size) { Write-Host ('tamanho diferente: '+$rel); exit 3 }; $hash=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLower(); if ($hash -ne $sha) { Write-Host ('sha diferente: '+$rel); exit 3 } }; Write-Host 'Manifesto SHA-256/tamanho conferido.'" >>"%LOG%" 2>&1
if errorlevel 1 goto :manifesto_falhou
call :log Pacote %ESPERADO% conferido (host, sha, tamanho, caminhos).
set "WRANGLER="
for /f "delims=" %%W in ('where wrangler.cmd 2^>nul') do if not defined WRANGLER set "WRANGLER="%%W""
if not defined WRANGLER if exist "%APPDATA%\npm\wrangler.cmd" set "WRANGLER="%APPDATA%\npm\wrangler.cmd""
if not defined WRANGLER if exist "%SERVER%\node_modules\.bin\wrangler.cmd" set "WRANGLER="%SERVER%\node_modules\.bin\wrangler.cmd""
if defined WRANGLER goto :tem_wrangler
where npx.cmd >nul 2>nul
if errorlevel 1 goto :sem_wrangler
set "WRANGLER=npx.cmd -y wrangler@3"
call :log Wrangler nao estava instalado; vou usar pelo npx.
:tem_wrangler
call :log Conferindo login da Cloudflare...
call %WRANGLER% whoami >>"%LOG%" 2>&1
if not errorlevel 1 goto :logado
call :log Nao achei login. Vou abrir o login da Cloudflare no navegador...
call %WRANGLER% login >>"%LOG%" 2>&1
call %WRANGLER% whoami >>"%LOG%" 2>&1
if errorlevel 1 goto :sem_login
:logado
call :log Login OK.
cd /d "%SERVER%"
if errorlevel 1 goto :pacote_incompleto
call :log 1/3 Aplicando a atualizacao do banco...
echo y| call %WRANGLER% d1 migrations apply husky-telecom --remote >>"%LOG%" 2>&1
if errorlevel 1 goto :banco_falhou
call :log 2/3 Publicando o servidor %ESPERADO%...
call %WRANGLER% deploy >>"%LOG%" 2>&1
if errorlevel 1 goto :deploy_falhou
call :log 3/3 Conferindo se o servidor novo entrou no ar...
powershell -NoProfile -Command "$ok=$false; for($i=1;$i -le 6;$i++){ try { $r = Invoke-RestMethod -Uri ('https://%HOST_ESPERADO%/v1/health?ts=' + [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -TimeoutSec 20; Write-Host ('Tentativa ' + $i + ': servidor respondeu ' + $r.serverVersion); if ($r.ok -eq $true -and $r.serverVersion -eq '%ESPERADO%') { $ok=$true; break } } catch { Write-Host ('Tentativa ' + $i + ': ' + $_.Exception.Message) }; Start-Sleep -Seconds 5 }; if (-not $ok) { exit 2 }; Write-Host 'Servidor confirmado: %ESPERADO%'" >>"%LOG%" 2>&1
if errorlevel 1 goto :health_falhou
call :log PRONTO. Servidor %ESPERADO% publicado e confirmado.
call :log Agora testa no app pelo 4G: abrir roteador do cliente, porta 80, logar.
exit /b 0
:pacote_incompleto
call :falha Pacote incompleto junto deste atualizador. Nada foi publicado.
exit /b 1
:versao_errada
call :falha A versao do pacote nao bate com o instalador. Nada foi publicado.
exit /b 1
:toml_errado
call :falha O wrangler.toml deste pacote nao e o do servidor Husky. Nada foi publicado.
exit /b 1
:manifesto_falhou
call :falha Pacote nao bate com o manifesto (arquivo alterado, faltando ou caminho estranho). Nada foi publicado. Veja o log.
exit /b 1
:sem_wrangler
call :falha Nao achei o Wrangler nem o Node neste PC. Nada foi publicado.
exit /b 1
:sem_login
call :falha O Wrangler nao ficou logado na Cloudflare. Nada foi publicado.
exit /b 1
:banco_falhou
call :falha A atualizacao do banco falhou.
exit /b 1
:deploy_falhou
call :falha Deu erro ao publicar o servidor.
exit /b 1
:health_falhou
call :falha Publicou, mas o servidor ainda nao respondeu a versao nova.
exit /b 1
:log
echo %*
>>"%LOG%" echo %*
goto :eof
:falha
echo.
echo ERRO: %*
echo Log salvo em: %LOG%
echo O log foi copiado. Cola pro Bullet no chat.
>>"%LOG%" echo ERRO: %*
clip < "%LOG%"
start "" notepad "%LOG%"
echo ERRO: %* - log copiado e aberto no Bloco de Notas.
goto :eof
