# Manual: browser check of the honeypot wizard and dashboard tab. Needs Docker.
$out = "$env:TEMP\oc_ui"
New-Item -ItemType Directory -Force $out | Out-Null
"FROM mcr.microsoft.com/playwright/python:v1.55.0-noble`nRUN pip install playwright==1.55.0 requests" | Set-Content -Encoding ascii "$out\Dockerfile"
docker build -q -t ipar-browser -f "$out\Dockerfile" $out | Out-Null
docker build -q -t ipar-app . | Out-Null
docker rm -f ipar-ui 2>$null | Out-Null
docker network create ipar-ui-net 2>$null | Out-Null
docker run -d --name ipar-ui --network ipar-ui-net -e ADMIN_PASSWORD=browser-long-password-1 ipar-app | Out-Null
Start-Sleep 8
docker run --rm --network ipar-ui-net -v "${PWD}\tests:/t:ro" -v "${out}:/out" -e APP=http://ipar-ui:5000 ipar-browser python /t/browser.py
docker rm -f ipar-ui | Out-Null
docker network rm ipar-ui-net | Out-Null
"UI DONE"
