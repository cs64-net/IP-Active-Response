$ErrorActionPreference = "Continue"
$out = "$env:TEMP\oc_out"
$lf = { param($name, $text) $text -replace "`r", "" | Set-Content -Encoding ascii -NoNewline "$out\$name" }

docker rm -f ipar-smoke ipar-app-e2e ipar-ssh ipar-pot 2>$null | Out-Null
docker network rm ipar-net 2>$null | Out-Null

& $lf "Dockerfile.ssh" @'
FROM debian:12
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server iproute2
RUN echo root:testpass | chpasswd && mkdir /run/sshd && echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config
CMD ["/usr/sbin/sshd", "-D"]
'@
docker build -q -t ipar-ssh-img -f "$out\Dockerfile.ssh" $out | Out-Null
docker build -q -t ipar-app . | Out-Null
"app image build exit $LASTEXITCODE"
docker network create ipar-net | Out-Null
docker run -d --name ipar-ssh --network ipar-net --cap-add NET_ADMIN ipar-ssh-img | Out-Null
docker run -d --name ipar-app-e2e --network ipar-net -e ADMIN_PASSWORD=e2e-long-password-1 ipar-app | Out-Null
Start-Sleep 8

docker run --rm --network ipar-net -v "${PWD}:/app" -v "${out}:/out" -w /app -e APP=http://ipar-app-e2e:5000 -e SSH_HOST=ipar-ssh ipar-test python tests/e2e.py setup

& $lf "pot.sh" @'
mkdir /b && tar -xzf /out/e2e-bundle.tar.gz -C /b && cp /out/e2e.conf /b/opencanary.conf && cd /b
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/systemctl; chmod +x /usr/local/bin/systemctl
mkdir /busy && tar -xzf python/x86_64.tar.gz -C /busy && (/busy/python/bin/python3 -c "import socket,time; s=socket.socket(); s.bind((chr(48)+chr(46)+chr(48)+chr(46)+chr(48)+chr(46)+chr(48),22)); s.listen(); time.sleep(900)" &) && sleep 2
bash install.sh --yes --config opencanary.conf > /tmp/install.log 2>&1; echo "install rc=$?"
grep -E "ERROR|WARN" /tmp/install.log
(cd / && /opt/opencanary/venv/bin/python /opt/opencanary/venv/bin/twistd --nodaemon --pidfile= --python /opt/opencanary/venv/bin/opencanary.tac > /tmp/run.log 2>&1 &)
sleep 20; DOWN=""
for p in 80 443 21 23 3389 5900 3306 1433 6379 8080 9418; do
  (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null || DOWN="$DOWN $p"
done
echo "tcp ports not listening:${DOWN:- none}"
sleep 600
'@
docker run -d --name ipar-pot --network ipar-net -v "${out}:/out" oc-target:24.04 bash /out/pot.sh | Out-Null
Start-Sleep 90
docker logs ipar-pot
# Attacker: a fourth container touching the honeypot's HTTP service
docker run --rm --network ipar-net ipar-test python -c "import urllib.request as u; print('attack status', u.urlopen('http://ipar-pot/index.html', timeout=10).status)"
docker run --rm --network ipar-net -v "${PWD}:/app" -v "${out}:/out" -w /app -e APP=http://ipar-app-e2e:5000 ipar-test python tests/e2e.py verify
"--- blackhole routes on SSH target"
docker exec ipar-ssh ip route show type blackhole
"--- app errors"
docker logs ipar-app-e2e 2>&1 | Select-String -Pattern " - ERROR - |Traceback" | Select-Object -First 10
