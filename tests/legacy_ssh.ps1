# Manual: SSH servers that only speak SHA-1, to check the legacy option.
$out = "$env:TEMP\oc_matrix"
New-Item -ItemType Directory -Force $out | Out-Null
$docker = @'
FROM debian:12
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server
RUN echo root:testpass | chpasswd && mkdir -p /run/sshd /root/.ssh
'@
$docker -replace "`r", "" | Set-Content -Encoding ascii "$out\Dockerfile.legacy"
$run = @'
ssh-keygen -q -t rsa -b 2048 -m PEM -N "" -f /tmp/k && cp /tmp/k /out/legacy_key && cp /tmp/k.pub /root/.ssh/authorized_keys
ssh-keygen -q -t rsa -b 2048 -N "" -f /tmp/hostkey
i=1
for kex in diffie-hellman-group14-sha1 diffie-hellman-group1-sha1 diffie-hellman-group-exchange-sha1; do
  /usr/sbin/sshd -f /dev/null -o Port=220$i -o HostKey=/tmp/hostkey -o PermitRootLogin=yes \
    -o KexAlgorithms=$kex -o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=ssh-rsa -o PidFile=/tmp/s$i.pid
  i=$((i+1))
done
sleep 900
'@
$run -replace "`r", "" | Set-Content -Encoding ascii -NoNewline "$out\legacy.sh"
docker build -q -t ipar-legacy -f "$out\Dockerfile.legacy" $out | Out-Null
docker rm -f ipar-legacy 2>$null | Out-Null
docker network create ipar-legacy-net 2>$null | Out-Null
docker run -d --name ipar-legacy --network ipar-legacy-net -v "${out}:/out" ipar-legacy bash /out/legacy.sh | Out-Null
Start-Sleep 8
docker run --rm --network ipar-legacy-net -v "${PWD}:/app" -v "${out}:/out" -w /app -e PYTHONPATH=/app -e DATABASE_PATH=/tmp/t.db ipar-test sh -c "python -c 'from database import init_db; init_db()' && python tests/legacy_ssh.py ipar-legacy"
docker rm -f ipar-legacy | Out-Null
docker network rm ipar-legacy-net | Out-Null
