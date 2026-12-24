# Manual offline install test across distros, under real systemd where possible.
# Usage: powershell -File tests\matrix.ps1        (needs Docker; builds the bundle first)
param([switch]$SkipBuild)
$ErrorActionPreference = "Continue"
$out = "$env:TEMP\oc_matrix"
New-Item -ItemType Directory -Force $out | Out-Null

function Write-Unix($name, $text) { $text -replace "`r", "" | Set-Content -Encoding ascii -NoNewline "$out\$name" }

if (-not $SkipBuild) {
    docker run --rm -v "${PWD}:/src:ro" -v "${out}:/out" -w /work python:3.12-slim bash -c "cp -r /src/scripts /src/opencanary . && python scripts/build_offline_bundle.py --output /out/bundle.tar.gz > /out/build.log 2>&1"
    "bundle build exit $LASTEXITCODE"
    Get-Content "$out\build.log" -Tail 4
}

Write-Unix "check.sh" @'
mkdir -p /tmp/oc && tar -xzf /out/bundle.tar.gz -C /tmp/oc
cat > /tmp/oc/opencanary.conf <<EOF
{"device.node_id":"t","http.enabled":true,"http.port":8080,"ssh.enabled":true,"ssh.port":2222,
 "ftp.enabled":true,"ftp.port":2121,"snmp.enabled":true,"snmp.port":1161,"redis.enabled":true,"redis.port":6379,
 "logger":{"class":"PyLogger","kwargs":{"handlers":{"file":{"class":"logging.FileHandler","filename":"/tmp/oc.log"}}}}}
EOF
command -v python3 >/dev/null && echo "host python3: present" || echo "host python3: none"
bash /tmp/oc/install.sh --yes > /tmp/install.log 2>&1; echo "install rc=$?"
grep -E "^\[(ERROR|WARN)\]|System:" /tmp/install.log
if [ ! -d /run/systemd/system ]; then
  (cd / && /opt/opencanary/venv/bin/python /opt/opencanary/venv/bin/twistd --nodaemon --pidfile= --python /opt/opencanary/venv/bin/opencanary.tac > /tmp/run.log 2>&1 &)
fi
sleep 6
P=/opt/opencanary/venv/bin/python
$P -c "
import socket, urllib.request
print('http', urllib.request.urlopen('http://127.0.0.1:8080/index.html', timeout=5).status)
for name, port in (('ssh',2222),('ftp',2121)):
    s = socket.create_connection(('127.0.0.1', port), timeout=5); print(name, s.recv(20)[:12]); s.close()
s = socket.create_connection(('127.0.0.1', 6379), timeout=5); s.sendall(b'PING\r\n'); print('redis', s.recv(20)[:12])
" 2>&1
grep -c . /tmp/oc.log
grep -i -E "snmp" /tmp/oc.log | head -n 2 | cut -c1-160
grep -i -E "Traceback|No module" /tmp/oc.log /tmp/run.log 2>/dev/null | head -n 3
if [ -d /run/systemd/system ]; then
  echo "service: $(systemctl is-active opencanary) / $(systemctl is-enabled opencanary)"
  systemctl restart opencanary; sleep 4; echo "after restart: $(systemctl is-active opencanary)"
  bash /tmp/oc/install.sh --yes > /tmp/again.log 2>&1; echo "reinstall rc=$?"
fi
'@

$apt = "RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv"
$targets = [ordered]@{
    "ubuntu2204" = @("ubuntu:22.04", $apt)
    "ubuntu2404" = @("ubuntu:24.04", $apt)
    "ubuntu2604" = @("ubuntu:26.04", $apt)
    "debian12"   = @("debian:12", $apt)
    "debian13"   = @("debian:13", $apt)
    "rocky8"     = @("rockylinux/rockylinux:8", "RUN dnf install -y systemd")
    "rocky9"     = @("rockylinux/rockylinux:9", "RUN dnf install -y systemd")
    "stream9"    = @("quay.io/centos/centos:stream9", "RUN dnf install -y systemd")
    "stream10"   = @("quay.io/centos/centos:stream10", "RUN dnf install -y systemd")
    "centos7"    = @("centos:7", "")   # systemd 219 cannot run in a cgroup v2 container
}
foreach ($name in $targets.Keys) {
    $image, $setup = $targets[$name]
    "=== $name ($image)"
    Write-Unix "Dockerfile.$name" "FROM $image`n$setup`n"
    docker build -q -t "oc-m-$name" -f "$out\Dockerfile.$name" $out | Out-Null
    if ($LASTEXITCODE) { "image build failed"; continue }
    docker rm -f oc-m 2>$null | Out-Null
    if ($setup) {
        docker run -d --name oc-m --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw --network none -v "${out}:/out" "oc-m-$name" /usr/lib/systemd/systemd | Out-Null
        Start-Sleep 6
    } else {
        docker run -d --name oc-m --network none -v "${out}:/out" "oc-m-$name" sleep 900 | Out-Null
    }
    docker exec oc-m bash /out/check.sh
}
docker rm -f oc-m 2>$null | Out-Null
"MATRIX DONE"
