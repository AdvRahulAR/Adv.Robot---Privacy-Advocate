#!/bin/bash
set -e
# System packages: JRE for jadx/apktool, binutils/yara/file for binary triage
apt-get update -qq
apt-get install -y -qq default-jre-headless unzip binutils file yara jq

# Python tooling in an isolated venv: androguard (APK), pefile (.exe), mitmproxy (traffic capture)
python3 -m venv /opt/re-venv
/opt/re-venv/bin/pip install -q androguard pefile mitmproxy
for t in mitmdump mitmproxy androaudit androguard; do
  [ -x /opt/re-venv/bin/$t ] && ln -sf /opt/re-venv/bin/$t /usr/local/bin/$t
done

# jadx (APK/dex decompiler) and apktool (resources/manifest decoder), pinned versions
JADX=1.5.1; APKTOOL=2.10.0
mkdir -p /opt/jadx
curl -fsSL -o /tmp/jadx.zip https://github.com/skylot/jadx/releases/download/v$JADX/jadx-$JADX.zip
unzip -q -o /tmp/jadx.zip -d /opt/jadx && rm /tmp/jadx.zip
ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx
curl -fsSL -o /opt/apktool.jar https://github.com/iBotPeaches/Apktool/releases/download/v$APKTOOL/apktool_$APKTOOL.jar
printf '#!/bin/sh\nexec java -jar /opt/apktool.jar "$@"\n' > /usr/local/bin/apktool
chmod +x /usr/local/bin/apktool
