#!/bin/sh
set -e

OPTIONS=/data/options.json

CAM=$(python3 -c "import json;print(json.load(open('$OPTIONS'))['camera_host'])")
LISTEN=$(python3 -c "import json;print(json.load(open('$OPTIONS'))['listen_port'])")

ADV=$(hostname -i 2>/dev/null | awk '{print $1}')
[ -z "$ADV" ] && ADV="0.0.0.0"

echo "Starte ONVIF-PTZ-Proxy: Kamera $CAM, Listen $LISTEN, XAddr $ADV:$LISTEN"

exec python3 /app/onvif_ptz_proxy.py \
    --cam "$CAM" \
    --port "$LISTEN" \
    --advertise "$ADV:$LISTEN" \
    --listen 0.0.0.0
