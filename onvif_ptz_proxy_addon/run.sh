#!/bin/sh
set -e

OPTIONS=/data/options.json

CAM=$(python3 -c "import json;print(json.load(open('$OPTIONS'))['camera_host'])")
CAM_USER=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('camera_user', 'admin'))")
CAM_PASS=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('camera_password', ''))")
LISTEN=$(python3 -c "import json;print(json.load(open('$OPTIONS'))['listen_port'])")
MIN=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('min_interval', 1.0))")
HB=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('heartbeat', 0.0))")
TIMEOUT=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('timeout', 6.0))")
SPATH=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('stream_path', '/Streaming/Channels/101'))")
LEVEL=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('log_level', 'info'))")
RETRY=$(python3 -c "import json;print(str(json.load(open('$OPTIONS')).get('retry', True)).lower())")
L2=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('login2_packet', ''))")
IDLE=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('idle_logout', 60))")

ADV_OPT=$(python3 -c "import json;print(json.load(open('$OPTIONS')).get('advertise_host', ''))")
ADV="$ADV_OPT"
if [ -z "$ADV" ]; then
    ADV=$(hostname -i 2>/dev/null | awk '{print $1}')
    [ -z "$ADV" ] && ADV="0.0.0.0"
fi

echo "Starte ONVIF-PTZ-Proxy: Kamera $CAM, Listen $LISTEN, min_interval=${MIN}s, heartbeat=${HB}s, timeout=${TIMEOUT}s"

exec python3 /app/onvif_ptz_proxy.py \
    --cam "$CAM" \
    --cam-user "$CAM_USER" \
    --cam-password "$CAM_PASS" \
    --port "$LISTEN" \
    --advertise "$ADV:$LISTEN" \
    --listen 0.0.0.0 \
    --min-interval "$MIN" \
    --heartbeat "$HB" \
    --idle-logout "$IDLE" \
    --login2-file /data/login2.hex \
    --login2-packet "$L2" \
    --timeout "$TIMEOUT" \
    --stream-path "$SPATH" \
    --log-level "$LEVEL" \
    --retry "$RETRY"
