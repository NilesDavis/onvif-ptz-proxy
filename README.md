# ONVIF PTZ Proxy

A small, dependency-light ONVIF PTZ proxy for **Anjoy/Hikvision-OEM PTZ cameras**
that expose the Hikvision SDK protocol on port 8000 but whose own ONVIF/PTZ
implementation is unreliable.

It presents a standards-compliant ONVIF PTZ endpoint (SOAP/HTTP) and translates
ONVIF commands into the camera's proprietary SDK protocol — **no proprietary
libraries required**.

```
┌─────────────┐   ONVIF    ┌─────────────┐   SDK (port 8000)  ┌──────────┐
│ HA / Frigate│ ◄────────► │   Proxy     │ ◄────────────────► │  Camera  │
└─────────────┘  port 8002 └─────────────┘  44-byte packets   └──────────┘
```

## Why

Many OEM PTZ cameras (Anjoy/CCDCAM `MC800S`, sold under various brand names)
ship a web UI that looks like Hikvision, and they do speak the Hikvision SDK
protocol on TCP 8000 — but their ONVIF implementation is incomplete or flaky.
Home Assistant's core ONVIF integration then fails during setup, or PTZ simply
does nothing.

This proxy gives Home Assistant (or Frigate, or any ONVIF client) the ONVIF
endpoint the camera fails to provide.

## Requirements

- Python 3.9+
- `cryptography` (`pip install cryptography`) — used only for the SDK login
  key exchange
- Network access to the camera on **TCP 8000**

No Hikvision SDK, no shared libraries, no vendor binaries.

## Usage

```bash
pip install cryptography
python3 onvif_ptz_proxy.py --cam 192.168.1.50 --port 8002 --advertise 192.168.1.10:8002
```

| Option | Meaning |
|---|---|
| `--cam` | Camera IP (required) |
| `--listen` | Bind address (default `0.0.0.0`) |
| `--port` | ONVIF listen port (default `8002`) |
| `--advertise` | `host:port` written into the ONVIF `XAddr` (default: `127.0.0.1:<port>`) |
| `--user` / `--password` | SDK credentials (default `admin` / empty) |
| `-v` | Verbose logging |

Health check: `GET http://<host>:8002/healthz` → `ok`

## Home Assistant

1. Start the proxy somewhere the camera is reachable.
2. HA → Settings → Devices & Services → Add Integration → **ONVIF**
3. Turn **auto-discovery off**, enter the proxy's host and port (e.g. `192.168.1.10:8002`).
4. Any username/password works — the proxy does not enforce auth (see Security).

You get a `camera.*` entity plus the `onvif.ptz` service
(`move_mode: ContinuousMove`, `pan: RIGHT`, `speed: 1`, `continuous_duration: 1`).

Video streaming is **not** handled by the proxy — point go2rtc/Generic Camera at
the camera's RTSP stream directly.

## Home Assistant Add-on

This repository is also a Home Assistant add-on repository:

1. Settings → Add-ons → Add-on Store → ⋮ → **Repositories**
2. Add `https://github.com/NilesDavis/onvif-ptz-proxy`
3. Install **ONVIF PTZ Proxy**, set `camera_host` to your camera IP.
4. Point the HA ONVIF integration at the add-on's host and port `8002`.

The add-on runs the same pure-Python proxy — no vendor libraries needed.

## Supported ONVIF operations

**Device:** `GetSystemDateAndTime`, `GetCapabilities`, `GetServices`,
`GetNetworkInterfaces`, `GetDeviceInformation`, `GetScopes`, `GetHostname`

**Media:** `GetProfiles`, `GetVideoSources`, `GetStreamUri`, `GetSnapshotUri`

**PTZ:** `GetNodes`, `GetConfigurations`, `GetConfigurationOptions`,
`ContinuousMove`, `Stop`, `GetStatus`, `GetPresets`, `GotoPreset`, `SetPreset`

## How it works

The proxy speaks the camera's 44-byte SDK packet format on TCP 8000:

- **Login:** 224-byte packet — 48-byte username field + RSA-1024 public key
  (140-byte DER). The session ID is client-chosen.
- **PTZ:** 44-byte packet, `cmd=6`, value field at offset +36.
  **Start = `+N`, Stop = `-(N+1)`** — this is the core of the protocol.
- **Command codes:** Zoom 11/12, Focus 13/14, Iris 15/16, Tilt 21/22, Pan 23/24.
- **Movement distance** is controlled by the *duration* between start and stop.
- **Presets:** separate packet type (`0x00030200`) with constant 39 (`GOTO_PRESET`).

ONVIF `ContinuousMove` velocities are mapped to the matching command code; the
ONVIF `Timeout` becomes the start→stop duration.

## Security notes

- **The proxy does not authenticate ONVIF clients.** Run it on a trusted LAN
  only. Do not expose it to the internet without a reverse proxy doing auth.
- The camera's SDK login in this firmware **does not validate the password** —
  any session ID is accepted. This is a firmware weakness, documented here for
  transparency. Do not rely on it for security.
- Change the camera's web UI password, and consider isolating cameras in a VLAN.

## Compatibility

Tested against an **Anjoy/CCDCAM MC800S_AF** (SigmaStar SSC338Q + Sony IMX415,
8 MP) with firmware `MC800S_AF_V0_DM-RTMP-GB-DH-H5 V3.0.6.5 build 2022-01-19`.

Other Hikvision-OEM PTZ cameras speaking the same SDK packet format
(session login on 8000, `cmd=6` PTZ control) should work. The command codes are
the standard Hikvision PTZ codes.

## License

MIT — see [LICENSE](LICENSE).

This project contains **no** Hikvision proprietary code or libraries.
