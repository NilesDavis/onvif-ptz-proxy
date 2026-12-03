#!/usr/bin/env python3
"""
ONVIF-PTZ-Proxy fuer die Anjoy/Hikvision-OEM-Kamera (MC800S_AF).

Der Proxy gibt sich als ONVIF-PTZ-Geraet aus und uebersetzt die
ONVIF-Kommandos in das proprietäre SDK-Protokoll auf Port 8000.

Unterstuetzt:
  ContinuousMove, Stop, GotoPreset, GetPresets, GetStatus,
  GetConfigurationOptions, GetConfigurations, GetNodes,
  GetCapabilities, GetServices, GetSystemDateAndTime,
  GetProfiles, GetStreamUri, GetVideoSources, GetSnapshotUri

Nur Standardbibliothek. Start:
  python3 onvif_ptz_proxy.py --cam <KAMERA-IP> --listen 0.0.0.0 --port 8002
"""

import argparse
import json
import logging
import os
import re
import socket
import struct
import sys
import threading
import time
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = logging.getLogger("onvif-ptz-proxy")

# ---------------------------------------------------------------------------
# SDK-Client (proprietaeres Protokoll, Port 8000)
# ---------------------------------------------------------------------------

MAGIC = 0x5A000000
CMD_PTZ = 6
CMD_PRESET = 0x00030200

# ONVIF -> SDK Befehlscodes
PAN_LEFT, PAN_RIGHT = 23, 24
TILT_UP, TILT_DOWN = 21, 22
ZOOM_IN, ZOOM_OUT = 11, 12
FOCUS_NEAR, FOCUS_FAR = 13, 14
IRIS_OPEN, IRIS_CLOSE = 15, 16


class SdkClient:
    """Verbindung zur Kamera auf Port 8000 - eine Verbindung pro Paket.

    Der App-Mitschnitt zeigt das Muster: Login 1, Login 2 und jeder
    PTZ-Befehl laufen jeweils ueber eine frische TCP-Verbindung, die danach
    sofort geschlossen wird. Die Session-ID verbindet sie logisch. Eine
    Dauerverbindung belegt dagegen die wenigen Verbindungs-Slots der
    OEM-Firmware und blockiert den Proxy selbst.
    """

    def __init__(self, host, port=8000, session=None, min_interval=1.0, heartbeat=0.0,
                 timeout=6.0, retry=True, login2_file=None, login2_packet=None,
                 idle_logout=60.0):
        self.host = host
        self.port = port
        self.session = session or int.from_bytes(os.urandom(4), "big") | 0x01000000
        # Sequenznummern muessen monoton steigen: die Kamera verwirft
        # Pakete mit kleinerer Nummer stillschweigend (Antwort Status 1,
        # Befehl wird nicht ausgefuehrt). Daher zeitbasiert initialisieren.
        # Die App nutzt 0xFADE als High-Word und Millisekunden im Low-Word
        # (0xFADE6182, 0xFADE6189, ...). Andere High-Words verwirft die
        # Kamera stillschweigend - Antwort Status 1, Befehl ohne Wirkung.
        self.seq = 0xFADE0000 | (int(time.time() * 1000) & 0xFFFF)
        self._lock = threading.Lock()
        self._sock = None
        self._buffer = b""
        self._timeout = timeout
        self._retry_enabled = retry
        self._min_interval = min_interval
        self._last_send = time.monotonic()
        self._busy = 0
        self._cmd_count = 0
        self._refresh_after = 4
        self._heartbeat = heartbeat
        self._idle_logout = idle_logout
        self._logged_in = False
        self._login2 = self._load_login2(login2_file, login2_packet)
        # Die Session aus dem Login-2-Paket uebernehmen: die Kamera bindet die
        # Passwort-Antwort an die Session-ID, mit der sie erzeugt wurde.
        if self._login2 is not None:
            self.session = struct.unpack(">I", self._login2[24:28])[0]
        self._hb_stop = threading.Event()
        self._hb_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self._hb_thread.start()
        self._idle_thread = threading.Thread(target=self._idle_loop, daemon=True)
        self._idle_thread.start()

    # -- Login-2-Paket ---------------------------------------------------
    @staticmethod
    def _load_login2(path, packet_hex=None):
        """Laedt das Login-2-Paket (84 Byte).

        Bevorzugt aus der Add-on-Option (Hex-String), sonst aus einer lokalen
        Datei. Das Paket enthaelt das verschluesselte Passwort und gehoert
        deshalb nicht ins Repository.
        """
        data = None
        if packet_hex:
            try:
                data = bytes.fromhex(packet_hex.strip())
            except ValueError:
                LOG.warning("login2_packet ist kein gueltiges Hex")
                data = None
        if data is None and path and os.path.exists(path):
            try:
                data = bytes.fromhex(open(path).read().strip())
            except (OSError, ValueError) as exc:
                LOG.warning("Login-2-Datei nicht lesbar (%s): %s", path, exc)
                data = None
        elif data is None and path:
            LOG.debug("Login-2-Datei nicht vorhanden: %s", path)
        if data is None:
            return None
        if len(data) != 84:
            LOG.warning("Login-2-Paket hat %d Bytes, erwartet 84", len(data))
            return None
        LOG.info("Login-2-Paket geladen (%d Bytes)", len(data))
        return data

    # -- Heartbeat -------------------------------------------------------
    def _keepalive_packet(self, typ=0x00011000):
        """Keepalive-Paket der App (32/36 Byte, Typ 0x0011611d/0x00110150/0x00011000)."""
        body = struct.pack(">I", self.session) + struct.pack(">I", 0x00010001) + b"\x00" * 8
        return (struct.pack(">II", 8 + 4 + 4 + len(body), MAGIC)
                + struct.pack(">I", self._next_seq())
                + struct.pack(">I", typ) + body)

    def _config_packet(self):
        """Config-Abfrage der App (36 Byte, Magic 0x5a000002)."""
        body = struct.pack(">IIIII", self.session, 0x00010001, 0, 1, 1)
        return (struct.pack(">II", 36, 0x5A000002)
                + struct.pack(">I", self._next_seq())
                + struct.pack(">I", 0x00020232) + body)

    def _status_packet(self, typ=0x00020C04):
        """Statusabfrage der App (48 Byte)."""
        body = struct.pack(">IIIIIIII", self.session, 0x00010001, 0, 0,
                           0x00000010, 1, 0, 0)
        return (struct.pack(">II", 48, MAGIC)
                + struct.pack(">I", self._next_seq())
                + struct.pack(">I", typ) + body)

    def _logout_packet(self):
        """Logout-Paket der App (32 Byte, Typ 0x00010100).

        Die Kamera erlaubt nur eine Steuer-Session. Ohne dieses Paket bleibt
        die Session belegt und die App kann sich nicht mehr verbinden.
        """
        body = struct.pack(">I", self.session) + struct.pack(">I", 0x00010001) + b"\x00" * 8
        return (struct.pack(">II", 32, MAGIC)
                + struct.pack(">I", self._next_seq())
                + struct.pack(">I", 0x00010100) + body)

    def logout(self):
        """Gibt die Session bei der Kamera frei."""
        if not self._logged_in:
            return True
        try:
            self._one_shot(self._logout_packet(), timeout=5.0)
        except Exception:  # noqa: BLE001
            pass
        self._logged_in = False
        LOG.info("Session freigegeben (Logout)")
        return True

    def _heartbeat_loop(self):
        """Optionaler Keepalive auf eigener Verbindung (0 = aus, Default).

        Die App haelt keine Dauerverbindung; Keepalives laufen dort ebenfalls
        als Einzelpakete. Default ist aus, weil jede Verbindung einen der
        wenigen Slots belegt.
        """
        if self._heartbeat <= 0:
            return
        while not self._hb_stop.is_set():
            if self._hb_stop.wait(self._heartbeat):
                break
            if self._busy:
                continue
            try:
                LOG.debug("Keepalive")
                self._one_shot(self._keepalive_packet(), timeout=4.0)
            except Exception as exc:  # noqa: BLE001
                LOG.debug("Keepalive fehlgeschlagen: %s", exc)

    def stop_heartbeat(self):
        self._hb_stop.set()

    def _idle_loop(self):
        """Gibt die Session frei, wenn laenger kein Befehl kam.

        Die Kamera erlaubt nur eine Steuer-Session. Bleibt unsere offen,
        kann die App sich nicht verbinden - deshalb nach `idle_logout`
        Sekunden Inaktivitaet ein Logout senden.
        """
        if self._idle_logout <= 0:
            return
        while not self._hb_stop.is_set():
            if self._hb_stop.wait(5.0):
                break
            with self._lock:
                if not self._logged_in or self._busy:
                    continue
                idle = time.monotonic() - self._last_send
                if idle < self._idle_logout:
                    continue
                try:
                    self._one_shot(self._logout_packet(), timeout=5.0)
                    LOG.info("Session nach %.0fs Inaktivitaet freigegeben", idle)
                except Exception as exc:  # noqa: BLE001
                    LOG.debug("Logout fehlgeschlagen: %s", exc)
                self._logged_in = False

    # -- Verbindung ------------------------------------------------------
    def _connect(self, timeout=None):
        timeout = self._timeout if timeout is None else timeout
        if self._sock is not None:
            return True
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=timeout)
            self._sock.settimeout(timeout)
            self._buffer = b""
            return True
        except OSError as exc:
            LOG.warning("Verbindung zu %s:%s fehlgeschlagen: %s", self.host, self.port, exc)
            self._sock = None
            return False

    def _close(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
            self._buffer = b""

    @staticmethod
    def _recv_packet_sock(sock, timeout):
        """Liest ein vollstaendiges SDK-Paket (4-Byte-Laenge + Rest) von sock."""
        sock.settimeout(timeout)
        buf = b""
        while len(buf) < 4:
            chunk = sock.recv(4096)
            if not chunk:
                return buf
            buf += chunk
        length = struct.unpack(">I", buf[:4])[0]
        if length < 4 or length > 65536:
            return buf
        while len(buf) < length:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf

    def _one_shot(self, payload, timeout=None, expect_reply=True, hold=0.04):
        """Sendet ein Paket auf einer frischen Verbindung und schliesst sie sofort.

        `hold` ist entscheidend: Die Kamera antwortet erst, wenn der Client
        kurz wartet - ohne diese 40 ms laufen Keepalives und Befehle in
        Timeouts (im App-Mitschnitt liegen Senden und Antwort 40 ms auseinander).
        """
        timeout = self._timeout if timeout is None else timeout
        sock = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=timeout)
            sock.sendall(payload)
            time.sleep(hold)
            LOG.debug("SEND %d B: %s", len(payload), payload.hex())
            if not expect_reply:
                return b""
            reply = self._recv_packet_sock(sock, timeout)
            LOG.debug("RECV %d B: %s", len(reply or b""), (reply or b"")[:24].hex())
            return reply
        except (OSError, socket.timeout) as exc:
            LOG.debug("One-Shot fehlgeschlagen: %s", exc)
            return None
        finally:
            if sock is not None:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                    struct.pack("ii", 1, 0))
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass

    def _recv_exact(self, n, timeout):
        buf = self._buffer
        while len(buf) < n:
            chunk = self._sock.recv(max(4096, n - len(buf)))
            if not chunk:
                self._close()
                return buf
            buf += chunk
        self._buffer = buf[n:]
        return buf[:n]

    def _recv_packet(self, timeout):
        """Liest ein vollstaendiges SDK-Paket (4-Byte-Laenge + Rest)."""
        head = self._recv_exact(16, timeout)
        if len(head) < 16:
            return head or b""
        length = struct.unpack(">I", head[:4])[0]
        if length < 16 or length > 65536:
            return head
        rest = self._recv_exact(length - 16, timeout)
        return head + rest

    def _send_raw(self, payload, expect_reply=True, timeout=None):
        """Kompatibilitaet: laeuft ebenfalls als One-Shot."""
        return self._one_shot(payload, timeout, expect_reply)

    def _send(self, payload, expect_reply=True, timeout=None, _retry=True):
        with self._lock:
            # Rate-Limiting: Mindestabstand zwischen Befehlen
            delta = time.monotonic() - self._last_send
            if delta < self._min_interval:
                time.sleep(self._min_interval - delta)
            self._busy += 1
            try:
                if not self._logged_in:
                    if not self._login_unlocked():
                        return None
                reply = self._one_shot(payload, timeout, expect_reply)
                if reply is None and _retry and self._retry_enabled:
                    LOG.info("Versuche erneuten Login ...")
                    if self._login_unlocked():
                        reply = self._one_shot(payload, timeout, expect_reply)
                self._last_send = time.monotonic()
                return reply
            finally:
                self._busy -= 1

    def _next_seq(self):
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        return self.seq

    # -- Login ------------------------------------------------------------
    def login(self):
        with self._lock:
            return self._login_unlocked(with_init=True)

    def _login_unlocked(self, with_init=False):
        """Login 1 (RSA-Key) und Login 2 (Passwort), je auf eigener Verbindung.

        Die Kamera quittiert schon Login 1 mit ihrer Seriennummer, die Session
        ist danach aber nicht authentifiziert: PTZ-Befehle werden mit Status 1
        bestaetigt und trotzdem nicht ausgefuehrt. Erst Login 2 schliesst die
        Authentifizierung ab.

        `with_init` sendet zusaetzlich die Initialisierungssequenz der App
        (Keepalives, Config, Status). Die braucht die Kamera nur beim
        Verbindungsaufbau - bei einem Re-Login wuerde sie jeden Befehl um
        Sekunden verzoegern.
        """
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization

        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        pub = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.PKCS1
        )
        user = b"admin" + b"\x00" * 43
        body = struct.pack(">III", 0x00010000, 0x05013D4B, 0x00000001)
        body += struct.pack(">III", self.session, 0x00000000, 0x0000EF00)
        body += user + pub
        pkt = struct.pack(">II", 8 + 4 + len(body), MAGIC)
        pkt += struct.pack(">I", 0x00000000) + body

        reply = None
        for attempt in range(1, 4):
            reply = self._one_shot(pkt)
            if reply and b"MC800S" in reply:
                break
            LOG.debug("Login 1 Versuch %d ohne Antwort, neuer Versuch", attempt)
            time.sleep(0.5)
        if not (reply and b"MC800S" in reply):
            LOG.error("Login 1 fehlgeschlagen: %s", reply.hex() if reply else "keine Antwort")
            return False

        if self._login2 is not None:
            l2 = bytearray(self._login2)
            l2[24:28] = struct.pack(">I", self.session)
            r2 = None
            for attempt in range(1, 4):
                r2 = self._one_shot(bytes(l2))
                if r2:
                    break
                LOG.debug("Login 2 Versuch %d ohne Antwort, neuer Versuch", attempt)
                time.sleep(0.5)
            if not r2:
                LOG.error("Login 2 fehlgeschlagen (keine Antwort)")
                return False
            LOG.info("Login 2 ok")
        else:
            LOG.warning("Kein Login-2-Paket konfiguriert - Session bleibt unvollstaendig")

        LOG.info("Login ok, Session 0x%08x", self.session)
        self._logged_in = True

        if with_init:
            # Nur ein Keepalive wie im funktionierenden Direkttest. Die
            # vollstaendige App-Sequenz (drei Keepalives, Config, zwei
            # Statusabfragen) laesst die Kamera anschliessend keine
            # PTZ-Befehle mehr ausfuehren - trotz Status 1.
            try:
                self._one_shot(self._keepalive_packet(0x0011611D), timeout=4.0)
            except Exception as exc:  # noqa: BLE001
                LOG.debug("Initialisierung unvollstaendig: %s", exc)

        return True

    # -- PTZ --------------------------------------------------------------
    def ptz_packet(self, value, cmd=CMD_PTZ):
        body = struct.pack(
            ">IIIIIII", self.session, 0x00010001, 0, 0, 1, value & 0xFFFFFFFF, cmd
        )
        # Header = total(4) + magic(4) + seq(4) + typ(4) = 16 Byte
        pkt = struct.pack(">II", 16 + len(body), MAGIC)
        pkt += struct.pack(">I", self._next_seq())
        pkt += struct.pack(">I", 0x00030203) + body
        return pkt

    def ptz_start(self, command):
        return self._send(self.ptz_packet(command))

    def ptz_stop(self, command):
        """Stop-Code ist immer -(command+1).

        Zwei Gruende, warum hier _one_shot statt _send verwendet wird:
        1. Die Kamera quittiert Stop NICHT (kein Warten auf Antwort).
        2. _send haelt das Lock - der Stop-Thread wuerde auf den noch
           laufenden Startbefehl warten und erst nach dessen Timeout
           (6 s) zum Zug kommen. Die Kamera faehrt dann viel zu weit.
        """
        # Trotzdem kurz auf eine Antwort warten (300 ms) und die Verbindung
        # regulaer schliessen: ein sofortiges RST direkt nach dem Senden
        # scheint die Kamera dazu zu bringen, die Session zu verwerfen.
        return self._one_shot(self.ptz_packet(-(command + 1)),
                              expect_reply=True, timeout=0.3)

    def ptz_move(self, command, duration):
        """Start, warten, Stop - Dauer ab dem Sendebefehl gemessen.

        ptz_start blockiert bis zur Antwort der Kamera (knapp ueber 1 s).
        Wird danach noch die volle Dauer gewartet, faehrt die Kamera
        deutlich weiter als angefordert.
        """
        t0 = time.monotonic()
        self.ptz_start(command)
        remaining = duration - (time.monotonic() - t0)
        if remaining > 0:
            time.sleep(remaining)
        self.ptz_stop(command)

    def preset_packet(self, number, preset_cmd=39):
        """Preset-Paket: preset_cmd 39 = GOTO, 8 = SET, 9 = CLEAR."""
        body = struct.pack(
            ">IIIIIII", self.session, 0x00010001, 0, 0, 1, preset_cmd, number
        )
        pkt = struct.pack(">II", 16 + len(body), MAGIC)
        pkt += struct.pack(">I", self._next_seq())
        pkt += struct.pack(">I", CMD_PRESET) + body
        return pkt

    def goto_preset(self, number):
        return self._send(self.preset_packet(number, 39))

    def set_preset(self, number):
        return self._send(self.preset_packet(number, 8))

    def clear_preset(self, number):
        return self._send(self.preset_packet(number, 9))

    def close(self):
        with self._lock:
            self._close()


# ---------------------------------------------------------------------------
# ONVIF-SOAP-Server
# ---------------------------------------------------------------------------

NS_DEV = "http://www.onvif.org/ver10/device/wsdl"
NS_PTZ = "http://www.onvif.org/ver20/ptz/wsdl"
NS_MEDIA = "http://www.onvif.org/ver10/media/wsdl"
NS_TT = "http://www.onvif.org/ver10/schema"

PROFILE_TOKEN = "Profile_1"
PTZ_TOKEN = "ptz0"
STREAM_URI = "rtsp://{host}:554{path}"
STREAM_PATH = "/Streaming/Channels/101"

ENVELOPE = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:tds="{dev}" xmlns:tptz="{ptz}" xmlns:trt="{media}" xmlns:tt="{tt}">'
    "<s:Body>{body}</s:Body></s:Envelope>"
)

PRESETS = [
    {"token": str(i), "name": "Preset %d" % i, "pan": 0.0, "tilt": 0.0, "zoom": 0.0}
    for i in range(1, 257)
]


def envelope(body):
    return ENVELOPE.format(dev=NS_DEV, ptz=NS_PTZ, media=NS_MEDIA, tt=NS_TT, body=body)


def tag(xml, name):
    """Grober Tag-Extraktor (ohne Namespace-Praefix), auch fuer selbstschliessende Tags."""
    m = re.search(
        r"<(?:\w+:)?%s([^>]*?)(?:/>|>(.*?)</(?:\w+:)?%s>)" % (name, name), xml, re.S
    )
    if not m:
        return None
    return m.group(2).strip() if m.group(2) is not None else m.group(1)


def attr(fragment, name, default=0.0):
    """Liest ein Attribut (z.B. x="1") aus einem Tag-Fragment."""
    m = re.search(r'%s\s*=\s*"([^"]*)"' % re.escape(name), fragment or "")
    if not m:
        return default
    try:
        return float(m.group(1))
    except ValueError:
        return default


def float_tag(xml, name, default=0.0):
    v = tag(xml, name)
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


class CameraOnvif:
    """Minimaler ONVIF-Client: Presets direkt an der Kamera (statt SDK-Speicher).

    Die Kamera fuehrt zwei getrennte Preset-Speicher: ONVIF (App/Webinterface)
    und SDK (Port 8000). Ueber ONVIF gesetzte Presets sind in der App sichtbar,
    ueber SDK gesetzte nicht. Deshalb werden Preset-Operationen an die
    ONVIF-Schnittstelle der Kamera durchgereicht.
    """

    def __init__(self, host, port=80, user="admin", password="", profile="Profile_1", timeout=12):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.profile = profile
        self.timeout = timeout

    def _soap(self, body, timeout=None, endpoint="/onvif/ptz", no_reply=False):
        """SOAP per http.client - bewusst NICHT urllib.

        urllib.request respektiert HTTP_PROXY/ALL_PROXY aus der Umgebung.
        In Containern ist das oft gesetzt und die Anfrage an die Kamera
        laeuft dann in einen Timeout, obwohl die Kamera direkt erreichbar
        ist. http.client geht immer direkt raus.
        """
        import base64
        import http.client
        xml = ('<?xml version="1.0" encoding="UTF-8"?>'
               '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
               '<s:Body>%s</s:Body></s:Envelope>') % body
        auth = base64.b64encode(
            ("%s:%s" % (self.user, self.password)).encode()).decode()
        headers = {
            "Content-Type": "application/soap+xml; charset=utf-8",
            "Authorization": "Basic " + auth,
            "Connection": "close",
        }
        eff_timeout = timeout or self.timeout
        t0 = time.monotonic()
        conn = None
        try:
            if no_reply:
                # ContinuousMove/Stop: roher Socket statt http.client.
                # Die Kamera laesst Stop-Anfragen waehrend einer Fahrt
                # haengen - http.client wartet dann bis zum Timeout und
                # blockiert den ganzen Proxy. Hier wird nur gesendet.
                import socket as _socket
                payload = xml.encode()
                head = ("POST %s HTTP/1.1\r\nHost: %s\r\n"
                        "Content-Type: application/soap+xml; charset=utf-8\r\n"
                        "Authorization: Basic %s\r\nContent-Length: %d\r\n"
                        "Connection: close\r\n\r\n"
                        % (endpoint, self.host, auth, len(payload)))
                sock = None
                try:
                    sock = _socket.create_connection((self.host, self.port), timeout=3.0)
                    sock.sendall(head.encode() + payload)
                    time.sleep(0.08)
                    LOG.debug("SOAP %s gesendet (ohne Antwort) in %.2fs",
                              endpoint, time.monotonic() - t0)
                    return ""
                finally:
                    if sock is not None:
                        try:
                            sock.close()
                        except Exception:
                            pass
            conn = http.client.HTTPConnection(self.host, self.port, timeout=eff_timeout)
            conn.request("POST", endpoint, body=xml.encode(), headers=headers)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8", "replace")
            LOG.debug("SOAP %s -> %d in %.2fs", endpoint, resp.status, time.monotonic() - t0)
            return data
        except Exception as exc:  # noqa: BLE001
            LOG.warning("ONVIF-Anfrage %s fehlgeschlagen nach %.1fs: %s",
                        endpoint, time.monotonic() - t0, exc)
            return None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    # -- Imaging (Fokus) ---------------------------------------------------
    IMG = "http://www.onvif.org/ver20/imaging/wsdl"
    IMG_EP = "/onvif/Imaging"          # Grossbuchstabe - die Firmware ist da eigen
    VSRC = "VideoSourceMain"           # Token aus GetVideoSources

    def imaging_settings(self):
        return self._soap(
            '<GetImagingSettings xmlns="%s"><VideoSourceToken>%s</VideoSourceToken>'
            '</GetImagingSettings>' % (self.IMG, self.VSRC),
            endpoint=self.IMG_EP)

    def imaging_options(self):
        return self._soap(
            '<GetOptions xmlns="%s"><VideoSourceToken>%s</VideoSourceToken>'
            '</GetOptions>' % (self.IMG, self.VSRC),
            endpoint=self.IMG_EP)

    def set_focus_mode(self, mode):
        """mode: AUTO oder MANUAL."""
        return self._soap(
            '<SetImagingSettings xmlns="%s"><VideoSourceToken>%s</VideoSourceToken>'
            '<ImagingSettings><Focus><AutoFocusMode>%s</AutoFocusMode></Focus>'
            '</ImagingSettings></SetImagingSettings>' % (self.IMG, self.VSRC, mode),
            endpoint=self.IMG_EP) is not None

    def move_focus(self, speed):
        """Fokus kontinuierlich fahren. speed -1..1 (positiv = fern)."""
        return self._soap(
            '<Move xmlns="%s"><VideoSourceToken>%s</VideoSourceToken>'
            '<Focus><Continuous><Speed>%.2f</Speed></Continuous></Focus>'
            '</Move>' % (self.IMG, self.VSRC, speed),
            endpoint=self.IMG_EP) is not None

    def stop_focus(self):
        return self._soap(
            '<Stop xmlns="%s"><VideoSourceToken>%s</VideoSourceToken>'
            '<Focus>true</Focus></Stop>' % (self.IMG, self.VSRC),
            endpoint=self.IMG_EP) is not None

    def get_presets(self):
        resp = self._soap('<GetPresets xmlns="http://www.onvif.org/ver20/ptz/wsdl">'
                          '<ProfileToken>%s</ProfileToken></GetPresets>' % self.profile)
        if not resp:
            return None
        out = []
        for m in re.finditer(r'<(?:\w+:)?Preset\s+token="([^"]*)"[^>]*>(.*?)</(?:\w+:)?Preset>', resp, re.S):
            token = m.group(1)
            name = tag(m.group(2), "Name") or ("Preset %s" % token)
            out.append({"token": token, "name": name})
        return out

    def goto_preset(self, token):
        # Die Kamera antwortet erst, wenn sie die Position erreicht hat -
        # bei weiter Fahrt ueber 60 s. Daher eigener, langer Timeout.
        return self._soap('<GotoPreset xmlns="http://www.onvif.org/ver20/ptz/wsdl">'
                          '<ProfileToken>%s</ProfileToken>'
                          '<PresetToken>%s</PresetToken></GotoPreset>' % (self.profile, token),
                          timeout=max(self.timeout, 90.0)) is not None

    def set_preset(self, token, name):
        return self._soap('<SetPreset xmlns="http://www.onvif.org/ver20/ptz/wsdl">'
                          '<ProfileToken>%s</ProfileToken>'
                          '<PresetToken>%s</PresetToken><Name>%s</Name></SetPreset>'
                          % (self.profile, token, name),
                          timeout=30.0) is not None

    # -- Bewegung ----------------------------------------------------------
    def continuous_move(self, pan, tilt, zoom, duration):
        """ContinuousMove mit Timeout - die Kamera stoppt danach selbst."""
        parts = []
        if abs(pan) > 0.01 or abs(tilt) > 0.01:
            parts.append('<PanTilt x="%.3f" y="%.3f" xmlns="http://www.onvif.org/ver10/schema"/>'
                         % (pan, tilt))
        if abs(zoom) > 0.01:
            parts.append('<Zoom x="%.3f" xmlns="http://www.onvif.org/ver10/schema"/>' % zoom)
        if not parts:
            return True
        return self._soap('<ContinuousMove xmlns="http://www.onvif.org/ver20/ptz/wsdl">'
                          '<ProfileToken>%s</ProfileToken><Velocity>%s</Velocity>'
                          '<Timeout>PT%.2fS</Timeout></ContinuousMove>'
                          % (self.profile, "".join(parts), max(0.05, duration)),
                          timeout=2.0) is not None

    def stop(self, pan_tilt=True, zoom=True):
        """Anhalten ueber Velocity 0.

        Der ONVIF-Befehl <Stop> wird von dieser Firmware quittiert, aber
        nicht ausgefuehrt - die Kamera dreht dann weiter. Ein
        ContinuousMove mit Geschwindigkeit 0 stoppt sie zuverlaessig
        (am 03.12.2026 gemessen: MAD 59 -> 1,8).
        """
        return self._soap('<ContinuousMove xmlns="http://www.onvif.org/ver20/ptz/wsdl">'
                          '<ProfileToken>%s</ProfileToken>'
                          '<Velocity><PanTilt x="0.0" y="0.0" '
                          'xmlns="http://www.onvif.org/ver10/schema"/>'
                          '<Zoom x="0.0" xmlns="http://www.onvif.org/ver10/schema"/>'
                          '</Velocity><Timeout>PT0.1S</Timeout></ContinuousMove>'
                          % self.profile,
                          timeout=5.0) is not None


class State:
    """Gemeinsamer Zustand fuer Status und Presets."""

    def __init__(self, sdk, camera_host, onvif=None):
        self.sdk = sdk
        self.camera_host = camera_host
        self.onvif = onvif
        self.lock = threading.Lock()
        self.pan = 0.0
        self.tilt = 0.0
        self.zoom = 0.0
        self.moving = False
        self.presets = {p["token"]: dict(p) for p in PRESETS}
        self._stop_timer = None

    def move(self, pan, tilt, zoom, duration):
        """ContinuousMove: Start synchron (echte Fehlererkennung), Stop im Hintergrund."""
        with self.lock:
            self.moving = True
            self.pan = pan
            self.tilt = tilt
            self.zoom = zoom
        duration = max(0.05, min(duration, 30.0))
        cmds = []
        if abs(pan) > 0.01:
            cmds.append(PAN_RIGHT if pan > 0 else PAN_LEFT)
        if abs(tilt) > 0.01:
            cmds.append(TILT_UP if tilt > 0 else TILT_DOWN)
        if abs(zoom) > 0.01:
            cmds.append(ZOOM_IN if zoom > 0 else ZOOM_OUT)
        if not cmds:
            with self.lock:
                self.moving = False
            return True
        # Ueber ONVIF: kein SDK-Login mehr, damit die eine erlaubte
        # Steuer-Session frei bleibt. continuous_move blockiert bis zur
        # Antwort der Kamera, deshalb wird die Zeit ab dem Sendebefehl
        # gemessen und nur der Rest gewartet.
        if self.onvif is None:
            with self.lock:
                self.moving = False
            return False
        t0 = time.monotonic()
        ok = self.onvif.continuous_move(pan, tilt, zoom, duration)
        if not ok:
            with self.lock:
                self.moving = False
            return False
        remaining = duration - (time.monotonic() - t0)

        def stopper():
            if remaining > 0:
                time.sleep(remaining)
            # Sicherheitsnetz: Timeout der Kamera greift, aber ein expliziter
            # Stop haelt die Position exakt.
            self.onvif.stop(True, True)
            self._done()

        self._stop_timer = threading.Thread(target=stopper)
        self._stop_timer.daemon = True
        self._stop_timer.start()
        return True

    def _done(self):
        with self.lock:
            self.moving = False

    def stop(self):
        with self.lock:
            self.moving = False
            # Threads lassen sich nicht abbrechen; der Timer-Thread sendet
            # seine Stops nach Ablauf erneut, was idempotent ist.
            self._stop_timer = None
        if self.onvif is not None:
            self.onvif.stop(True, True)

    def goto_preset(self, token):
        """Preset anfahren - bevorzugt ueber ONVIF.

        Zwei Gruende:
        1. Der SDK-Weg (0x00030200, cmd=39) fuehrt bei dieser Firmware dazu,
           dass die Kamera die Session verwirft. Danach loggt der Proxy vor
           jedem weiteren Befehl neu ein und die Aktionen laufen ins Leere.
        2. Die Hersteller-App fahrt Presets ebenfalls ueber ONVIF an.
        SDK bleibt als Fallback, falls kein ONVIF-Client verfuegbar ist.
        """
        try:
            num = int(token)
        except (TypeError, ValueError):
            return False
        if self.onvif is None:
            LOG.error("GotoPreset %d: kein ONVIF-Client konfiguriert", num)
            return False
        try:
            if self.onvif.goto_preset(str(num)):
                return True
            LOG.warning("ONVIF-GotoPreset %d ohne Erfolg", num)
        except Exception as exc:
            LOG.warning("ONVIF-GotoPreset %d fehlgeschlagen: %s", num, exc)
        return False

    def set_preset(self, token):
        try:
            num = int(token)
        except (TypeError, ValueError):
            return False
        with self.lock:
            self.presets[str(token)] = {
                "token": str(token), "name": "Preset %s" % token,
                "pan": self.pan, "tilt": self.tilt, "zoom": self.zoom,
            }
        LOG.info("SetPreset %d (ueberschreibt ggf. vorhandenes Preset)", num)
        # Wichtig: ueber ONVIF speichern. Das SDK-Preset (cmd=8) wird von der
        # Kamera zwar quittiert, aber die Position nicht uebernommen - solche
        # Presets sind spaeter nicht anfahrbar. Ueber ONVIF gesetzte Presets
        # funktionieren dagegen (so macht es auch die Hersteller-App).
        if self.onvif is None:
            LOG.error("SetPreset %d: kein ONVIF-Client konfiguriert", num)
            return False
        try:
            if self.onvif.set_preset(str(num), "Preset %d" % num):
                return True
            LOG.warning("ONVIF-SetPreset %d ohne Erfolg", num)
        except Exception as exc:
            LOG.warning("ONVIF-SetPreset %d fehlgeschlagen: %s", num, exc)
        return False


class Handler(BaseHTTPRequestHandler):
    server_version = "OnvifPtzProxy/1.0"

    # -- HTTP helpers -----------------------------------------------------
    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    def _reply(self, body, status=200):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/soap+xml; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _fault(self, reason, status=400):
        body = (
            '<s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code>'
            "<s:Reason><s:Text>%s</s:Text></s:Reason></s:Fault>" % reason
        )
        self._reply(envelope(body), status)

    def log_message(self, fmt, *args):
        LOG.debug("%s - %s", self.address_string(), fmt % args)

    # -- dispatch ---------------------------------------------------------
    def do_GET(self):
        if self.path.startswith("/healthz"):
            data = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_error(404)

    def do_POST(self):
        body = self._read_body()
        state = self.server.state

        # Imaging hat eigene Actions (Move/Stop) - Pfad entscheidet.
        if self.path.lower().startswith("/onvif/imaging"):
            try:
                self._imaging(body, state)
            except Exception as exc:  # noqa: BLE001
                LOG.exception("Imaging-Fehler: %s", exc)
                self._fault("Imaging-Fehler")
            return

        action = None
        m = re.search(r"<[\w.\-]*:?Body[^>]*>\s*<([\w.\-]+:)?(\w+)", body)
        if m:
            action = m.group(2)
        if not action:
            m = re.search(r"<([\w.\-]+:)?(\w+)[^>]*>", body)
            if m:
                action = m.group(2)
        LOG.debug("SOAP-Action: %s (%s)", action, self.path)

        try:
            if action in ("GetSystemDateAndTime", "GetSystemDateAndTimeResponse"):
                self._system_date()
            elif action in ("GetCapabilities", "GetServices"):
                self._capabilities(action)
            elif action in ("GetProfiles", "GetProfile"):
                self._profiles()
            elif action in ("GetVideoSources", "GetVideoSourceConfigurations"):
                self._video_sources()
            elif action in ("GetStreamUri", "GetSnapshotUri"):
                self._stream_uri(action)
            elif action in ("GetNodes", "GetNode"):
                self._nodes()
            elif action in ("GetConfigurations", "GetConfiguration"):
                self._ptz_configs()
            elif action in ("GetConfigurationOptions",):
                self._ptz_options()
            elif action in ("ContinuousMove",):
                self._continuous_move(body, state)
            elif action in ("Stop",):
                state.stop()
                self._reply(envelope("<tptz:StopResponse/>"))
            elif action in ("GotoPreset",):
                self._goto_preset(body, state)
            elif action in ("GetPresets",):
                self._get_presets(state)
            elif action in ("GetStatus",):
                self._status(state)
            elif action in ("SetPreset",):
                self._set_preset(body, state)
            elif action in ("GetServiceCapabilities",):
                self._reply(envelope("<tptz:GetServiceCapabilitiesResponse/>"))
            elif action in ("GetHostname",):
                self._reply(envelope("<tds:GetHostnameResponse><tds:HostnameInformation>"
                                     "<tt:FromDHCP>false</tt:FromDHCP><tt:Name>onvif-ptz-proxy</tt:Name>"
                                     "</tds:HostnameInformation></tds:GetHostnameResponse>"))
            elif action in ("GetNetworkInterfaces",):
                body = (
                    "<tds:GetNetworkInterfacesResponse>"
                    '<tds:NetworkInterfaces token="eth0">'
                    "<tt:Enabled>true</tt:Enabled>"
                    "<tt:Info><tt:Name>eth0</tt:Name><tt:HwAddress>00:11:22:33:44:55</tt:HwAddress>"
                    "<tt:MTU>1500</tt:MTU></tt:Info>"
                    "<tt:Link><tt:AdminSettings><tt:AutoNegotiation>true</tt:AutoNegotiation>"
                    "<tt:Speed>100</tt:Speed><tt:Duplex>Full</tt:Duplex></tt:AdminSettings>"
                    "<tt:OperSettings><tt:AutoNegotiation>true</tt:AutoNegotiation>"
                    "<tt:Speed>100</tt:Speed><tt:Duplex>Full</tt:Duplex></tt:OperSettings>"
                    "<tt:InterfaceType>6</tt:InterfaceType></tt:Link>"
                    "<tt:IPv4><tt:Enabled>true</tt:Enabled><tt:Config>"
                    "<tt:Manual><tt:Address>%s</tt:Address><tt:PrefixLength>24</tt:PrefixLength></tt:Manual>"
                    "<tt:DHCP>false</tt:DHCP></tt:Config></tt:IPv4>"
                    "</tds:NetworkInterfaces></tds:GetNetworkInterfacesResponse>"
                ) % self.server.advertise.split(":")[0]
                self._reply(envelope(body))
            elif action in ("GetDeviceInformation",):
                body = (
                    "<tds:GetDeviceInformationResponse>"
                    "<tds:Manufacturer>Anjoy</tds:Manufacturer>"
                    "<tds:Model>MC800S_AF (ONVIF-PTZ-Proxy)</tds:Model>"
                    "<tds:FirmwareVersion>V3.0.6.5</tds:FirmwareVersion>"
                    "<tds:SerialNumber>ONVIF-PTZ-PROXY</tds:SerialNumber>"
                    "<tds:HardwareId>MC800S</tds:HardwareId>"
                    "</tds:GetDeviceInformationResponse>"
                )
                self._reply(envelope(body))
            elif action in ("GetScopes",):
                body = (
                    "<tds:GetScopesResponse>"
                    "<tds:Scopes><tt:ScopeDef>Fixed</tt:ScopeDef><tt:ScopeItem>onvif://www.onvif.org/type/video_encoder</tt:ScopeItem></tds:Scopes>"
                    "<tds:Scopes><tt:ScopeDef>Fixed</tt:ScopeDef><tt:ScopeItem>onvif://www.onvif.org/type/ptz</tt:ScopeItem></tds:Scopes>"
                    "<tds:Scopes><tt:ScopeDef>Configurable</tt:ScopeDef><tt:ScopeItem>onvif://www.onvif.org/name/GartenPTZ</tt:ScopeItem></tds:Scopes>"
                    "<tds:Scopes><tt:ScopeDef>Configurable</tt:ScopeDef><tt:ScopeItem>onvif://www.onvif.org/location/Ober-Klingen</tt:ScopeItem></tds:Scopes>"
                    "</tds:GetScopesResponse>"
                )
                self._reply(envelope(body))
            elif action in ("GetWsdlUrl", "GetDiscoveryMode", "GetDNS", "GetNTP",
                            "GetNetworkProtocols", "GetRelayOutputs", "GetSystemLog",
                            "GetSystemBackup", "GetSystemSupportInformation", "GetUsers",
                            "GetRemoteUser", "GetEndpointReference"):
                self._reply(envelope("<tds:%sResponse/>" % action))
            else:
                LOG.info("Unbehandelte Action: %s", action)
                self._fault("Action not supported: %s" % action)
        except Exception as exc:  # noqa: BLE001
            LOG.exception("Fehler bei %s", action)
            self._fault(str(exc), 500)

    # -- device service ---------------------------------------------------
    def _imaging(self, body, state):
        """ONVIF-Imaging: Einstellungen lesen, Fokus fahren."""
        m = re.search(r"<[\w.\-]*:?Body[^>]*>\s*<([\w.\-]+:)?(\w+)", body)
        action = m.group(2) if m else None
        LOG.debug("Imaging-Action: %s", action)
        IMGNS = "http://www.onvif.org/ver20/imaging/wsdl"

        if action == "GetServiceCapabilities":
            self._reply(envelope(
                '<timg:GetServiceCapabilitiesResponse xmlns:timg="%s">'
                '<timg:Capabilities><timg:ImageStabilization>false</timg:ImageStabilization>'
                '<timg:Presets>false</timg:Presets></timg:Capabilities>'
                '</timg:GetServiceCapabilitiesResponse>' % IMGNS))
            return

        if action == "GetImagingSettings":
            resp = state.onvif.imaging_settings() if state.onvif else None
            if not resp:
                self._fault("Kamera antwortet nicht auf Imaging")
                return
            inner = re.search(r"<(?:\w+:)?ImagingSettings[^>]*>.*?</(?:\w+:)?ImagingSettings>",
                              resp, re.S)
            payload = inner.group(0) if inner else "<timg:ImagingSettings/>"
            payload = re.sub(r"<(?:\w+:)?ImagingSettings", "<timg:ImagingSettings", payload)
            payload = re.sub(r"</(?:\w+:)?ImagingSettings", "</timg:ImagingSettings", payload)
            # Kind-Elemente ohne Praefix bekommen timg
            payload = re.sub(r"<(?!/?timg:)(/?)(\w+)", r"<\1timg:\2", payload)
            self._reply(envelope(
                '<timg:GetImagingSettingsResponse xmlns:timg="%s">%s'
                '</timg:GetImagingSettingsResponse>' % (IMGNS, payload)))
            return

        if action == "SetImagingSettings":
            mode = re.search(r"<(?:\w+:)?AutoFocusMode>(\w+)<", body)
            if mode and state.onvif:
                ok = state.onvif.set_focus_mode(mode.group(1))
                LOG.info("Fokusmodus auf %s gesetzt: %s", mode.group(1), ok)
                if not ok:
                    self._fault("Fokusmodus konnte nicht gesetzt werden")
                    return
            self._reply(envelope(
                '<timg:SetImagingSettingsResponse xmlns:timg="%s"/>' % IMGNS))
            return

        if action == "GetOptions":
            resp = state.onvif.imaging_options() if state.onvif else None
            inner = re.search(r"<(?:\w+:)?ImagingOptions[^>]*>.*?</(?:\w+:)?ImagingOptions>",
                              resp or "", re.S)
            payload = inner.group(0) if inner else "<timg:ImagingOptions/>"
            payload = re.sub(r"<(?:\w+:)?ImagingOptions", "<timg:ImagingOptions", payload)
            payload = re.sub(r"</(?:\w+:)?ImagingOptions", "</timg:ImagingOptions", payload)
            payload = re.sub(r"<(?!/?timg:)(/?)(\w+)", r"<\1timg:\2", payload)
            self._reply(envelope(
                '<timg:GetOptionsResponse xmlns:timg="%s">%s</timg:GetOptionsResponse>'
                % (IMGNS, payload)))
            return

        if action == "Move":
            speed = 0.0
            msp = re.search(r"<(?:\w+:)?Speed>([-\d.]+)<", body)
            if msp:
                speed = float(msp.group(1))
            ok = state.onvif.move_focus(speed) if state.onvif else False
            LOG.info("Fokus fahren speed=%.2f: %s", speed, ok)
            if not ok:
                self._fault("Fokusbefehl fehlgeschlagen")
                return
            self._reply(envelope('<timg:MoveResponse xmlns:timg="%s"/>' % IMGNS))
            return

        if action == "Stop":
            ok = state.onvif.stop_focus() if state.onvif else False
            LOG.info("Fokus stoppen: %s", ok)
            self._reply(envelope('<timg:StopResponse xmlns:timg="%s"/>' % IMGNS))
            return

        LOG.warning("Unbekannte Imaging-Action: %s", action)
        self._fault("Unbekannte Imaging-Action: %s" % action)

    def _system_date(self):
        now = datetime.now(timezone.utc)
        body = (
            "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>"
            "<tt:DateTimeType>Manual</tt:DateTimeType>"
            "<tt:DaylightSavings>false</tt:DaylightSavings>"
            "<tt:UTCDateTime><tt:Time><tt:Hour>%d</tt:Hour><tt:Minute>%d</tt:Minute>"
            "<tt:Second>%d</tt:Second></tt:Time><tt:Date><tt:Year>%d</tt:Year>"
            "<tt:Month>%d</tt:Month><tt:Day>%d</tt:Day></tt:Date></tt:UTCDateTime>"
            "</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>"
        ) % (now.hour, now.minute, now.second, now.year, now.month, now.day)
        self._reply(envelope(body))

    def _capabilities(self, action):
        if action == "GetServices":
            body = (
                "<tds:GetServicesResponse>"
                '<tds:Service><tds:Namespace>%s</tds:Namespace><tds:XAddr>http://%s/onvif/device_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>20</tt:Minor></tds:Version></tds:Service>'
                '<tds:Service><tds:Namespace>%s</tds:Namespace><tds:XAddr>http://%s/onvif/media</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>20</tt:Minor></tds:Version></tds:Service>'
                '<tds:Service><tds:Namespace>%s</tds:Namespace><tds:XAddr>http://%s/onvif/ptz</tdss:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>20</tt:Minor></tds:Version></tds:Service>'
                "</tds:GetServicesResponse>"
            ) % (NS_DEV, self.server.advertise, NS_MEDIA, self.server.advertise,
                 NS_PTZ, self.server.advertise)
            body = body.replace("</tdss:XAddr>", "</tds:XAddr>")
        else:
            body = (
                "<tds:GetCapabilitiesResponse><tds:Capabilities>"
                "<tt:Device><tt:XAddr>http://%s/onvif/device_service</tt:XAddr>"
                "<tt:Network><tt:IPFilter>false</tt:IPFilter></tt:Network>"
                "<tt:System><tt:DiscoveryResolve>false</tt:DiscoveryResolve>"
                "<tt:DiscoveryBye>false</tt:DiscoveryBye><tt:RemoteDiscovery>false</tt:RemoteDiscovery>"
                "<tt:SystemBackup>false</tt:SystemBackup><tt:SystemLogging>false</tt:SystemLogging>"
                "<tt:FirmwareUpgrade>false</tt:FirmwareUpgrade></tt:System></tt:Device>"
                "<tt:Media><tt:XAddr>http://%s/onvif/media</tt:XAddr>"
                "<tt:StreamingCapabilities><tt:RTPMulticast>false</tt:RTPMulticast>"
                "<tt:RTP_TCP>true</tt:RTP_TCP><tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP>"
                "</tt:StreamingCapabilities></tt:Media>"
                "<tt:PTZ><tt:XAddr>http://%s/onvif/ptz</tt:XAddr>"
                "</tt:PTZ></tds:Capabilities></tds:GetCapabilitiesResponse>"
            ) % (self.server.advertise, self.server.advertise, self.server.advertise)
        self._reply(envelope(body))

    # -- media service ----------------------------------------------------
    def _profiles(self):
        body = (
            "<trt:GetProfilesResponse>"
            '<trt:Profiles token="%s" fixed="true">'
            "<tt:Name>MainStream</tt:Name>"
            "<tt:VideoSourceConfiguration token=\"VideoSourceConfig_1\">"
            "<tt:Name>VideoSourceConfig_1</tt:Name><tt:UseCount>1</tt:UseCount>"
            '<tt:SourceToken>VideoSource_1</tt:SourceToken><tt:Bounds x="0" y="0" width="3840" height="2160"/>'
            "</tt:VideoSourceConfiguration>"
            "<tt:VideoEncoderConfiguration token=\"VideoEncoderConfig_1\">"
            "<tt:Name>MainStream</tt:Name><tt:UseCount>1</tt:UseCount>"
            "<tt:Encoding>H264</tt:Encoding>"
            "<tt:Resolution><tt:Width>3840</tt:Width><tt:Height>2160</tt:Height></tt:Resolution>"
            "<tt:Quality>5</tt:Quality>"
            "<tt:RateControl><tt:FrameRateLimit>25</tt:FrameRateLimit>"
            "<tt:EncodingInterval>1</tt:EncodingInterval><tt:BitrateLimit>8192</tt:BitrateLimit></tt:RateControl>"
            "<tt:H264><tt:GovLength>50</tt:GovLength><tt:H264Profile>High</tt:H264Profile></tt:H264>"
            "<tt:Multicast><tt:Address><tt:Type>IPv4</tt:Type><tt:IPv4Address>0.0.0.0</tt:IPv4Address></tt:Address>"
            "<tt:Port>0</tt:Port><tt:TTL>1</tt:TTL><tt:AutoStart>false</tt:AutoStart></tt:Multicast>"
            "<tt:SessionTimeout>PT60S</tt:SessionTimeout>"
            "</tt:VideoEncoderConfiguration>"
            "<tt:PTZConfiguration token=\"PTZConfig_1\">"
            "<tt:Name>PTZConfig_1</tt:Name><tt:UseCount>1</tt:UseCount>"
            "<tt:NodeToken>PTZNode_1</tt:NodeToken>"
            "<tt:DefaultAbsolutePantTiltPositionSpace>http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace</tt:DefaultAbsolutePantTiltPositionSpace>"
            "<tt:DefaultContinuousPanTiltVelocitySpace>http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace</tt:DefaultContinuousPanTiltVelocitySpace>"
            "<tt:DefaultPTZSpeed><tt:PanTilt x=\"1\" y=\"1\"/><tt:Zoom x=\"1\"/></tt:DefaultPTZSpeed>"
            "<tt:DefaultPTZTimeout>PT5S</tt:DefaultPTZTimeout>"
            "</tt:PTZConfiguration>"
            "</trt:Profiles></trt:GetProfilesResponse>"
        ) % PROFILE_TOKEN
        self._reply(envelope(body))

    def _video_sources(self):
        body = (
            '<trt:GetVideoSourcesResponse><trt:VideoSources token="VideoSource_1">'
            "<tt:Framerate>25</tt:Framerate>"
            "<tt:Resolution><tt:Width>3840</tt:Width><tt:Height>2160</tt:Height></tt:Resolution>"
            "<tt:Imaging><tt:Brightness>50</tt:Brightness><tt:ColorSaturation>50</tt:ColorSaturation>"
            "<tt:Contrast>50</tt:Contrast><tt:Sharpness>50</tt:Sharpness>"
            "<tt:Exposure><tt:ExposureTime>10</tt:ExposureTime><tt:Gain>50</tt:Gain></tt:Exposure>"
            "<tt:WhiteBalance><tt:CbGain>50</tt:CbGain><tt:CrGain>50</tt:CrGain></tt:WhiteBalance>"
            "</tt:Imaging></trt:VideoSources></trt:GetVideoSourcesResponse>"
        )
        self._reply(envelope(body))

    def _stream_uri(self, action):
        uri = STREAM_URI.format(host=self.server.camera_host, path=self.server.stream_path)
        if action == "GetSnapshotUri":
            body = (
                '<trt:GetSnapshotUriResponse><trt:MediaUri><tt:Uri>http://%s/ISAPI/Streaming/channels/101/picture</tt:Uri>'
                "<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>"
                "<tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>"
                "<tt:Timeout>PT0S</tt:Timeout></trt:MediaUri></trt:GetSnapshotUriResponse>"
            ) % self.server.camera_host
        else:
            body = (
                '<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>%s</tt:Uri>'
                "<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect>"
                "<tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>"
                "<tt:Timeout>PT0S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse>"
            ) % uri
        self._reply(envelope(body))

    # -- ptz service ------------------------------------------------------
    def _nodes(self):
        body = (
            '<tptz:GetNodesResponse><tptz:PTZNode token="PTZNode_1" FixedHomePosition="false">'
            "<tt:Name>PTZNode_1</tt:Name>"
            "<tt:SupportedPTZSpaces>"
            "<tt:AbsolutePanTiltPositionSpace><tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace</tt:URI>"
            "<tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange>"
            "<tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:AbsolutePanTiltPositionSpace>"
            "<tt:RelativePanTiltTranslationSpace><tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/TranslationGenericSpace</tt:URI>"
            "<tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange>"
            "<tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:RelativePanTiltTranslationSpace>"
            "<tt:ContinuousPanTiltVelocitySpace><tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace</tt:URI>"
            "<tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange>"
            "<tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:ContinuousPanTiltVelocitySpace>"
            "<tt:AbsoluteZoomPositionSpace><tt:URI>http://www.onvif.org/ver10/tptz/ZoomSpaces/PositionGenericSpace</tt:URI>"
            "<tt:XRange><tt:Min>0</tt:Min><tt:Max>1</tt:Max></tt:XRange></tt:AbsoluteZoomPositionSpace>"
            "<tt:ContinuousZoomVelocitySpace><tt:URI>http://www.onvif.org/ver10/tptz/ZoomSpaces/VelocityGenericSpace</tt:URI>"
            "<tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange></tt:ContinuousZoomVelocitySpace>"
            "</tt:SupportedPTZSpaces>"
            "<tt:MaximumNumberOfPresets>202</tt:MaximumNumberOfPresets>"
            "<tt:HomeSupported>false</tt:HomeSupported>"
            "</tptz:PTZNode></tptz:GetNodesResponse>"
        )
        self._reply(envelope(body))

    def _ptz_configs(self):
        body = (
            '<tptz:GetConfigurationsResponse><tptz:PTZConfiguration token="PTZConfig_1">'
            "<tt:Name>PTZConfig_1</tt:Name><tt:UseCount>1</tt:UseCount>"
            "<tt:NodeToken>PTZNode_1</tt:NodeToken>"
            "<tt:DefaultPTZTimeout>PT5S</tt:DefaultPTZTimeout>"
            "</tptz:PTZConfiguration></tptz:GetConfigurationsResponse>"
        )
        self._reply(envelope(body))

    def _ptz_options(self):
        body = (
            '<tptz:GetConfigurationOptionsResponse><tptz:PTZConfigurationOptions>'
            "<tt:Spaces>"
            "<tt:AbsolutePanTiltPositionSpace><tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace</tt:URI>"
            "<tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange>"
            "<tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:AbsolutePanTiltPositionSpace>"
            "<tt:ContinuousPanTiltVelocitySpace><tt:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace</tt:URI>"
            "<tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange>"
            "<tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange></tt:ContinuousPanTiltVelocitySpace>"
            "<tt:ContinuousZoomVelocitySpace><tt:URI>http://www.onvif.org/ver10/tptz/ZoomSpaces/VelocityGenericSpace</tt:URI>"
            "<tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange></tt:ContinuousZoomVelocitySpace>"
            "</tt:Spaces>"
            "<tt:PTZTimeout><tt:Min>PT0S</tt:Min><tt:Max>PT30S</tt:Max></tt:PTZTimeout>"
            "</tptz:PTZConfigurationOptions>"
            "</tptz:GetConfigurationOptionsResponse>"
        )
        self._reply(envelope(body))

    def _continuous_move(self, body, state):
        pt = tag(body, "PanTilt")
        if pt:
            pan = attr(pt, "x", 0.0)
            tilt = attr(pt, "y", 0.0)
        else:
            pan = tilt = 0.0
        zt = tag(body, "Zoom")
        zoom = attr(zt, "x", 0.0) if zt else 0.0
        timeout = tag(body, "Timeout")
        duration = 1.0
        if timeout:
            m = re.match(r"PT([\d.]+)S", timeout)
            if m:
                duration = float(m.group(1))
        LOG.info("ContinuousMove pan=%.2f tilt=%.2f zoom=%.2f dauer=%.1fs", pan, tilt, zoom, duration)
        ok = state.move(pan, tilt, zoom, duration)
        if not ok:
            # Kamera nicht erreichbar -> echten Fehler an den ONVIF-Client melden
            LOG.error("ContinuousMove konnte nicht an die Kamera gesendet werden")
            self._fault("Camera unreachable", 503)
            return
        self._reply(envelope("<tptz:ContinuousMoveResponse/>"))

    def _goto_preset(self, body, state):
        token = tag(body, "PresetToken") or ""
        ok = state.goto_preset(token)
        if ok:
            self._reply(envelope("<tptz:GotoPresetResponse/>"))
        else:
            self._fault("Preset nicht gefunden: %s" % token)

    def _get_presets(self, state):
        # Nummerierte Presets wie in der App (1..256). Namen sind nicht abfragbar.
        items = "".join(
            '<tptz:Preset token="%s"><tt:Name>%s</tt:Name></tptz:Preset>' % (p["token"], p["name"])
            for p in state.presets.values()
        )
        self._reply(envelope("<tptz:GetPresetsResponse>%s</tptz:GetPresetsResponse>" % items))

    def _set_preset(self, body, state):
        token = tag(body, "PresetToken")
        name = tag(body, "Name") or "Preset"
        ok = state.set_preset(token)
        if not ok:
            self._fault("Preset konnte nicht gesetzt werden", 503)
            return
        if token is None:
            token = max(state.presets, key=lambda k: int(k))
        if name:
            with state.lock:
                if str(token) in state.presets:
                    state.presets[str(token)]["name"] = name
        body_out = '<tptz:SetPresetResponse><tptz:PresetToken>%s</tptz:PresetToken></tptz:SetPresetResponse>' % token
        self._reply(envelope(body_out))

    def _status(self, state):
        with state.lock:
            pan, tilt, zoom, moving = state.pan, state.tilt, state.zoom, state.moving
        body = (
            "<tptz:GetStatusResponse><tptz:PTZStatus>"
            "<tt:Position><tt:PanTilt x=\"%.4f\" y=\"%.4f\"/><tt:Zoom x=\"%.4f\"/></tt:Position>"
            "<tt:MoveStatus><tt:PanTilt>%s</tt:PanTilt><tt:Zoom>%s</tt:Zoom></tt:MoveStatus>"
            "<tt:UtcTime>%s</tt:UtcTime></tt:PTZStatus></tptz:GetStatusResponse>"
        ) % (pan, tilt, zoom,
             "MOVING" if moving else "IDLE",
             "MOVING" if moving else "IDLE",
             datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self._reply(envelope(body))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    ap = argparse.ArgumentParser(description="ONVIF-PTZ-Proxy fuer Anjoy/Hikvision-OEM-Kamera")
    ap.add_argument("--cam", required=True, help="IP der Kamera")
    ap.add_argument("--cam-user", default="admin", help="Kamera-Benutzer (nur ONVIF-Presets)")
    ap.add_argument("--cam-password", default="", help="Kamera-Passwort (nur ONVIF-Presets)")
    ap.add_argument("--login2-file", default="/data/login2.hex",
                    help="Hex-Datei mit dem 84-Byte-Login-2-Paket (Passwort-Auth)")
    ap.add_argument("--login2-packet", default="",
                    help="84-Byte-Login-2-Paket als Hex-String (hat Vorrang vor Datei)")
    ap.add_argument("--listen", default="0.0.0.0", help="Listen-Adresse")
    ap.add_argument("--port", type=int, default=8002, help="Listen-Port")
    ap.add_argument("--advertise", default=None, help="Adresse, die im ONVIF-XAddr steht")
    ap.add_argument("--min-interval", type=float, default=1.0,
                    help="Mindestabstand zwischen Befehlen in Sekunden (Default 3.0)")
    ap.add_argument("--idle-logout", type=float, default=60.0,
                    help="Sekunden Inaktivitaet bis die Session per Logout freigegeben wird (0 = nie)")
    ap.add_argument("--heartbeat", type=float, default=0.0,
                    help="Periodischer Keepalive in Sekunden (0 = nur einmal nach Login)")
    ap.add_argument("--timeout", type=float, default=6.0,
                    help="Kamera-I/O-Timeout in Sekunden (Default 4.0)")
    ap.add_argument("--retry", type=lambda v: str(v).lower() not in ("0", "false", "no", "off"),
                    default=True, help="Bei Fehler einen Reconnect versuchen (Default true)")
    ap.add_argument("--stream-path", default=STREAM_PATH,
                    help="RTSP-Pfad (Default %s)" % STREAM_PATH)
    ap.add_argument("--log-level", default="info", choices=["debug", "info", "warning", "error"],
                    help="Log-Level (Default info)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()

    level = logging.DEBUG if args.verbose else getattr(logging, args.log_level.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    sdk = SdkClient(args.cam, 8000, None, args.min_interval, args.heartbeat,
                    args.timeout, args.retry, args.login2_file, args.login2_packet,
                    args.idle_logout)
    # Kein SDK-Login mehr: Die Kamera erlaubt nur EINE Steuer-Session. Haelt
    # der Proxy sie ueber Port 8000, blockiert sie die ONVIF-Aufrufe (die
    # Kamera antwortet dann gar nicht und alles laeuft in Timeouts).
    LOG.info("SDK-Login uebersprungen - Steuerung laeuft komplett ueber ONVIF")

    advertise = args.advertise or "%s:%d" % (args.listen if args.listen != "0.0.0.0" else "127.0.0.1", args.port)
    server = Server((args.listen, args.port), Handler)
    # ONVIF-Client fuer Presets und Imaging. Die Kamera braucht fuer
    # Imaging-Anfragen deutlich laenger als fuer PTZ, daher eigener Timeout.
    onvif = CameraOnvif(args.cam, port=80, user=args.cam_user,
                        password=args.cam_password, profile="Profile_1",
                        timeout=max(15.0, args.timeout))
    server.state = State(sdk, args.cam, onvif)
    server.advertise = advertise
    server.camera_host = args.cam
    server.stream_path = args.stream_path
    LOG.info("ONVIF-PTZ-Proxy laeuft auf %s:%d, Kamera %s, XAddr %s",
             args.listen, args.port, args.cam, advertise)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOG.info("Beende.")
        server.shutdown()


if __name__ == "__main__":
    main()
