# PhoneCam

Turn your **Samsung Galaxy A14 5G** (or any phone with Chrome/Safari) into a real-time desktop camera over your local Wi-Fi — **no app install on the phone required**.

## Why HTTPS instead of plain `http://`?
Mobile browsers block camera access (`getUserMedia`) on plain `http://192.168.x.x` addresses. PhoneCam automatically generates a local self-signed HTTPS certificate covering your computer's LAN IP so your phone's camera works immediately over `https://<YOUR-PC-IP>:8443/phone`.

## Quick Start

### Windows
Double-click **`start.bat`** (or run `start.bat` in Command Prompt / PowerShell).

### macOS / Linux
```bash
chmod +x start.sh
./start.sh
```

The first run installs 3 small Python packages (`aiohttp`, `cryptography`, `segno`) into a local `.venv` folder.

Then:
1. On your **desktop browser**, open **`https://localhost:8443/`** (click **Advanced → Proceed** once).
2. On your **Samsung Galaxy A14 5G** (same Wi-Fi), scan the QR code shown in the terminal or on the desktop page (or open `https://<YOUR-PC-IP>:8443/phone`).
3. On the certificate warning, tap **Advanced → Proceed to ... (unsafe)** (one time only).
4. Tap **Start Camera** and allow camera permission.

> **Optional security for shared Wi-Fi:** Start with a pairing token:
> ```bash
> ./start.sh --token mysecret123
> ```
> **Custom port:** `./start.sh --port 8444`

## Features
- **WebRTC real-time streaming** (ultra-low latency, smooth 720p/1080p)
- **Automatic TCP JPEG fallback** if your Wi-Fi router blocks UDP/WebRTC
- **Defaults to the rear camera** on your Galaxy A14 5G for much sharper video
- **Remote controls from desktop:** Switch Front/Rear camera, Resolution, Torch, Mirror, Flip, Rotate 90°, Audio monitor, PNG Snapshot
- **Phone battery saver:** Screen Wake Lock + **Dim** button (keeps streaming with a near-black screen)
- **OBS Clean Mode:** Press **`F`** or open `https://localhost:8443/?clean=1` for a frameless full-window feed

## Use it in Zoom, Teams, or Google Meet (via OBS Virtual Camera)
A web app by itself displays the video in your browser. To make it appear as a selectable webcam inside Zoom/Teams/Meet:
1. Open **OBS Studio** (free) and add a **Window Capture** (or **Browser** source pointing to `https://localhost:8443/?clean=1` — note for Browser source you may prefer launching a clean Chrome app window: `chrome --app=https://localhost:8443/?clean=1` and using Window Capture so the local cert is accepted).
2. Click **Start Virtual Camera** in OBS.
3. Select **OBS Virtual Camera** inside Zoom, Microsoft Teams, or Google Meet.

## Troubleshooting
- **Phone cannot reach the page:**
  - Confirm both devices are on the **same Wi-Fi network** (not guest Wi-Fi with client isolation).
  - Allow TCP port **`8443`** through Windows Defender Firewall / macOS Firewall.
  - If your PC has multiple IPs (VPN/Ethernet/Docker), pick the Wi-Fi IP (`192.168.x.x`) from the **Network IP** dropdown on the desktop viewer.
- **Video stuck on "Connecting video...":**
  - PhoneCam automatically switches to **TCP Fallback** after ~5 seconds. You can also toggle it manually via **TCP Mode**.
- **Phone screen turns off / stream pauses:**
  - Keep Chrome open in the foreground and tap **Dim** instead of locking the phone.
