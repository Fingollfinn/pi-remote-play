# pi-remote-play

A small web page, hosted on a Raspberry Pi, to control a Linux gaming PC from anywhere before streaming games from it (Steam Remote Play or Moonlight).

From a phone, laptop or Steam Deck on the same Tailscale network, the page can:

- wake the PC with Wake-on-LAN, reboot it or shut it down
- show its state (off, booting, ready to stream) and its CPU/GPU temperature, power and load
- launch Steam and unlock the session
- switch the screen resolution to match the client device, and switch back to native after the stream ends
- run a diagnostic: network path (direct or relayed), session, temperatures, disk, failed services, GPU errors

The interface is in French.

## How it works

```
client (browser) --Tailscale--> Pi: Flask app (Docker) --HTTP + token--> desktop: Python agent
                                   |                                       |
                                   +-- Wake-on-LAN packet on the LAN       +-- hyprctl, systemctl, sensors
```

- **pi/**: Flask app served by gunicorn in Docker. One password login, rate-limited. Exposed only on the tailnet, through `tailscale serve` (HTTPS).
- **desktop/remote-power-agent.py**: standard-library HTTP server, run as a systemd user service. It answers only the Pi's IPs with the shared token. It reads sensors from sysfs, drives Hyprland through `hyprctl`, and watches for the end of a stream to restore the native resolution.
- **desktop/remote-play-autologin**: runs before the display manager at boot. If the Pi started the PC in the last 10 minutes, it enables autologin for that boot only. A normal boot still shows the login screen.
- **desktop/xdph-steam-picker**: screen-share picker for xdg-desktop-portal-hyprland. It approves the capture automatically during a Steam stream, since nobody is at the PC to click.

The unlock feature calls an IPC function added to the Quickshell lock screen of the desktop setup. That function is not part of this repo.

## Setup

Pi:

```sh
cp pi/.env.example pi/.env   # fill it in
cd pi && docker compose up -d --build
tailscale serve --bg --https=8443 http://127.0.0.1:8090
```

Password hash for `LOGIN_PASSWORD_HASH`:

```sh
python3 -c "import hashlib,os,getpass; s=os.urandom(16); print(s.hex()+':'+hashlib.pbkdf2_hmac('sha256',getpass.getpass().encode(),s,600000).hex())"
```

Desktop:

```sh
install -Dm700 desktop/remote-power-agent.py ~/.local/bin/remote-power-agent.py
install -Dm600 desktop/agent.env.example ~/.config/remote-power/agent.env   # fill it in
# put the shared token in ~/.config/remote-power/token
cp desktop/remote-power-agent.service ~/.config/systemd/user/
systemctl --user enable --now remote-power-agent
```

Autologin on remote start (optional, SDDM):

```sh
sudo install -Dm755 desktop/remote-play-autologin /usr/local/bin/remote-play-autologin
sudo install -Dm644 desktop/autologin.conf.example /etc/remote-play/autologin.conf   # fill it in
# put the shared token in /etc/remote-play/token (mode 600)
sudo cp desktop/remote-play-autologin.service /etc/systemd/system/
sudo systemctl enable remote-play-autologin
```

## Assumptions

Written for one specific setup: Raspberry Pi with Debian, desktop on Arch-based Linux with Hyprland, Quickshell, SDDM, an AMD GPU and Sunshine for Moonlight. Display modes and sensor names are set at the top of the agent.
