# UniFi App Store

Install **one app at a time** on your UniFi gateway. Already installed? [Update from the menu](#update-unifi-app-store).

[Latest stable](https://github.com/jcastro/unifi-app-store/releases/latest)  [![Installer checks](https://github.com/jcastro/unifi-app-store/actions/workflows/checks.yml/badge.svg?branch=main&event=push)](https://github.com/jcastro/unifi-app-store/actions/workflows/checks.yml)

![UniFi App Store terminal tour showing how to find beta apps, choose AdGuard Home networks, share a routed subnet through Tailscale and manage automatic updates](https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/menu-tour.gif)

## Quick start

Back up UniFi and [check compatibility](COMPATIBILITY.md) first. UniFi Network must run on the gateway. This community installer runs as root and may affect your warranty.

**1.** Open **UniFi Network → Devices → your gateway → Settings → Debug**. SSH can stay off.

**2.** Paste this command and press **Enter**.

```sh
( installer=$(curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 60 https://raw.githubusercontent.com/jcastro/unifi-app-store/v1.8.9/install.sh) && bash -c "$installer" )
```

**3.** Choose an app, review its options and select **Continue → Install**.

Use **↑ ↓** to move, **Space** to toggle, **Tab** to jump to Continue and **Enter** to select.

## Tested gateways

| Gateway | UniFi OS | UniFi Network |
| --- | --- | --- |
| [UCG Fiber](TESTING.md#ucg-fiber-results) | 6.1.12 | 11.1.65 |
| [UCG Fiber](TESTING.md#ucg-fiber-results) | 6.0.19 | 11.1.61, 11.1.65 |
| [UniFi Express 7 (UX7)](TESTING.md#unifi-express-7-results) | 5.2.17 | 10.6.111 |

The Express 7 passed isolated tests only.

### Update tests on the UCG Fiber

| Update | From → To | App Store | Result |
| --- | --- | --- | --- |
| UniFi Network | 11.1.61 → 11.1.65 | 1.6.1 | ✅ Apps stayed running |
| UniFi OS | 6.0.19 → 6.1.12 | 1.7.11 | ✅ Apps restarted automatically |

Both updates kept the store and app settings. [Test results and downtime](TESTING.md#ucg-fiber-results) · [Recovery guide](docs/recovery.md#after-a-restart-or-firmware-upgrade)

## Catalog · 5 stable apps and 2 betas

| App | Type | Getting started |
| --- | --- | --- |
| 🛡️ [AdGuard Home](https://github.com/jcastro/unifi-app-store/blob/main/docs/installation.md#adguard-home) | DNS | Block ads on one device. Type **a**, press **Enter** and choose **Test on this computer only**. |
| 🔗 [Tailscale](https://github.com/jcastro/unifi-app-store/blob/main/docs/tailscale.md) | VPN | Use Tailscale or Headscale. Share a LAN, a [network behind another router](docs/tailscale.md#networks-behind-another-router) or an exit node. |
| 📺 [Movistar Triple VLAN](docs/movistar.md) | ISP | **Experimental · Spain.** Requires Movistar Internet on VLAN 6. Choose TV, phone or both. |
| 🔀 [StopLiga](docs/stopliga.md) | VPN | Send affected IPs through an existing UniFi VPN. Requires a local UniFi API key. |
| 🌐 [NetBird](docs/netbird.md) | VPN | Choose NetBird Cloud or your own server. Start with **Client only** or share resources as a routing peer. |
| 🔎 [Technitium DNS](docs/technitium.md) **Beta** | DNS | Filter selected networks on a UCG Fiber. Only one app can filter port 53. |
| 🌍 [ZeroTier](docs/zerotier.md) **Beta** | VPN | Join a private IPv4 network on a UCG Fiber. LAN sharing is optional. |

Select an installed app to manage its settings or remove it. [Beta apps](docs/maintenance.md#try-a-beta) appear directly in **Apps** on supported gateways. Choose **Install beta** to confirm.

**AdGuard** selects all eligible networks by default and adds [IPv6 DNS](docs/installation.md#ipv6-dns) automatically where supported. Guests can reach the login screen if UniFi allows it. Save the dashboard URL and password during setup. Using [AdGuard Home Sync](docs/recovery.md#adguard-home-sync)? Keep the DNS test rule and local access settings.

[Suggest another app](https://github.com/jcastro/unifi-app-store/issues/new?title=App+suggestion+%C2%B7+) · [Add an app](ADVANCED.md#add-an-app)

## Update UniFi App Store

By default, the store and installed stable apps check for updates every 24 hours and install them automatically.

Reopen the menu from **Debug** or SSH on your gateway.

```sh
unifistore
```

If the shortcut is unavailable, run `/data/ucg-fiber/current/open`.

- **Turn updates on or off** — Choose **Preferences → Automatic updates → Enable** or **Disable**. Beta apps stay out of automatic updates.
- **Update now** — Choose **Maintenance → Check for store updates → Update**. StopLiga and Movistar update with the store. To update AdGuard Home, Tailscale or NetBird now, open the app and choose **Check for updates**.
- **Coming from 1.7.7 or earlier with StopLiga or Movistar?** Run [Quick start](#quick-start) once and choose **Updates → Update and keep selected apps and data**. If the two old settings differed, enable automatic updates after upgrading.

Your apps and settings stay in place. Services may restart briefly. [See the update menu](https://github.com/jcastro/unifi-app-store/blob/main/docs/maintenance.md#update-the-manager).

[Visual guide](https://github.com/jcastro/unifi-app-store/blob/main/docs/README.md) · [Recovery](https://github.com/jcastro/unifi-app-store/blob/main/docs/recovery.md) · [Test results](TESTING.md#gateway-results) · [Report a result](https://github.com/jcastro/unifi-app-store/issues/new?template=gateway-test.yml) · [Changelog](https://github.com/jcastro/unifi-app-store/blob/main/CHANGELOG.md)

## But can it run DOOM?

Remember the five letters that made you invincible in ’93? The app list does.

<img src="https://raw.githubusercontent.com/jcastro/unifi-app-store/main/docs/screenshots/terminal-gameplay.gif" width="640" alt="A player moves through the first level of Freedoom in the UniFi App Store terminal">

## YouTube videos

<a href="https://www.youtube.com/watch?v=pc4fJRRQOwQ">
  <img src="https://i.ytimg.com/vi/pc4fJRRQOwQ/maxresdefault.jpg" width="640" alt="Watch Jonatan Castro install AdGuard Home and Tailscale on a UniFi gateway on YouTube (Spanish)">
</a>

▶ **[Install AdGuard Home and Tailscale on a UniFi gateway](https://www.youtube.com/watch?v=pc4fJRRQOwQ)** · Jonatan Castro · Spanish

[04:05 Open the store](https://www.youtube.com/watch?v=pc4fJRRQOwQ&t=245s) · [05:26 Install AdGuard Home](https://www.youtube.com/watch?v=pc4fJRRQOwQ&t=326s) · [09:18 Set up Tailscale](https://www.youtube.com/watch?v=pc4fJRRQOwQ&t=558s)
