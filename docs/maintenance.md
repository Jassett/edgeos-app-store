# Apps and updates

Open Debug or local SSH and run the installed menu. It works offline.

```sh
unifistore
```

If the name is taken, the gateway is read-only or you have an older version, run `/data/ucg-fiber/current/open` instead. Setup and manager updates leave existing commands alone.

## Add another app

Choose an **Available** app, review its settings and select **Install**. The local menu sets up one app at a time. Existing apps keep running. AdGuard Home and Tailscale downloads need internet access.

![Add an app](screenshots/add.png)

## Manage installed apps

Select an **Installed** app to open its settings. **Esc** goes back in interactive menus and cancels confirmations. In the catalog it clears a search without quitting. Use **q** or **Exit** to quit. When the terminal reports a new size, the menu adjusts without losing your selection.

Removal options appear in red when colors are enabled. Confirmations start on **Cancel**. Deleting the last app also removes the manager.

On UniFi Debug consoles that report no size, the menu measures the screen when it opens. Reopen `unifistore` if that console changes size. If the console does not respond, use the numbered options.

![Installed apps](screenshots/menu.png)

| Task | Menu |
| --- | --- |
| Check installed services | **Status and diagnostics** |
| Show versions, warnings and technical results | **Status and diagnostics → Details** |
| Find the dashboard URL | [AdGuard Home](screenshots/adguard-menu.png) → **Dashboard URL and sign-in** |
| Pause filtering and keep the dashboard | **AdGuard Home → Remove DNS rules from port 53** |
| Resume filtering | **AdGuard Home → Enable DNS for configured networks** |
| Check routes | [Tailscale](screenshots/tailscale-menu.png) → **View status and advertised routes** |
| Check TV and phone setup | [Movistar Triple VLAN](movistar.md) → **Check network setup** |
| Check the VPN policy | [StopLiga](stopliga.md) → **View policy and status** or **Sync now** |
| Update one app | **AdGuard Home** or **Tailscale** → **Check for updates** → **Update** |
| Switch daily software updates on or off | **Preferences → Automatic updates → Enable** or **Disable** |

The UniFi cloud checks test connectivity. Confirm the site in [Site Manager](https://unifi.ui.com/).

Update AdGuard blocklists in the dashboard. Use the gateway menu to update the app itself.

## Change DNS networks

Select **AdGuard Home → Change DNS networks**. Toggle configured sources with **Space**, then **Continue → Apply**. To add a new source, back up your settings and reinstall AdGuard.

Keep the selection unchanged to [check DHCP](installation.md#check-dns-before-changing-dhcp) without applying changes. Manage [Tailscale DNS](tailscale.md#dns) separately.

## Change dashboard access

Open **AdGuard Home → Change dashboard access**. Enter a network number, an IPv4 address or `?` to list devices. Combine entries with commas, such as `1,E3`. Use `all` to allow eligible LANs, including guests where UniFi permits.

Keep a management device on the list. Reserve its IP and test from both allowed and excluded devices. Dashboard access does not change DNS filtering.

![Dashboard access](screenshots/access.png)

## Try a beta

On a UCG Fiber, open `unifistore` and choose **Preferences → Beta releases → Enable**. This opens a separate menu. Select a preview to check GitHub, then choose **Run beta** or **Cancel**. If no compatible release exists, nothing runs.

- **Store and installer** runs a separate copy of the wizard for up to 15 minutes. It uses sample networks and has no network access. Even if you confirm installation, your gateway stays unchanged.
- **NetBird** can connect to a real test network for up to 60 minutes. It does not replace an installed client.

Use **Client only** first, with a one-off setup key for an isolated test group. If an existing NetBird client provides your access, leave it running and skip the test. The preview refuses to replace it. **Routing peer** can grant access through the gateway. [Read the test guide](https://github.com/jcastro/unifi-app-store/releases/tag/netbird-v0.1.0-beta.1) before trying it.

Keep the terminal open. Choose **Stop and remove** and delete the test peer in NetBird. The temporary client expires after 60 minutes. A disconnected terminal may leave it running until then. To end the test early, run `systemctl stop uas-netbird-preview.service` in another administrator terminal.

Press **Esc** to return to the stable store. Choose **Preferences → Beta releases → Disable beta releases** to turn previews off. This preference does not stop a running session. Beta releases are off by default. They do not replace the store or appear in installed app profiles.

## Update the manager

Open `unifistore` and choose **Preferences → Automatic updates**. Select **Enable** or **Disable**. The menu refreshes and shows the saved setting for the store and all installed apps.

- **On** (default for new installations) checks for and installs verified stable releases every 24 hours. StopLiga and Movistar ship with the store. AdGuard Home and Tailscale come from their vendors. Major version changes require review.
- **Off** keeps manual updates available. DNS filtering, AdGuard list refreshes, StopLiga policy checks and offline recovery keep working.
- **Upgrading from 1.7.7 or earlier** with StopLiga or Movistar requires one run of [Quick start](../README.md#quick-start) and **Updates → Update and keep selected apps and data**. If the old settings differed, automatic updates start off. Choose **Enable** to opt in. Adding an app or running Repair keeps the current setting.
- **Manual update** — Choose **Maintenance → Check for store updates → Update**. For AdGuard Home or Tailscale, choose the app and select **Check for updates**.

The installer verifies the package before stopping services. Changes to the menu alone keep apps running. An app restart may briefly interrupt service. UniFi can answer DNS queries without filtering while AdGuard restarts. Check DNS, the dashboard, Tailscale and Site Manager afterward.

A manual rollback turns automatic updates off for everything so the rejected version stays uninstalled. Re-enable them when ready.

When running the downloaded installer, choose **Maintenance → Update and keep selected apps and data** to install that version. Older installations show this option under **Updates**.

### Upgrading an older DNS redirect

<details>
<summary>Only for the retired Tailscale DNS integration or version 1.4.13 and earlier</summary>

Back up first. Run the [installer](../README.md#quick-start) and choose **Updates → Update and keep selected apps and data**.

An active legacy redirect blocks automatic upgrades. Choose **Cancel** to keep it. **Remove and update** permanently removes the redirect even if the update fails. Tailscale may restart. Account DNS stays unchanged, but remote queries may bypass AdGuard. Test remote filtering separately.

</details>

## Remove an app

Back up first. Select the app and confirm **Delete**. This erases its active data and disables rollback. Other apps and separate backups remain. Remove old Tailscale devices separately in [Machines](https://login.tailscale.com/admin/machines).

Deleting the last app removes the manager. The catalog stays open until you quit. Afterward use [Quick start](../README.md#quick-start).

To keep all settings, choose **Maintenance → Uninstall… → Uninstall and keep data**. This removes the shortcut. Run `/data/ucg-fiber/current/open` and select **Saved data → Restore saved apps and settings** to bring it back with your apps.

[Recovery](recovery.md) · [Visual guide](README.md)
