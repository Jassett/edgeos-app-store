# Setup and troubleshooting

| What do you need? | Where to start |
| --- | --- |
| Check your gateway | [Requirements](../COMPATIBILITY.md) · [What the installer changes](security.md) |
| Install your first app | [Step-by-step setup with screenshots](installation.md) |
| Manage an installation | [Add, update or remove apps](maintenance.md) |
| Fix a problem | [Check DNS, recover after a reboot or roll back](recovery.md) |

## App guides

- [AdGuard Home](installation.md#adguard-home) · [Check DNS](installation.md#check-dns-before-changing-dhcp) · [Restrict dashboard access](maintenance.md#change-dashboard-access)
- [Tailscale and Headscale](tailscale.md)
- [Movistar Triple VLAN](movistar.md)
- [StopLiga](stopliga.md)
- [NetBird](netbird.md)
- [Technitium DNS](technitium.md) · Beta
- [ZeroTier](zerotier.md) · Beta

<details>
<summary>Video chapters (Spanish)</summary>

[04:05 Open the store](https://www.youtube.com/watch?v=pc4fJRRQOwQ&t=245s) · [05:26 Install AdGuard Home](https://www.youtube.com/watch?v=pc4fJRRQOwQ&t=326s) · [09:18 Set up Tailscale](https://www.youtube.com/watch?v=pc4fJRRQOwQ&t=558s)

</details>

<details>
<summary>Try it without a gateway</summary>

Extract the [latest release ZIP](https://github.com/Jassett/edgeos-app-store/releases/latest). With Python 3.9 or later installed, run `sh setup.sh --demo-wizard` in the extracted folder. The preview uses sample data and stops before installation.

| Preview | Command |
| --- | --- |
| Add Tailscale after AdGuard | `sh setup.sh --demo-menu adguard` |
| Add AdGuard after Tailscale | `sh setup.sh --demo-menu tailscale` |
| See the Fiber catalog with stable and beta apps | `sh setup.sh --demo-menu` |
| Select dashboard clients | `sh setup.sh --demo-panel` |
| Review the Movistar menu | `sh setup.sh --demo-menu movistar` |
| Review the StopLiga menu | `sh setup.sh --demo-menu stopliga` |
| Try a sample app | `sh setup.sh --demo-wizard 3` |
| Search a larger catalog | `sh setup.sh --demo 20` |

</details>
