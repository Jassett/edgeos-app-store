# Technitium DNS beta

**UCG Fiber only.** An installed store is required. Technitium runs independently of the stable apps. This beta is for DNS filtering on a trusted LAN. DHCP, VPN clients and the gateway’s own DNS settings stay unchanged.

## Start

1. Run `unifistore` and choose **Preferences → Beta releases → Enable → Technitium DNS**.
2. Select your LANs and choose **Install beta**. Start with one trusted network. Guest networks are excluded. The first network is required for the dashboard.
3. Save the **admin** password shown once. Open the displayed HTTPS address on port **15443** from the first LAN. Compare the certificate fingerprint to the one in the menu before signing in.
4. Test from a client. Its DNS server should be its own gateway on port **53**. Check any other servers advertised by DHCP or IPv6. Clients using a different resolver or encrypted DNS can bypass filtering.

**Already using AdGuard Home?** Leave it active to keep your current setup. To switch, first choose **AdGuard Home → Remove DNS rules from port 53**. Your settings stay saved. Technitium starts with its own settings and the [StevenBlack hosts list](https://github.com/StevenBlack/hosts). It does not import AdGuard settings or automatically take over the port.

## What happens during a failure?

UniFi keeps its resolver on port 53. The store redirects requests from the chosen networks to port 8053 only after checking DNS. The supervisor checks one blocked name and one allowed name over both UDP and TCP. Keep **Any Address** blocking, the blocked name `dns-healthcheck.example.org` and the local zone `dns-positive.test` in place. These probes may appear in statistics.

A failed check removes the affected redirects. Until recovery, clients use native UniFi DNS without Technitium filtering or local records. Checks run every 15 seconds in normal operation and retry sooner after a fault. After three complete failures, the supervisor can restart a silent server once every five minutes. It respects a manual pause and does not restart a server just because you changed a filter. A few requests can time out during detection. The probes test local DNS and filtering, not the availability of every upstream or block list. Native DNS must also work.

IPv4 and eligible IPv6 networks are checked separately. Changed IPv6 prefixes stay on UniFi. The store can retry the original addresses after boot. To change the network selection, remove the beta and install it again.

## Pause or remove

- **Pause and restore UniFi DNS** keeps the account and settings. Turning off betas also pauses the service. To restart, enable betas and choose **Resume and check DNS**.
- **Remove Technitium** deletes the server, its private runtime and all its data. Export settings from the dashboard first. To switch back to AdGuard, re-enable port 53 in AdGuard after pausing or removing Technitium.
- Remove this beta before rolling back to a store without Technitium support. Removing the last stable app also removes the store and its beta data.

## Limits

The store verifies separate downloads of [Technitium DNS Server](https://technitium.com/dns/), the [ASP.NET Core runtime](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) and [pasta](https://packages.debian.org/trixie/passt). It checks available RAM, at least 384 MiB of free storage, TAP, namespaces, the legacy firewall tools and glibc 2.38 or newer. Keep the UniFi security settings intact if a check fails.

The server runs without host administrator privileges in its own network namespace. Only the DNS ports and the HTTPS dashboard above are forwarded. Outbound access is limited to public DNS, DNS over TLS and HTTPS. Private forwarders, DHCP, extra listeners and third-party extensions are outside this beta. The store reserves memory for UniFi and gives the server a limit of 192–384 MiB based on available RAM at startup. The supervisor runs separately with a 52 MiB limit. Setup can wait up to 20 seconds at each memory check. If RAM is still low, try again when the gateway is less busy. The beta menu shows current server memory use and the limit. Large lists can exceed it and trigger a restart. Allow the server time to save dashboard changes before stopping it.

The store’s stable automatic updates skip this beta. Technitium checks its configured list every 24 hours.

[Back to maintenance](maintenance.md#try-a-beta)
