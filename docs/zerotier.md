# ZeroTier beta

**UCG Fiber · private IPv4 networks only.** ZeroTier is available in the separate beta store on compatible gateways with an installed manager. Stable installs and automatic updates skip it.

## Connect

1. Run `unifistore`. Open **Preferences → Beta releases → Enable**.
2. Select **ZeroTier → Install beta** after entering the 16-digit network ID from [ZeroTier Central](https://central.zerotier.com/). Use a trusted private network with a private IPv4 subnet that differs from your LANs and VPNs.
3. In Central, authorize the **Member ID** shown on the gateway. Assign one private IPv4 address. Choose **Refresh status** in the store.
4. From another authorized member, ping the displayed ZeroTier IP. No LAN service is shared yet. **Private IPv4 ready** describes the address on this device. Test reachability from the other member, especially after changing permissions.

The store never asks for a Central password or API token. The gateway needs outbound UDP, TAP, legacy iptables, isolated user and network namespaces and glibc 2.38 or newer. Leave the security settings of UniFi OS in place if setup stops.

## Reach one LAN service

Select **Share a LAN service**. Enter the remote member’s 10-digit node ID, the LAN device’s reserved IPv4 address and its service port. Confirm the displayed TCP and UDP permission.

In Central, add the **Destination** and **Via** shown in the menu under **Managed Routes**. For example, a server at `192.168.30.20` uses destination `192.168.30.20/32` via the gateway’s **ZeroTier** address. On the remote client, accept managed routes and open the server by its LAN address and selected port.

- Choose a trusted member on a network you administer. Keep Ethernet bridging off and use Central rules to restrict members. The local rule checks the peer’s standard virtual MAC. A bridged or spoofed source is outside this trust model.
- The service sees traffic from the gateway. Use application authentication. Other devices, ports and router administration stay closed. Exit routing, whole subnets, broadcast discovery, IPv6 and managed DNS are outside this beta.
- Keep the remote LAN distinct from the target LAN. The permission is tied to the gateway’s assigned ZeroTier address. If it changes, stop sharing, delete the old route in Central and review the service before sharing again.

## Stop or remove

**Stop sharing this service** removes access on the gateway. Delete the managed route in Central as well. **Pause** keeps the identity and settings. **Disable beta releases** also pauses the member. Re-enabling the beta store leaves it paused until you choose **Resume**.

**Remove ZeroTier** deletes the local beta and identity. Remove the member and route in Central. To change networks, remove and reinstall. Remove the beta before rolling back to a manager without beta support. Deleting the last stable app also deletes the manager and its beta data.

If the local beta archive is damaged, disable beta releases to stop it without running the damaged copy. Enable betas again and choose **Remove damaged beta** to erase the local identity.

## How it works

The store verifies a separate, pinned pre-release and downloads [ZeroTier One](https://www.zerotier.com/download/) and [pasta](https://packages.debian.org/trixie/passt) directly from their publishers. Only the verified executables are used. The gateway package database, DNS, DHCP, routing tables and firewall configuration stay intact.

The client runs as an unprivileged user in a separate network namespace. Its control API and the optional TCP listener stay inside that namespace. Sharing uses the gateway’s built-in `systemd-socket-proxyd` for the one TCP destination and a private forwarding rule for UDP. The store checks the private network and IPv4 assignment before enabling either path.

An active installation can restart from its verified local files after a reboot. A paused beta stays stopped.

[ZeroTier authorization](https://docs.zerotier.com/start/) · [Managed routes](https://docs.zerotier.com/route-between-phys-and-virt/) · [Back to maintenance](maintenance.md#try-a-beta)
