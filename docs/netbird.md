# NetBird

Use [NetBird](https://github.com/netbirdio/netbird) on an ARM64 gateway with NetBird Cloud or a self-hosted management server. The store leaves UniFi DNS, DHCP, routing tables and firewall rules in place.

## Connect

1. Run `unifistore` and choose **NetBird**. After an upgrade from 1.7, select **Load setup** if prompted. Choose **NetBird Cloud** or enter the HTTPS address of a trusted self-hosted server. Choose **Link later** to install without starting a client.
2. Start with **Client only**. Choose **Install**, then enter a [one-off setup key](https://docs.netbird.io/manage/peers/register-machines-using-setup-keys) from your dashboard. The prompt hides the key. Use a group with limited access.
3. Open **NetBird → View connection**. Approve the new peer in your dashboard if required. The peer name starts with `unifi-gateway`.

| Role | What it does |
| --- | --- |
| **Client only** | Local software on the gateway can use a TCP SOCKS5 proxy at `127.0.0.1:11080`. LAN devices keep their existing routes. |
| **Routing peer** | Also lets authorized peers reach resources or use an exit node through this gateway. Review existing group policies **before** switching. Assign the peer, resources and policies in the [NetBird dashboard](https://app.netbird.io/) or on your own server. |

The client runs in [userspace](https://docs.netbird.io/use-cases/cloud/netbird-on-faas). It does not import routes, take over DNS, expose gateway services or enable NetBird SSH, VNC or remote jobs. For routing, test access from a second peer and confirm that destinations outside your policy stay private.

## Manage or remove

- **Pause** stops the client and keeps the identity. **Resume** reconnects it. **Change role** keeps the same peer.
- **Clear local peer** removes the local identity. Delete the old peer in your dashboard too. Use **Link NetBird** with a fresh key to switch servers.
- **Check for updates** uses stable upstream binaries. The [store update preference](maintenance.md#update-the-manager) also covers NetBird.
- **Delete** removes the local app and its data. Make sure you have another way to reach the gateway first.

## If setup stops

Use local access. Check the server certificate, gateway clock, peer approval and setup key. If a link was interrupted, clear the local peer before trying again. The installer leaves existing NetBird clients and occupied ports alone. It uses UDP 51831, the local proxy and a reserved local DNS address on 15053 instead of port 53. No WAN port forward is required.

The old temporary preview cannot be upgraded in place. End the preview, remove its test peer in the dashboard and install from the regular catalog.
