# A NixOS router

The `linux` [discovery plugin](discovery.md#plugins) reads a NixOS router over SSH, as it reads an [OpenWrt](openwrt.md#discovery-plugin) router. For the router's side, the flake has a module, `nixosModules.router`, which creates a login for the plugin that can run nothing but the plugin's read.

To run ipv6ddns itself on NixOS, see [on NixOS](installation.md#on-nixos).

## The router

Generate a key for ipv6ddns, and give the router its public half:

```
ssh-keygen -t ed25519 -N '' -C ipv6ddns -f router_key
```

```nix
{
  inputs.ipv6ddns.url = "github:miguelangel-nubla/ipv6ddns/stable";
  # The module uses the router's own packages: this keeps a second nixpkgs out of the lock.
  inputs.ipv6ddns.inputs.nixpkgs.follows = "nixpkgs";

  outputs =
    { nixpkgs, ipv6ddns, ... }:
    {
      nixosConfigurations.router = nixpkgs.lib.nixosSystem {
        modules = [
          ipv6ddns.nixosModules.router
          {
            # hardware-configuration.nix sets this too, if it is in the list.
            nixpkgs.hostPlatform = "x86_64-linux";
            services.ipv6ddns-router = {
              enable = true;
              authorizedKeys = [ "ssh-ed25519 AAAA... ipv6ddns" ];
              from = [ "192.168.1.10" ];
            };
          }
        ];
      };
    };
}
```

| Option | |
|---|---|
| `enable` | Create the login, and turn on the OpenSSH server unless it is turned off elsewhere |
| `authorizedKeys` | The public keys of the ipv6ddns instances that read the router |
| `from` | The addresses or networks (such as `192.168.1.0/24`) of the machines ipv6ddns runs on; the keys are accepted only from these. Default: any |
| `user` | The user the keys log in as. Default: `ipv6ddns-router`, which the module creates |

- **The login can only read.** Whatever command a key sends, it runs the plugin's read, with no shell, terminal or forwarding (OpenSSH's `command=` and `restrict`).
- **`from` ties the keys to the ipv6ddns machines** (OpenSSH's `from=`): a key copied elsewhere is refused. Write addresses or networks, not host names, which would need sshd's `UseDNS`. If the plugin's `address` is a name that also resolves to IPv6, list the ipv6ddns machine's IPv6 address too, since it connects over IPv6 first.
- **Kea's leases need root.** NixOS runs Kea as a dynamic user whose files only root can read, so the module's user reads only the neighbors and dnsmasq's leases. To read Kea's too, set `user = "root"`; the key can still run only the read.
- **The flake follows `main`**, the latest release, as on [NixOS](installation.md#on-nixos). The lock pins a commit until you update it.
- **The firewall** must let the ipv6ddns machine reach the router's SSH port.

## The plugin

```yaml
plugins:
  router:
    type: linux
    every: 1m
    address: 192.168.1.1
    username: ipv6ddns-router
    identity_file: /secrets/router_key
    host_key: SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
```

The keys are in the [configuration reference](reference/configuration.md#type-linux). To get the router's `host_key`, run this from a trusted network:

```
ssh-keyscan 192.168.1.1 | ssh-keygen -lf -
```

What it reads:

- **The neighbor table**, `ip neigh`: the hosts on every network the router is on, its VLANs included. With keepalived, a router has a network's hosts in its table only while it is that network's master, so read every router in the group: the hosts are found whichever one is master.
- **The router's own addresses**, `ip -o addr`, each at its interface's MAC, with the IPv6 [networks](discovery.md#networks) of its interfaces. They are used only with [`own_addresses`](discovery.md#the-routers-own-addresses). A WireGuard or PPPoE interface has no MAC: give it a virtual one there.
- **The DHCP leases**: dnsmasq's, `/var/lib/dnsmasq/dnsmasq.leases`, and Kea's, `/var/lib/kea/dhcp4.leases` and `dhcp6.leases`, where NixOS keeps them. Their names become the hosts' [names](discovery.md#names). A missing file is not an error. systemd-networkd's DHCP server keeps no file the plugin can read.

The router's table holds only hosts that recently talked through it, and the plugin takes only neighbors the router confirmed recently. A host that talks only within its own network, such as a switch on a management network, may not be found.
