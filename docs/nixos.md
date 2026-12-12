# A NixOS router

A Linux router that runs NixOS is read by the `linux` [discovery plugin](discovery.md#plugins), over SSH, as an [OpenWrt](openwrt.md#discovery-plugin) router is. The flake has a module for the router's side, `nixosModules.router`: it makes the login the plugin uses, which can run nothing but the plugin's read.

To run ipv6ddns itself on NixOS, see [on NixOS](installation.md#on-nixos).

## The router

Give ipv6ddns a key of its own, and the router its public half:

```
ssh-keygen -t ed25519 -N '' -C ipv6ddns -f router_key
```

```nix
{
  inputs.ipv6ddns.url = "github:miguelangel-nubla/ipv6ddns";
  # The module takes the router's own packages: this keeps a second nixpkgs out of the lock.
  inputs.ipv6ddns.inputs.nixpkgs.follows = "nixpkgs";

  outputs =
    { nixpkgs, ipv6ddns, ... }:
    {
      nixosConfigurations.router = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          ipv6ddns.nixosModules.router
          {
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
| `enable` | Make the login, and turn on OpenSSH's server, unless it is turned off elsewhere |
| `authorizedKeys` | The public keys of the ipv6ddns instances that read the router |
| `from` | The addresses, or networks as `192.168.1.0/24`, the keys are taken from: of the machines ipv6ddns runs on. Default: any |
| `user` | The user they log in as. Default: `ipv6ddns-router`, which the module makes |

- **The login can only read.** Each key runs the plugin's read, whatever command it sends, with no shell, terminal or forwarding: OpenSSH's `command=` and `restrict`.
- **`from` keeps a key to the machines of ipv6ddns**, OpenSSH's `from=`: a key copied elsewhere is refused before it runs anything. Write addresses or networks: a host name would match only with sshd's `UseDNS`, which is off. When the plugin's `address` is a name that resolves to IPv6 too, list the machine's IPv6 address as well: ipv6ddns then connects over IPv6 first.
- **Kea's leases need root.** NixOS runs Kea as a dynamic user, whose files only root reads. The user of the module reads the neighbors and dnsmasq's leases. To read Kea's too, set `user = "root"`: root's key can then still run only the read.
- **The flake follows `main`**, the latest release, as on [NixOS](installation.md#on-nixos). The lock pins a commit until you update it.
- **The firewall** must let the machine of ipv6ddns reach the router's SSH port.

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

The keys are in the [configuration reference](reference/configuration.md#type-linux). The router's `host_key`, from a trusted network:

```
ssh-keyscan 192.168.1.1 | ssh-keygen -lf -
```

What it reads:

- **The neighbor table**, `ip neigh`: the hosts of every network the router is on, its VLANs included. A router that holds a VRRP address of a network, with keepalived, has that network's hosts in its table while it is the master: read each router of the group, so that the hosts are found whichever is.
- **The router's own addresses**, `ip -o addr`, each at its interface's MAC: told only to a plugin with [`own_addresses`](discovery.md#the-routers-own-addresses). With them go the IPv6 [networks](discovery.md#networks) of the router's interfaces. A WireGuard or PPPoE interface has no MAC: give it a virtual one there.
- **The DHCP leases**: dnsmasq's, `/var/lib/dnsmasq/dnsmasq.leases`, and Kea's, `/var/lib/kea/dhcp4.leases` and `dhcp6.leases`, where NixOS keeps them. Their names become the hosts' [names](discovery.md#names). A file that isn't there is no error. systemd-networkd's DHCP server keeps no file that the plugin reads.

A router has in its table only the hosts that sent through it lately: a host that speaks only within its own network, as a switch on a network for management, may not be there. The plugin takes only the neighbors the router confirmed lately, so a host is found while it speaks through the router.
