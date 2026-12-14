# Home Assistant integration

A `homeassistant` block makes ipv6ddns a device in Home Assistant. It uses the ESPHome integration, which every Home Assistant already has, so there's no custom integration to install. It works wherever ipv6ddns runs on the network: as the [app](../homeassistant/addon/DOCS.md), in Docker, or as a plain binary.

- **Home Assistant gets** each name's addresses, when the name was last updated, and whether that update has a problem. It also gets the number of hosts discovered, and a button that updates every name now.
- **ipv6ddns gets** the state of any entity, through a [`homeassistant` source](sources.md#types). For example, a router's WAN address sensor can give a name its A record, and the record follows the sensor as it changes.

## Setting it up

The block says two things: where the device listens, and how it gets its encryption key. Without either, ipv6ddns doesn't start.

With a key of your own:

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24      # the network Home Assistant is on, port 6053
homeassistant:
  listeners:
    - homeassistant
  key: ${file:homeassistant.key}      # your own: openssl rand -base64 32 > homeassistant.key
```

Or with a key that Home Assistant gives the device:

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24
homeassistant:
  listeners:
    - homeassistant
  key_provisioning: true              # Home Assistant gives the key, kept in homeassistant.state
```

- **`listeners`** are where Home Assistant connects: [listeners](resolver.md#listeners) whose entries are of the scheme `esphome://`. Give the network Home Assistant is on, as in the examples, or the machine's address on that network. The device then listens on the machine's addresses in that network, at port 6053, and announces itself on those interfaces alone. A port alone, `esphome://6053`, is every address of the machine, a public one too, if the machine is a router or has one. There's no default, because no address suits everyone: see [where it listens](#where-it-listens).
- **The key** is your own, or one that Home Assistant gives the device: see [the key](#the-key).

Home Assistant finds the device by mDNS. It appears as `ipv6ddns` under *Settings → Devices & services → Discovered*. When you add it, Home Assistant asks for your key. With `key_provisioning`, Home Assistant makes a key and gives it to the device instead, as it does for ESPHome devices.

Add the device by hand where mDNS doesn't reach, as across VLANs, or with `announce: false`: add the ESPHome integration with the address of ipv6ddns and its port, 6053 by default. On Windows, FreeBSD and NetBSD the device isn't announced, and is always added so.

The device is announced on the interfaces of the addresses it listens on, as they are: they are read again every 10 seconds, so a network that comes up after ipv6ddns starts, or an address that changes, is announced too.

Every key of the block is in the [reference](reference/configuration.md#homeassistant).

### The key

#### Your own: `key`

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24
homeassistant:
  listeners:
    - homeassistant
  key: ${file:homeassistant.key}
```

Make a key with `openssl rand -base64 32`, and put it in the configuration like [any secret](configuration.md#secrets): written there, read from a file as above, or read from the environment with `key: ${HOMEASSISTANT_KEY}`.

- **When you add the device**, Home Assistant asks for the key. Paste it.
- **The key is fixed.** From the start, the device only accepts connections that use it, and Home Assistant can't change it.
- **Nothing is written to disk**: no state file, and no lock file. That makes `key` the right choice in a container, which then needs no data volume, and for a configuration on a read-only file system.
- **The device's MAC comes from the key.** Home Assistant knows the device by that MAC for good, so a different key in the configuration is a different device to Home Assistant.

#### Given by Home Assistant: `key_provisioning: true`

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24
homeassistant:
  listeners:
    - homeassistant
  key_provisioning: true
```

**When you add the device**, Home Assistant makes a key and gives it to the device. The device keeps the key, and from then on only accepts connections that use it. Only a client that has the key can change it. Home Assistant does so when you delete the device there: the device is left without a key, ready to be added again.

**The state file** is what's written to disk: `homeassistant.state`, in the [state folder](configuration.md#state), which is `state`, beside the configuration, unless `state_dir` gives another.

- It holds the device's identity, which is made at the first start and which the device's MAC comes from. It also holds the key, once Home Assistant has given it.
- It's written when the identity or the key changes, and only its owner can read it.
- Beside it is an empty lock file, `homeassistant.state.lock`. The instance holds the lock while it runs, because each instance needs [a state file of its own](#several-devices).
- ipv6ddns must be able to write the state file. If it can't make the file, it doesn't start, and says why.
- In a container, the file goes with the container unless its folder is a volume. The device is then a new one every time. Give the device a `key` instead.

**Before it has its key**, the device accepts connections without one, so that Home Assistant can give it one. Those connections see the device's entities, but the device ignores their button presses and the states they send. So nobody can give a `homeassistant` source an address that way. These connections also don't count as Home Assistant being connected, which is what the sources wait for. When Home Assistant gives the key, the device ends the connection without it, and Home Assistant connects again with the key.

If someone else gives the device a key first, Home Assistant asks you for the key when you add the device. Delete the state file, restart ipv6ddns, and add the device again.

**Deleting the state file**, with ipv6ddns stopped, makes the device a new one at the next start, with another MAC and no key. Home Assistant discovers it as a new device. The old device stays in Home Assistant, unavailable, until you delete it.

#### Neither, or both

Give exactly one of `key` and `key_provisioning: true`. Each of the two others is an error at the start:

```
homeassistant.key: it is missing, and so is key_provisioning: the device needs its key in one of two ways. key: your own, made with openssl rand -base64 32, written here or read from a file or the environment, as ${file:homeassistant.key}. Or key_provisioning: true: Home Assistant gives the key when it adds the device, and it is kept in homeassistant.state of the state folder
```

```
homeassistant.key: it is there, and so is key_provisioning: write one of the two: your own key, or the one Home Assistant gives the device
```

Without the `homeassistant` block there's no device, and no error.

### Several devices

Each instance with a `homeassistant` block is a device of its own. Two instances are two devices to Home Assistant, each with its own entities and key, whether they run on one machine or on two machines of the same network. Each instance needs settings of its own:

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24:6054    # its own port, when both run on one machine
homeassistant:
  listeners:
    - homeassistant
  name: ipv6ddns-guests                  # its own name on the network
  key_provisioning: true
state_dir: guests                        # its own state folder, when both are in one folder (or its own key)
```

**Its own name.** Every instance is called `ipv6ddns` by default, and Home Assistant knows a device on the network by its name. Two instances that announce the same name would look like one device, at the port of whichever answered last, and that device would vanish when either instance stops.

So before it announces itself, ipv6ddns looks for a second and a half for a device that is already announced with its name, or with its MAC under another name. If it finds one, it logs an error and doesn't announce itself, and the first device is left as it was. The instance still runs and updates names. It also accepts Home Assistant's connections, if you add it by address.

**Its own port**, on one machine. When two instances have the same port, the one started second doesn't start.

**Its own identity.** The device's MAC, by which Home Assistant knows it for good, comes from the `key`, or from the state file with `key_provisioning: true`. So each instance needs its own `key`, or its own state file: the file is always `homeassistant.state` in the [`state_dir`](configuration.md#state), so two configurations in one folder each need a `state_dir` of their own. While it runs, an instance holds its state file, with a lock file beside it. Another instance with the same file doesn't start, and says which file.

Each instance announces itself separately, under its own name. An instance that stops only withdraws its own announcement.

The check for another device has limits. It happens at start, on the interfaces the device announces itself on. So two instances started at the same moment don't see each other. Neither do two instances that mDNS doesn't reach between.

A configuration copied whole to a second machine, with its `key` or its state file, has the same name, MAC and port there. Nothing tells the two apart, and Home Assistant sees one device at two addresses. Give the copy its own name and key.

### Where it listens

`homeassistant.listeners` is required. The device listens only on the `esphome://` entries of those listeners, and announces itself on the interfaces that have their addresses. That way Home Assistant connects to an address it can reach.

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://10.2.3.0/24
homeassistant:
  listeners:
    - homeassistant
  key: ${file:homeassistant.key}
```

An entry is one of these, as every listener's is (see [listeners](resolver.md#listeners)):

- **A network**, as above. The device listens on the machine's addresses in that network, and follows them as they change. Use a network on a router, and on any machine that has a public address or is on networks Home Assistant isn't on, such as a container attached to several networks.
- **An address**, such as `esphome://10.2.3.4`, or a host name. The device listens on just that one.
- **A port alone**, such as `esphome://6053`. The device listens on every address of the machine. That's fine for a machine on a single network, like the app's, whose machine is Home Assistant's own. On a router, though, every address includes the internet side. With `key_provisioning: true`, anyone who reaches the port before Home Assistant adds the device could give it a key first.

Without `listeners`, ipv6ddns doesn't start:

```
homeassistant.listeners: it is missing: write the listeners where Home Assistant connects to the device, each one of listeners:, whose entries are as esphome://192.168.1.0/24, the network Home Assistant is on
```

An entry without a port is at 6053. The device announces the port it listens on: with `esphome://10.2.3.4:7000`, Home Assistant finds it at 7000. The device can announce only one port: with entries of several, it announces the lowest, and the log says so once.

If two networks share one wire, such as two macvlan networks on one bridge, an announcement on either reaches Home Assistant's mDNS. List only the network Home Assistant can connect to.

## The entities

| Entity | |
|---|---|
| *name* addresses | The name's current addresses, separated by commas |
| *name* last update | When the name's records were last updated |
| *name* update | A problem, when the name's last update failed |
| Discovered hosts | How many hosts discovery knows |
| Rogue router advertisement, Rogue DHCP server, Spoofed address, Address conflict | A problem of each kind of [alarm](alerts.md), on while one of it goes on |
| Last alarm | The last alarm's kind and what was seen, with `(ended)` once it did, or `none` |
| Update now | A button that sends every name's addresses to its provider again, now, whether or not they changed. A zone that is updating a name when it is pressed sends them once that update is over. A name that has had no address since ipv6ddns started is left as it is |

*name* last update, *name* update and Discovered hosts are in the Diagnostic category, so Home Assistant shows them apart from the addresses.

Discovered hosts, the alarms and Update now are of the device itself. The alarms' entities are there while the [guard](alerts.md) runs. A zone's names are of a device of the zone's, which Home Assistant shows linked to it ("via ipv6ddns"): of a zone `lan`, a device "ipv6ddns lan", or, if you set `friendly_name`, that name and the zone. Home Assistant knows an entity by its device and its name, so a name that is in two zones is two entities, one on each zone's device.

A Home Assistant state holds 255 characters, about six full IPv6 addresses. When a name has more addresses than fit, the state has the first ones, and then a count of the rest, such as `+3 more`.

*name* is the name's domain, such as `www.example.com`. Home Assistant builds an entity's id from its device's name and the entity's name: of a zone `lan`, `sensor.ipv6ddns_lan_www_example_com_addresses`, `binary_sensor.ipv6ddns_lan_www_example_com_update`.

So when a name's domain changes, because you changed its host name or its zone in the configuration, Home Assistant sees new entities. The old ones stay unavailable until you delete them.

A zone whose provider tells its name, as Route 53 does, has its names' entities once ipv6ddns has asked it.

Home Assistant reads the list of entities only when it connects. So that it is never let go for a new one, the list doesn't grow while Home Assistant is connected: a name that appears meanwhile, such as one a template or a DHCP server gives, gets its entities at Home Assistant's next connection, as after a restart of Home Assistant or of ipv6ddns, or a reload of the integration. The exception is the first minute after ipv6ddns starts: Home Assistant connects again within seconds of it, before the names are known, so then the list grows as they come, at most once every 10 seconds, and Home Assistant connects again each time. A zone's device is there from the start, with names or not, so that Home Assistant never removes it, or the entities on it that you turned on. A name's entities are added turned off: turn on those you want. An entity is never taken away while ipv6ddns runs. When its name goes, its state is unknown until the name comes back.

Inside, the device knows an entity by the zone, as the configuration calls it, and the name in full, such as `cloudflare_www_example_com_addresses`. Two names can give the same id, like `a-b.example.com` and `a.b.example.com` of one zone. Each then gets a hash added, such as `cloudflare_a_b_example_com_1f0c2a9e_addresses`. They stay two entities.

## An entity's addresses

A `homeassistant` source takes its addresses from the state of an entity, or from one of the entity's attributes. A task that lists the source gives those addresses to its names:

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24
homeassistant:
  listeners:
    - homeassistant
  key: ${file:homeassistant.key}
sources:
  router-wan:
    type: homeassistant
    entity: sensor.router_wan_ip      # or its attribute: attribute: wan_ip
tasks:
  home:
    sources:
      - router-wan
    names:
      cloudflare:
        - home
zones:
  cloudflare:
    provider: cloudflare
    token: ${CLOUDFLARE_TOKEN}
    zone: example.com
    ttl: 5m
```

The state is one or more addresses, separated by commas, semicolons or spaces. When the state changes, the source has the new addresses at once, in place of the old ones. An empty state means the source has no addresses, and the old ones go at once, as they do for a [command](sources.md#runs) that prints nothing.

Nothing else takes the addresses away. Home Assistant sends a state only when it changes, so one that stays the same for weeks is kept for weeks. The source has no `lifetime`.

While Home Assistant restarts, the source waits. The source waits in each of these cases:

- Home Assistant isn't connected. The report shows the source waiting for Home Assistant, and for how long.
- The entity is `unknown` or `unavailable`, or its attribute is `None`. Entities are in that state until their integration is up.

Waiting isn't a failure. The addresses stay, however long it lasts, and the log says when the wait starts and when it ends, at info level. Home Assistant sends every state again each time it connects, so a state that changed while it was away arrives then.

It is an error when Home Assistant has been connected for 30 seconds and hasn't sent the entity's state. Home Assistant then has no entity with that id, or the entity has no such attribute. An entity that was deleted or renamed while Home Assistant restarted shows up as that error. The report shows it, and the source keeps its last addresses, until you fix the entity or the source.

## Recipes

The blocks headed `# Home Assistant` go in Home Assistant's configuration: `configuration.yaml`, or a package. You can also create the helpers in Home Assistant's UI, under *Settings → Devices & services → Helpers*. The other blocks go in the configuration of ipv6ddns.

### A record you set by hand

A text helper holds the address, and a name follows it. Set the helper from a dashboard, from an automation with `input_text.set_value`, or with Assist. When you clear the helper, the record goes at once. While Home Assistant restarts, the record stays.

<!-- not ipv6ddns -->
```yaml
# Home Assistant: a text helper
input_text:
  vpn_address:
    name: VPN address
    max: 100
```

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24
homeassistant:
  listeners:
    - homeassistant
  key: ${file:homeassistant.key}
sources:
  vpn:
    type: homeassistant
    entity: input_text.vpn_address
tasks:
  vpn:
    sources:
      - vpn
    names:
      cloudflare:
        - vpn
zones:
  cloudflare:
    provider: cloudflare
    token: ${CLOUDFLARE_TOKEN}
    zone: example.com
    ttl: 5m
```

The helper takes one or more addresses, separated by commas or spaces: `203.0.113.7, 2001:db8::7`.

### Switching a name between servers

A select helper picks the server, and a template sensor gives that server's address. You can move the name to the standby by hand, for maintenance. An automation can also move it when the primary stops answering.

<!-- not ipv6ddns -->
```yaml
# Home Assistant: a select helper, and a template sensor of its address
input_select:
  web_server:
    name: Web server
    options:
      - primary
      - standby

template:
  - sensor:
      - name: web_server_address
        unique_id: web_server_address
        state: >-
          {{ {'primary': '203.0.113.10, 2001:db8::10',
              'standby': '198.51.100.20, 2001:db8:1::20'}.get(states('input_select.web_server'), '') }}

automation:
  - alias: Web server to the standby when the primary is down
    triggers:
      - trigger: state
        entity_id: binary_sensor.web_primary_ping
        to: "off"
        for: "00:02:00"
    actions:
      - action: input_select.select_option
        target:
          entity_id: input_select.web_server
        data:
          option: standby
```

`binary_sensor.web_primary_ping` comes from the [Ping integration](https://www.home-assistant.io/integrations/ping/).

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24
homeassistant:
  listeners:
    - homeassistant
  key: ${file:homeassistant.key}
sources:
  web:
    type: homeassistant
    entity: sensor.web_server_address
tasks:
  www:
    sources:
      - web
    names:
      cloudflare:
        - www
zones:
  cloudflare:
    provider: cloudflare
    token: ${CLOUDFLARE_TOKEN}
    zone: example.com
    ttl: 5m
```

### Devices discovery doesn't reach

Home Assistant may know a device on a network that ipv6ddns can't discover, such as a VLAN ipv6ddns isn't on. A router's integration gives each device tracker its address in the `ip` attribute, and a source can read it. That address is private, so its record goes in the local network's DNS. Here that's a zone on a Technitium server.

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24
homeassistant:
  listeners:
    - homeassistant
  key: ${file:homeassistant.key}
sources:
  printer:
    type: homeassistant
    entity: device_tracker.printer
    attribute: ip
tasks:
  printer:
    sources:
      - printer
    names:
      lan:
        - printer
zones:
  lan:
    provider: technitium
    url: http://192.0.2.53:5380
    token: ${TECHNITIUM_TOKEN}
    zone: lan.example.com
    ttl: 5m
```

`printer.lan.example.com` then has the printer's address.

What happens when the device leaves depends on the integration:

- **If the integration removes the attribute**, Home Assistant sends nothing, so ipv6ddns keeps the last address. When Home Assistant connects again, the missing state is an error, and the address still stays.
- **If the integration sets the attribute to none**, Home Assistant sends `None`. That is a wait, and the record stays as it is.

### Two WANs in one record

A template sensor joins the public addresses of two internet connections, and leaves out a connection that is down. The name then only has addresses that answer.

<!-- not ipv6ddns -->
```yaml
# Home Assistant: the addresses of both WANs, without one that has none
template:
  - sensor:
      - name: wan_addresses
        unique_id: wan_addresses
        state: >-
          {{ [states('sensor.wan1_ip'), states('sensor.wan2_ip')]
             | reject('in', ['unknown', 'unavailable', ''])
             | join(', ') }}
```

```yaml
listeners:
  homeassistant:
    listen:
      - esphome://192.168.1.0/24
homeassistant:
  listeners:
    - homeassistant
  key: ${file:homeassistant.key}
sources:
  wan:
    type: homeassistant
    entity: sensor.wan_addresses
tasks:
  home:
    sources:
      - wan
    names:
      cloudflare:
        - home
zones:
  cloudflare:
    provider: cloudflare
    token: ${CLOUDFLARE_TOKEN}
    zone: example.com
    ttl: 5m
```

### Alerts, and updating now

The device's entities can drive automations. This example has two:

- A notification when a name's update keeps failing.
- An update of every name when the router comes back, instead of waiting for the next change that discovery sees. After a power cut ipv6ddns has just started too, and may not have found the hosts yet. The button leaves a name with no address found yet as it is, so pressing it then removes nothing.

The entity ids come from the [zone and the names' domains](#the-entities), `cloudflare` and `home.example.com` here. Home Assistant lists them under *Settings → Devices & services → ESPHome*, a name's on its zone's device, "ipv6ddns cloudflare". A name's entities are added turned off, so turn on the one the automation watches.

<!-- not ipv6ddns -->
```yaml
# Home Assistant: automations
automation:
  - alias: ipv6ddns update failing
    triggers:
      - trigger: state
        entity_id: binary_sensor.ipv6ddns_cloudflare_home_example_com_update
        to: "on"
        for: "00:10:00"
    actions:
      - action: notify.notify
        data:
          message: "{{ trigger.to_state.name }} has failed for 10 minutes"

  - alias: ipv6ddns update now, the router back
    triggers:
      - trigger: state
        entity_id: binary_sensor.router_wan_connected
        to: "on"
    actions:
      - action: button.press
        target:
          entity_id: button.ipv6ddns_update_now
```

## How it works

ipv6ddns speaks the ESPHome native API, version 1.10. The connection is encrypted with the key, using Noise_NNpsk0_25519_ChaChaPoly_SHA256. The device announces itself as `_esphomelib._tcp`.

Home Assistant knows the device by its MAC. The MAC comes from the identity in the state file, or from a fixed key. Keep the state file or the key, and Home Assistant keeps the device.

The device drops a connection that sends nothing for 3 minutes. Home Assistant asks whether the device is there more often than that, so it only happens to a connection that is gone. After a drop, Home Assistant connects again. Each listener holds 32 connections at once, and drops one past them as it comes; a connection that hasn't finished its start after 10 seconds is dropped too.

[`tools/live-esphome.sh`](../tools/live-esphome.sh) tests the device with `aioesphomeapi`, the library Home Assistant's integration uses.
