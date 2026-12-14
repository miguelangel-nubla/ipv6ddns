# Home Assistant integration

A `homeassistant` block makes ipv6ddns a device in Home Assistant. It uses the ESPHome integration, which every Home Assistant already has, so there's no custom integration to install. It works wherever ipv6ddns runs on the network: as the [app](../homeassistant/addon/DOCS.md), in Docker, or as a plain binary.

- **Home Assistant gets** each name's addresses, when the name was last updated, and whether that update has a problem. It also gets the number of hosts discovered, and a button that updates every name now.
- **ipv6ddns gets** the state of any entity, through a [`homeassistant` source](sources.md#types). For example, a router's WAN address sensor can give a name its A record, and the record follows the sensor as it changes.

## Setting it up

The block needs two things: where the device listens, and how it gets its encryption key. If either is missing, ipv6ddns doesn't start.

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

- **`listeners`** are where Home Assistant connects: [listeners](resolver.md#listeners) with `esphome://` entries. Give the network Home Assistant is on, as in the examples, or the machine's address on that network. The device then listens on the machine's addresses in that network, at port 6053, and announces itself only on those interfaces. A port alone, `esphome://6053`, means every address of the machine, including a public one if the machine is a router or has one. There's no default, because no address suits everyone: see [where it listens](#where-it-listens).
- **The key** is your own, or one that Home Assistant gives the device: see [the key](#the-key).

Home Assistant finds the device by mDNS. It appears as `ipv6ddns` under *Settings → Devices & services → Discovered*. When you add it, Home Assistant asks for your key. With `key_provisioning`, Home Assistant instead makes a key and gives it to the device, as it does for ESPHome devices.

Where mDNS doesn't reach, such as across VLANs, or with `announce: false`, add the device by hand: add the ESPHome integration with the address of ipv6ddns and its port, 6053 by default. On Windows, FreeBSD and NetBSD the device is never announced, so you always add it this way.

ipv6ddns rereads the interfaces of the addresses it listens on every 10 seconds. A network that comes up after ipv6ddns starts, or an address that changes, is announced too.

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
- **Nothing is written to disk**: no state file, no lock file. So `key` is the right choice in a container, which then needs no data volume, and for a configuration on a read-only file system.
- **The device's MAC comes from the key.** Home Assistant knows the device by that MAC for good, so a different key makes it a different device.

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

**When you add the device**, Home Assistant makes a key and gives it to the device. The device keeps the key and from then on only accepts connections that use it. Only a client that has the key can change it. Home Assistant clears it when you delete the device there, so the device is ready to be added again.

**Before it has its key**, the device accepts connections without one, so that Home Assistant can give it one. Those connections can see the device's entities, but the device ignores their button presses and the states they send, so nobody can feed an address to a `homeassistant` source that way. They also don't count as Home Assistant being connected, which is what the sources wait for. Once Home Assistant has given the key, the device closes the unencrypted connection, and Home Assistant reconnects with the key.

If someone else gives the device a key first, Home Assistant asks you for a key when you add the device. Delete the state file, restart ipv6ddns, and add the device again.

**The state file** is `homeassistant.state`, in the [state folder](configuration.md#state). That folder is `state`, beside the configuration, unless `state_dir` names another.

- It holds the device's identity, made at the first start, from which the device's MAC comes. Once Home Assistant has given the key, it holds that too.
- It's written when the identity or the key changes, and only its owner can read it.
- ipv6ddns must be able to write it. If it can't create the file, it doesn't start, and says why.
- Beside it is an empty lock file, `homeassistant.state.lock`. Each running instance holds the lock, because each instance needs [a state file of its own](#several-devices).
- In a container, the file is lost with the container unless its folder is a volume, and the device is then a new one every time. Use a `key` instead.

**Deleting the state file** (with ipv6ddns stopped) makes the device a new one at the next start, with another MAC and no key. Home Assistant discovers it as a new device. The old device stays in Home Assistant, unavailable, until you delete it.

#### Neither, or both

Give exactly one of `key` and `key_provisioning: true`. Neither, or both, is an error at the start:

```
homeassistant.key: it is missing, and so is key_provisioning: the device needs its key in one of two ways. key: your own, made with openssl rand -base64 32, written here or read from a file or the environment, as ${file:homeassistant.key}. Or key_provisioning: true: Home Assistant gives the key when it adds the device, and it is kept in homeassistant.state of the state folder
```

```
homeassistant.key: it is there, and so is key_provisioning: write one of the two: your own key, or the one Home Assistant gives the device
```

Without the `homeassistant` block there's no device, and no error.

### Several devices

Each instance with a `homeassistant` block is a separate device in Home Assistant, with its own entities and key, whether the instances share a machine or run on different machines on the same network. Each instance needs its own name, port and identity:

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

**Its own name.** Every instance is called `ipv6ddns` by default, and Home Assistant tells devices on the network apart by name. Two instances announcing the same name would look like one device, at the port of whichever answered last, and that device would vanish when either instance stops.

So before it announces itself, ipv6ddns spends a second and a half looking for a device already announced with its name, or with its MAC under another name. If it finds one, it logs an error and doesn't announce itself, leaving the first device alone. The instance still runs and updates names, and still accepts Home Assistant's connections if you add it by address.

This check has limits. It runs only at start, and only on the interfaces the device announces itself on. Two instances started at the same moment don't see each other, and neither do two instances that mDNS doesn't reach between.

**Its own port**, on one machine. If two instances use the same port, the second one doesn't start.

**Its own identity.** The device's MAC, by which Home Assistant knows it for good, comes from the `key`, or from the state file with `key_provisioning: true`. So each instance needs its own `key` or its own state file. The file is always `homeassistant.state` in the [`state_dir`](configuration.md#state), so two configurations in one folder each need their own `state_dir`. A running instance locks its state file (the lock file sits beside it); another instance with the same file doesn't start, and says which file.

Each instance announces itself separately, under its own name, and an instance that stops only withdraws its own announcement.

A configuration copied whole to a second machine, with its `key` or its state file, has the same name, MAC and port there. Nothing tells the two apart, and Home Assistant sees one device at two addresses. Give the copy its own name and key.

### Where it listens

`homeassistant.listeners` is required. The device listens only on the `esphome://` entries of those listeners, and announces itself only on the interfaces that have those addresses, so Home Assistant connects to an address it can reach.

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

Like any listener's (see [listeners](resolver.md#listeners)), an entry is one of these:

- **A network**, as above. The device listens on the machine's addresses in that network, and follows them as they change. Use this on a router, and on any machine that has a public address or sits on networks Home Assistant isn't on, such as a container attached to several networks.
- **An address**, such as `esphome://10.2.3.4`, or a host name. The device listens on just that address.
- **A port alone**, such as `esphome://6053`. The device listens on every address of the machine. That's fine for a machine on a single network, such as the app's, which runs on Home Assistant's own machine. On a router, though, every address includes the internet side, and with `key_provisioning: true` anyone who reaches the port before Home Assistant adds the device could give it a key first.

Without `listeners`, ipv6ddns doesn't start:

```
homeassistant.listeners: it is missing: write the listeners where Home Assistant connects to the device, each one of listeners:, whose entries are as esphome://192.168.1.0/24, the network Home Assistant is on
```

An entry without a port uses 6053. The device announces the port it listens on: with `esphome://10.2.3.4:7000`, Home Assistant finds it at 7000. It can announce only one port, so if the entries have several, it announces the lowest and logs that once.

If two networks share one wire, such as two macvlan networks on one bridge, an announcement on either reaches Home Assistant's mDNS. List only the network Home Assistant can connect to.

## The entities

| Entity | |
|---|---|
| *name* addresses | The name's current addresses, separated by commas |
| *name* last update | When the name's records were last updated |
| *name* update | A problem, when the name's last update failed |
| Discovered hosts | How many hosts discovery knows |
| Rogue router advertisement, Rogue DHCP server, Spoofed address, Address conflict | One problem entity per kind of [alarm](alerts.md), on while an alarm of that kind lasts |
| Last alarm | The last alarm's kind and what was seen, with `(ended)` once it has ended, or `none` |
| Update now | A button that sends every name's addresses to its provider again, now, whether or not they changed |

*name* is the name's domain, such as `www.example.com`. A name's entities are added turned off: turn on the ones you want.

*name* last update, *name* update and Discovered hosts are in the Diagnostic category, so Home Assistant shows them apart from the addresses.

If you press **Update now** while a zone is in the middle of updating a name, the zone sends the addresses again once that update is over. The button leaves alone a name that has had no address since ipv6ddns started.

A Home Assistant state holds 255 characters, about six full IPv6 addresses. If a name has more addresses than fit, the state lists the first ones and then a count of the rest, such as `+3 more`.

### Devices and entity ids

Discovered hosts, the alarms and Update now belong to the ipv6ddns device itself. The alarm entities exist while the [guard](alerts.md) runs.

Each zone has its own device, which Home Assistant shows linked to the main one ("via ipv6ddns"). For a zone `lan` it is "ipv6ddns lan", or, if you set `friendly_name`, that name and the zone. A name's entities are on its zone's device, so a name in two zones gives two sets of entities, one on each zone's device.

Home Assistant builds an entity's id from its device's name and the entity's name. For a zone `lan`: `sensor.ipv6ddns_lan_www_example_com_addresses`, `binary_sensor.ipv6ddns_lan_www_example_com_update`. So if a name's domain changes, because you changed its host name or its zone in the configuration, Home Assistant sees new entities. The old ones stay unavailable until you delete them.

Inside, the device identifies an entity by the zone, as the configuration calls it, and the full name, such as `cloudflare_www_example_com_addresses`. Two names can give the same id, like `a-b.example.com` and `a.b.example.com` in one zone. Each then gets a hash added, such as `cloudflare_a_b_example_com_1f0c2a9e_addresses`, and they stay two entities.

### When new entities appear

Home Assistant reads the list of entities only when it connects. Adding an entity would mean dropping Home Assistant's connection so it reads the list again, so the list doesn't grow while Home Assistant is connected. A name that appears meanwhile, such as one from a template or a DHCP server, gets its entities at Home Assistant's next connection: after a restart of Home Assistant or ipv6ddns, or a reload of the integration.

The exception is the first minute after ipv6ddns starts. Home Assistant reconnects within seconds of the start, before the names are known, so during that minute the list grows as names come in, at most once every 10 seconds, and Home Assistant reconnects each time.

A zone whose domain comes from its provider, as with Route 53, gets its names' entities once ipv6ddns has queried the provider.

A zone's device exists from the start, whether or not it has names, so Home Assistant never removes it or the entities on it that you turned on. An entity is never removed while ipv6ddns runs: when its name goes away, its state is unknown until the name comes back.

## An entity's addresses

A `homeassistant` source takes its addresses from an entity's state, or from one of its attributes. A task that lists the source gives those addresses to its names:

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

The state is one or more addresses, separated by commas, semicolons or spaces. When the state changes, the new addresses replace the old ones at once. An empty state means no addresses: the old ones go at once, as they do for a [command](sources.md#runs) that prints nothing.

Nothing else removes the addresses. The source has no `lifetime`: Home Assistant sends a state only when it changes, so a state that stays the same for weeks is kept for weeks.

The source waits, keeping its addresses, while:

- Home Assistant isn't connected, as while it restarts. The report shows the source waiting for Home Assistant, and for how long.
- The entity is `unknown` or `unavailable`, or its attribute is `None`. Entities are in that state until their integration is up.

Waiting isn't a failure. The addresses stay however long it lasts, and the log notes, at info level, when the wait starts and ends. Home Assistant sends every state again each time it connects, so a state that changed while it was away arrives then.

It is an error if Home Assistant has been connected for 30 seconds and still hasn't sent the entity's state. That means Home Assistant has no entity with that id, or the entity has no such attribute; an entity deleted or renamed while Home Assistant restarted shows up this way. The report shows the error, and the source keeps its last addresses until you fix the entity or the source.

## Recipes

Blocks headed `# Home Assistant` go in Home Assistant's configuration: `configuration.yaml`, or a package. You can also create the helpers in Home Assistant's UI, under *Settings → Devices & services → Helpers*. The other blocks go in ipv6ddns's configuration.

### A record you set by hand

A text helper holds the address, and a name follows it. Set the helper from a dashboard, from an automation with `input_text.set_value`, or with Assist. Clearing the helper removes the record at once. While Home Assistant restarts, the record stays.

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

A select helper picks the server, and a template sensor gives that server's address. You can move the name to the standby by hand for maintenance, or let an automation move it when the primary stops answering.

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

Home Assistant may know a device on a network that ipv6ddns can't discover, such as a VLAN ipv6ddns isn't on. A router's integration puts each device tracker's address in its `ip` attribute, and a source can read it. The address is private, so its record goes in the local network's DNS, here a zone on a Technitium server.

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

- **If the integration removes the attribute**, Home Assistant sends nothing, so ipv6ddns keeps the last address. The next time Home Assistant connects, the missing state is an error, but the address still stays.
- **If the integration sets the attribute to none**, Home Assistant sends `None`. The source waits, and the record stays as it is.

### Two WANs in one record

A template sensor joins the public addresses of two internet connections and leaves out one that is down, so the name only has addresses that answer.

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
- An update of every name when the router comes back, instead of waiting for the next change discovery sees. After a power cut, ipv6ddns has just started too and may not have found the hosts yet. That's safe: the button leaves alone a name with no address found yet, so pressing it removes nothing.

The entity ids come from the [zone and the names' domains](#the-entities), here `cloudflare` and `home.example.com`. Home Assistant lists them under *Settings → Devices & services → ESPHome*; a name's entities are on its zone's device, "ipv6ddns cloudflare". They are added turned off, so turn on the one the automation watches.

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

The device drops a connection that sends nothing for 3 minutes. Home Assistant checks on the device more often than that, so this only happens to a connection that is already gone, and Home Assistant then reconnects. Each listener holds up to 32 connections at once and drops any beyond that as they arrive. A connection that hasn't finished its handshake within 10 seconds is dropped too.

[`tools/live-esphome.sh`](../tools/live-esphome.sh) tests the device with `aioesphomeapi`, the library Home Assistant's integration uses.
