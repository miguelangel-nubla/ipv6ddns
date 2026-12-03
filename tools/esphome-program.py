"""ipv6ddns itself, as Home Assistant's library sees its device:

    esphome-program.py <host> <port>

The device waits for its key: it is given one, and then read, told an entity's state, and its
button pressed. What follows of it is checked by tools/live-esphome.sh.
"""
import asyncio
import base64
import sys

from aioesphomeapi import APIClient

ZERO_NOISE_PSK = base64.b64encode(bytes(32)).decode()
KEY = base64.b64encode(bytes(range(40, 72))).decode()


async def main():
    host, port = sys.argv[1], int(sys.argv[2])
    client = APIClient(host, port, None, noise_psk=ZERO_NOISE_PSK)
    await client.connect(login=True)
    info = await client.device_info()
    assert info.name == "ipv6ddns" and info.api_encryption_provisionable, info
    assert await client.noise_encryption_set_key(KEY.encode()), "the key was not taken"
    await client.disconnect()

    client = APIClient(host, port, None, noise_psk=KEY)
    await client.connect(login=True)
    entities, _ = await client.list_entities_services()
    by_id = {entity.object_id: entity for entity in entities}
    assert sorted(by_id) == ["discovered_hosts", "home_vpn_lan_example_com_addresses", "update_now"], sorted(by_id)
    assert by_id["home_vpn_lan_example_com_addresses"].name == "vpn.lan.example.com addresses"
    # A name's entities are many: Home Assistant adds them off. The device's own are on.
    disabled = {key: entity.disabled_by_default for key, entity in by_id.items()}
    assert disabled == {"discovered_hosts": False, "home_vpn_lan_example_com_addresses": True, "update_now": False}, disabled
    states = {}
    client.subscribe_states(lambda state: states.__setitem__(state.key, state))
    asked = []
    client.subscribe_home_assistant_states(lambda entity_id, attribute=None: asked.append((entity_id, attribute or "")))
    for _ in range(50):
        if asked:
            break
        await asyncio.sleep(0.1)
    assert asked == [("sensor.router_wan_ip", "")], asked

    # The entity's state reaches the name, which the device then tells of.
    client.send_home_assistant_state("sensor.router_wan_ip", "", "203.0.113.7")
    addresses = by_id["home_vpn_lan_example_com_addresses"].key
    for _ in range(100):
        if addresses in states and states[addresses].state == "203.0.113.7":
            break
        await asyncio.sleep(0.1)
    assert states[addresses].state == "203.0.113.7", states.get(addresses)
    client.button_command(by_id["update_now"].key)
    await asyncio.sleep(0.5)
    await client.disconnect()
    print("ipv6ddns: given its key, its entities read, an entity's state given to a name, and its button pressed")


asyncio.run(main())
