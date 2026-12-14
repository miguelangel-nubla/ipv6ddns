"""ipv6ddns itself, as the Home Assistant library sees its device:

    esphome-program.py <host> <port>

The device waits for its key: it is given one, then read, told the state of an entity, and its
button is pressed. tools/live-esphome.sh checks what follows from that.
"""
import asyncio
import base64
import sys

from aioesphomeapi import APIClient
from aioesphomeapi.model import build_device_unique_id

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
    info = await client.device_info()
    entities, _ = await client.list_entities_services()
    by_id = {entity.object_id: entity for entity in entities}
    # The names of a zone belong to a sub-device for that zone: Home Assistant knows an entity by
    # its sub-device and its name, so a name in two zones is two entities.
    devices = {device.device_id: device.name for device in info.devices}
    assert list(devices.values()) == ["ipv6ddns home"], devices
    (zone,) = devices
    assert zone != 0, devices
    name = by_id["home_vpn_lan_example_com_addresses"]
    assert name.device_id == zone, name
    assert by_id["update_now"].device_id == 0, by_id["update_now"]
    mac = info.mac_address
    assert build_device_unique_id(mac, name, version=3) == f"{mac}/{zone}/text_sensor/vpn.lan.example.com addresses"
    # The guard entities, present wherever discovery runs: a problem per kind of alarm, and the
    # last alarm.
    guard = ["alarm_address_conflict", "alarm_rogue_dhcp", "alarm_rogue_router", "alarm_spoofed_address", "last_alarm"]
    assert sorted(by_id) == sorted(["discovered_hosts", "home_vpn_lan_example_com_addresses", "update_now", *guard]), sorted(by_id)
    assert by_id["home_vpn_lan_example_com_addresses"].name == "vpn.lan.example.com addresses"
    # A name has many entities, which Home Assistant adds disabled. The device entities are enabled.
    disabled = {key: entity.disabled_by_default for key, entity in by_id.items()}
    assert disabled == {"discovered_hosts": False, "home_vpn_lan_example_com_addresses": True, "update_now": False, **{key: False for key in guard}}, disabled
    states = {}
    client.subscribe_states(lambda state: states.__setitem__(state.key, state))
    asked = []
    client.subscribe_home_assistant_states(lambda entity_id, attribute=None: asked.append((entity_id, attribute or "")))
    for _ in range(50):
        if asked:
            break
        await asyncio.sleep(0.1)
    assert asked == [("sensor.router_wan_ip", "")], asked

    # The state of the entity reaches the name, which the device then reports.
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
