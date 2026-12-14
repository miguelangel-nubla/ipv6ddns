"""The other side of the crates/esphome device: the library Home Assistant itself uses.

    esphome-client.py <host> <port> <the key in base64, or none> <another port, of a device without a key>

It does what Home Assistant does with a device, and exits with an error wherever the device
does not answer as an ESPHome device would.
"""
import asyncio
import base64
import sys

ZERO_NOISE_PSK = base64.b64encode(bytes(32)).decode()

from aioesphomeapi import (
    APIClient,
    BinarySensorInfo,
    ButtonInfo,
    InvalidEncryptionKeyAPIError,
    RequiresEncryptionAPIError,
    SensorInfo,
    TextSensorInfo,
)


async def with_its_key(host, port, key):
    client = APIClient(host, port, None, noise_psk=key)
    await client.connect(login=True)
    info = await client.device_info()
    assert (info.name, info.friendly_name, info.mac_address) == ("ipv6ddns", "ipv6ddns test", "02:11:22:33:44:55"), info
    assert info.api_encryption_supported, info

    entities, _services = await client.list_entities_services()
    by_id = {entity.object_id: entity for entity in entities}
    assert sorted(by_id) == ["discovered_hosts", "lan_nas_addresses", "lan_nas_last_update", "lan_nas_update", "update_now"], sorted(by_id)
    assert isinstance(by_id["lan_nas_addresses"], TextSensorInfo) and by_id["lan_nas_addresses"].icon == "mdi:ip-network"
    assert isinstance(by_id["lan_nas_last_update"], TextSensorInfo) and by_id["lan_nas_last_update"].device_class == "timestamp"
    assert isinstance(by_id["lan_nas_update"], BinarySensorInfo) and by_id["lan_nas_update"].device_class == "problem"
    assert isinstance(by_id["discovered_hosts"], SensorInfo) and by_id["discovered_hosts"].unit_of_measurement == "hosts"
    assert isinstance(by_id["update_now"], ButtonInfo)
    assert by_id["lan_nas_addresses"].name == "nas.lan addresses"

    states = {}
    changed = asyncio.Event()

    def on_state(state):
        states[state.key] = state
        changed.set()

    client.subscribe_states(on_state)
    asked = []

    def on_asked(entity_id, attribute=None):
        asked.append((entity_id, attribute or ""))

    client.subscribe_home_assistant_states(on_asked)
    for _ in range(50):
        if len(states) == 4 and len(asked) == 2:
            break
        await asyncio.sleep(0.1)
    value = lambda object_id: states[by_id[object_id].key].state
    assert value("lan_nas_addresses") == "2001:db8::1, 192.168.1.9", states
    assert value("lan_nas_update") is False and value("discovered_hosts") == 4.0, states
    assert sorted(asked) == [("sensor.router", "wan_ip"), ("sensor.router_wan_ip", "")], asked

    # What Home Assistant sends back, and a press of the button, which changes two entities.
    client.send_home_assistant_state("sensor.router_wan_ip", "", "203.0.113.7")
    client.send_home_assistant_state("sensor.router", "wan_ip", "203.0.113.8")
    changed.clear()
    client.button_command(by_id["update_now"].key)
    for _ in range(50):
        if value("discovered_hosts") == 5.0 and value("lan_nas_update") is True:
            break
        await asyncio.sleep(0.1)
    assert value("discovered_hosts") == 5.0 and value("lan_nas_update") is True, states
    await client.disconnect()
    print("with its key: the device, its 5 entities, their states, a press and two states of Home Assistant's")


async def refused(host, port, key):
    other = base64.b64encode(bytes([9] * 32)).decode()
    try:
        await APIClient(host, port, None, noise_psk=other).connect(login=True)
        raise SystemExit("another key was taken")
    except InvalidEncryptionKeyAPIError:
        print("another key: refused as an invalid key")
    try:
        await APIClient(host, port, None).connect(login=True)
        raise SystemExit("a plain connection was taken")
    except RequiresEncryptionAPIError:
        print("no key: told that the device needs one")


async def given_its_key(host, port):
    # A device without a key yet. A plain connection sees it, and its button does nothing.
    client = APIClient(host, port, None)
    await client.connect(login=True)
    info = await client.device_info()
    assert info.name == "ipv6ddns" and info.api_encryption_provisionable, info
    entities, _ = await client.list_entities_services()
    client.button_command(next(entity.key for entity in entities if entity.object_id == "update_now"))
    await client.disconnect()
    # Home Assistant keeps its connection without a key, and hands the key over on a second one,
    # encrypted with a key of zeros: the first is then dropped, so it reconnects with the key.
    stopped = asyncio.Event()

    async def on_stop(expected_disconnect):
        stopped.set()

    first = APIClient(host, port, None)
    await first.connect(on_stop=on_stop, login=True)
    client = APIClient(host, port, None, noise_psk=ZERO_NOISE_PSK)
    await client.connect(login=True)
    new = base64.b64encode(bytes(range(1, 33)))
    assert await client.noise_encryption_set_key(new), "the key was not taken"
    await client.disconnect()
    await asyncio.wait_for(stopped.wait(), 5)
    # From then on, only with the key.
    for other in (None, ZERO_NOISE_PSK):
        try:
            await APIClient(host, port, None, noise_psk=other).connect(login=True)
            raise SystemExit("a connection without the key was taken after the key was given")
        except (RequiresEncryptionAPIError, InvalidEncryptionKeyAPIError):
            pass
    client = APIClient(host, port, None, noise_psk=new.decode())
    await client.connect(login=True)
    info = await client.device_info()
    assert not info.api_encryption_provisionable, info
    # The key holder removes the key, as Home Assistant does when the device is deleted there.
    assert await client.noise_encryption_set_key(b""), "the key was not taken away"
    await client.disconnect()
    client = APIClient(host, port, None, noise_psk=ZERO_NOISE_PSK)
    await client.connect(login=True)
    assert (await client.device_info()).api_encryption_provisionable
    await client.disconnect()
    print("without a key: given one, the connection without it let go, taken with it alone from then on, and without one again once it is taken away")


async def main():
    host, port, key, bare = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
    await with_its_key(host, port, key)
    await refused(host, port, key)
    await given_its_key(host, bare)


asyncio.run(main())
