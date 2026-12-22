# (C) Copyright 2024 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

"""
Offline unit tests for pyaoscx.neighbor.Neighbor.
"""

import json

from types import SimpleNamespace

import pytest

from pyaoscx.exceptions.parameter_error import ParameterError
from pyaoscx.neighbor import Neighbor

PREFIX = "/rest/v10.16/"


def interface_ref(name):
    return {name: PREFIX + "system/interfaces/" + name.replace("/", "%2F")}


def entry(ip, port, family="ipv4", mac="b8:d4:e7:d4:8e:00"):
    return {
        "address_family": family,
        "from": "dynamic",
        "ip_address": ip,
        "mac": mac,
        "phy_port": interface_ref(port),
        "port": interface_ref(port),
        "state": "reachable",
    }


class FakeResponse:
    def __init__(self, data, status_code=200):
        self.status_code = status_code
        self.text = json.dumps(data)


class FakeSession:
    resource_prefix = PREFIX
    connected = True

    def __init__(self, data):
        self.data = data
        self.requests = []
        self.api = SimpleNamespace(
            default_depth=1,
            default_facts_depth=2,
            valid_selectors=["configuration", "status", "writable"],
            valid_depth=lambda depth: True,
            get_module=lambda session, cls, name, **kw: SimpleNamespace(
                name=name
            ),
        )

    def request(self, method, uri, params=None, data=None):
        self.requests.append((method, uri, params))
        return FakeResponse(self.data)


def test_get_all_builds_filled_neighbors():
    session = FakeSession(
        {
            "10.0.0.2,1/1/3": entry("10.0.0.2", "1/1/3"),
            "fe80::2,vlan10": entry("fe80::2", "vlan10", "ipv6"),
        }
    )
    neighbors = Neighbor.get_all(session, "default")

    assert session.requests == [
        ("GET", "system/vrfs/default/neighbors", {"depth": 2})
    ]
    assert sorted(neighbors) == ["10.0.0.2,1/1/3", "fe80::2,vlan10"]
    arp = neighbors["10.0.0.2,1/1/3"]
    assert arp.materialized
    assert arp.mac == "b8:d4:e7:d4:8e:00"
    assert arp.state == "reachable"
    assert arp.port.name == "1/1/3"
    assert arp.phy_port.name == "1/1/3"
    assert arp.path == "system/vrfs/default/neighbors/10.0.0.2,1%2F1%2F3"
    nd = neighbors["fe80::2,vlan10"]
    assert nd.path == "system/vrfs/default/neighbors/fe80%3A%3A2,vlan10"


def test_get_all_filters_address_family_and_encodes_vrf():
    session = FakeSession({})
    vrf = SimpleNamespace(name="my vrf")
    assert Neighbor.get_all(session, vrf, address_family="ipv6") == {}
    assert session.requests == [
        (
            "GET",
            "system/vrfs/my+vrf/neighbors",
            {"depth": 2, "filter": "address_family:ipv6"},
        )
    ]


def test_invalid_address_family_sends_no_request():
    session = FakeSession({})
    with pytest.raises(ParameterError):
        Neighbor.get_all(session, "default", address_family="arp")
    with pytest.raises(ParameterError):
        Neighbor.get_facts(session, address_family="ipv5")
    assert session.requests == []


def test_get_converts_interface_references():
    session = FakeSession(entry("10.0.0.2", "1/1/1.1256"))
    neighbor = Neighbor(session, "10.0.0.2", "1/1/1.1256", "sense")
    assert neighbor.get() is True

    method, uri, params = session.requests[0]
    assert uri == "system/vrfs/sense/neighbors/10.0.0.2,1%2F1%2F1.1256"
    assert params["selector"] == "status"
    assert neighbor.port.name == "1/1/1.1256"
    assert neighbor._original_attributes["port"] == interface_ref("1/1/1.1256")


def test_get_facts_queries_all_vrfs():
    facts = {"default": {"10.0.0.2,1/1/3": entry("10.0.0.2", "1/1/3")}}
    session = FakeSession(facts)
    assert Neighbor.get_facts(session, address_family="ipv4") == facts
    assert session.requests == [
        (
            "GET",
            "system/vrfs/%2A/neighbors",
            {"depth": 2, "filter": "address_family:ipv4"},
        )
    ]


def test_from_uri():
    session = FakeSession({})
    index, neighbor = Neighbor.from_uri(
        session, PREFIX + "system/vrfs/default/neighbors/10.0.0.2,1%2F1%2F3"
    )
    assert index == "10.0.0.2,1/1/3"
    assert neighbor.ip_address == "10.0.0.2"
    assert neighbor.port.name == "1/1/3"
    assert neighbor._parent_vrf.name == "default"
