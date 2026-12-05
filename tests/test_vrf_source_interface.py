# (C) Copyright 2024 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

"""
Offline unit tests for the source interfaces of pyaoscx.vrf.Vrf.
"""

import json
from unittest.mock import MagicMock

import pytest

from pyaoscx.exceptions.parameter_error import ParameterError
from pyaoscx.exceptions.unsupported_capability_error import (
    UnsupportedCapabilityError,
)
from pyaoscx.vrf import Vrf

PREFIX = "/rest/v10.16/"


def interface_uri(name):
    return "{0}system/interfaces/{1}".format(PREFIX, name)


def make_vrf(source_interface=None, materialized=True, supported=True):
    """Build a Vrf without contacting a switch."""
    session = MagicMock()
    session.resource_prefix = PREFIX
    session.request.return_value = MagicMock(status_code=200, text="")
    vrf = Vrf(session, "default")
    vrf.materialized = materialized
    if materialized and supported:
        vrf.config_attrs = ["source_interface"]
        vrf.source_interface = dict(source_interface or {})
        # Same attribute as the one built from the GET answer
        vrf._Vrf__original_attributes = {
            "source_interface": dict(source_interface or {})
        }
    elif materialized:
        vrf.config_attrs = ["arp_ignore_subnet_match"]
        vrf.arp_ignore_subnet_match = False
        vrf._Vrf__original_attributes = {"arp_ignore_subnet_match": False}
    return vrf, session


def put_payload(session):
    puts = [c for c in session.request.call_args_list if c.args[0] == "PUT"]
    return json.loads(puts[0].kwargs["data"]) if puts else None


def test_get_source_interfaces_returns_names():
    vrf, _ = make_vrf({"ntp": interface_uri("1%2F1%2F1")})
    assert vrf.get_source_interfaces() == {"ntp": "1/1/1"}


def test_set_source_interfaces():
    vrf, session = make_vrf()
    assert vrf.set_source_interfaces({"ntp": "loopback0"}) is True
    assert put_payload(session) == {
        "source_interface": {"ntp": interface_uri("loopback0")}
    }


def test_set_source_interfaces_encodes_port_names():
    vrf, session = make_vrf()
    assert vrf.set_source_interfaces({"all": "1/1/1"}) is True
    assert put_payload(session)["source_interface"] == {
        "all": interface_uri("1%2F1%2F1")
    }


def test_set_source_interfaces_is_idempotent():
    vrf, session = make_vrf({"ntp": interface_uri("loopback0")})
    assert vrf.set_source_interfaces({"ntp": "loopback0"}) is False
    assert put_payload(session) is None


def test_set_source_interfaces_keeps_other_protocols():
    vrf, session = make_vrf({"ntp": interface_uri("loopback0")})
    assert vrf.set_source_interfaces({"dns": "loopback1"}) is True
    assert put_payload(session)["source_interface"] == {
        "ntp": interface_uri("loopback0"),
        "dns": interface_uri("loopback1"),
    }


def test_remove_source_interface():
    vrf, session = make_vrf(
        {"ntp": interface_uri("loopback0"), "dns": interface_uri("loopback1")}
    )
    assert vrf.set_source_interfaces({"ntp": None}) is True
    assert put_payload(session)["source_interface"] == {
        "dns": interface_uri("loopback1")
    }


def test_remove_absent_source_interface_is_noop():
    vrf, session = make_vrf()
    assert vrf.set_source_interfaces({"ntp": None}) is False
    assert put_payload(session) is None


def test_merge_does_not_modify_the_vrf():
    vrf, session = make_vrf()
    merged = vrf.merge_source_interfaces({"ntp": "loopback0"})
    assert merged == {"ntp": interface_uri("loopback0")}
    assert vrf.source_interface == {}
    assert session.request.call_count == 0


def test_set_source_interfaces_creates_the_vrf():
    vrf, session = make_vrf(materialized=False)
    vrf.get = MagicMock()
    session.request.return_value.status_code = 201
    assert vrf.set_source_interfaces({"ntp": "loopback0"}) is True
    post = session.request.call_args_list[0]
    assert post.args[0] == "POST"
    assert json.loads(post.kwargs["data"]) == {
        "name": "default",
        "source_interface": {"ntp": interface_uri("loopback0")},
    }


def test_unsupported_firmware():
    vrf, session = make_vrf(supported=False)
    with pytest.raises(UnsupportedCapabilityError):
        vrf.set_source_interfaces({"ntp": "loopback0"})
    assert session.request.call_count == 0


@pytest.mark.parametrize(
    "value",
    [["ntp"], {"": "loopback0"}, {"ntp": ""}, {"ntp": 1}],
)
def test_invalid_source_interfaces(value):
    vrf, session = make_vrf()
    with pytest.raises(ParameterError):
        vrf.set_source_interfaces(value)
    assert session.request.call_count == 0
