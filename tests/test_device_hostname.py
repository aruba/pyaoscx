# (C) Copyright 2026 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

"""
Offline unit tests for Device.get_hostname and Device.set_hostname.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from pyaoscx.device import Device
from pyaoscx.exceptions.generic_op_error import GenericOperationError
from pyaoscx.exceptions.parameter_error import ParameterError


def make_device(config, put_status=204, put_text=""):
    """Build a Device without contacting a switch."""
    device = Device.__new__(Device)
    session = MagicMock()
    session.api = SimpleNamespace(default_selector="writable", default_depth=1)
    get_response = MagicMock(status_code=200, text=json.dumps(config))
    put_response = MagicMock(status_code=put_status, text=put_text)
    session.request.side_effect = lambda verb, *a, **k: (
        get_response if verb == "GET" else put_response
    )
    device.session = session
    return device, session


def put_payload(session):
    puts = [c for c in session.request.call_args_list if c.args[0] == "PUT"]
    return json.loads(puts[0].kwargs["data"]) if puts else None


def test_get_hostname():
    device, session = make_device({"hostname": "core-1"})
    assert device.get_hostname() == "core-1"
    assert session.request.call_args.args == (
        "GET",
        "system?attributes=hostname",
    )


def test_get_hostname_not_configured():
    device, _ = make_device({"hostname": None})
    assert device.get_hostname() is None


def test_set_hostname_keeps_other_attributes():
    device, session = make_device({"hostname": None, "virtual_mac": "aa"})
    assert device.set_hostname("core-1") is True
    assert put_payload(session) == {"hostname": "core-1", "virtual_mac": "aa"}


def test_set_hostname_is_idempotent():
    device, session = make_device({"hostname": "core-1"})
    assert device.set_hostname("core-1") is False
    assert put_payload(session) is None


def test_remove_hostname():
    device, session = make_device({"hostname": "core-1", "virtual_mac": "aa"})
    assert device.set_hostname(None) is True
    assert put_payload(session) == {"virtual_mac": "aa"}


def test_remove_absent_hostname_is_noop():
    device, session = make_device({"hostname": None})
    assert device.set_hostname(None) is False
    assert put_payload(session) is None


@pytest.mark.parametrize("hostname", ["", 12])
def test_set_invalid_hostname(hostname):
    device, session = make_device({})
    with pytest.raises(ParameterError):
        device.set_hostname(hostname)
    session.request.assert_not_called()


def test_set_hostname_refused_by_switch():
    device, _ = make_device(
        {"hostname": None},
        put_status=400,
        put_text="string length out of bounds: hostname must have between "
        "1 and 32 characters",
    )
    with pytest.raises(GenericOperationError) as error:
        device.set_hostname("a" * 40)
    assert "32 characters" in str(error.value)
