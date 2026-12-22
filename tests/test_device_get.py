# (C) Copyright 2024 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

"""
Offline unit tests for pyaoscx.device.Device.get.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

from pyaoscx.device import Device


def test_get_does_not_request_aruba_central():
    # REST API v10.16 renamed aruba_central: requesting it fails with 400.
    device = Device.__new__(Device)
    device.session = MagicMock()
    device.session.api = SimpleNamespace(default_depth=1)
    device.session.request.return_value = MagicMock(
        status_code=200, text=json.dumps({"platform_name": "6300"})
    )
    device.config_attrs = []
    device.get()
    uri = device.session.request.call_args.args[1]
    assert "attributes=" in uri
    assert "aruba_central" not in uri
    assert device.platform_name == "6300"
