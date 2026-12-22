# (C) Copyright 2024 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

"""Offline unit tests for Session.request()."""

from unittest.mock import MagicMock

import pytest

from pyaoscx.session import Session


def make_session():
    session = Session("192.0.2.1", "10.16", verify=False)
    session.s = MagicMock()
    return session


@pytest.mark.parametrize(
    "operation", ["GET", "PUT", "PATCH", "POST", "DELETE"]
)
def test_request_without_headers(operation):
    session = make_session()
    session.request(operation, "system", params={"depth": 1})
    call = getattr(session.s, operation.lower()).call_args
    assert call.args == ("https://192.0.2.1/rest/v10.16/system",)
    assert call.kwargs["params"] == {"depth": 1}
    assert call.kwargs["headers"] is None
    assert call.kwargs["verify"] is False


def test_request_sends_extra_headers():
    session = make_session()
    headers = {"Content-Type": "text/plain"}
    session.request("PUT", "configs/running-config", data="x", headers=headers)
    assert session.s.put.call_args.kwargs["headers"] == headers
