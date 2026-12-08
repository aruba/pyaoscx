# (C) Copyright 2026 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

"""
Offline unit tests for pyaoscx.user.User, run against an in-memory switch
that behaves like AOS-CX 10.18/10.19 for system/users.
"""

import json
from types import SimpleNamespace

import pytest

from pyaoscx.exceptions.generic_op_error import GenericOperationError
from pyaoscx.exceptions.parameter_error import ParameterError
from pyaoscx.rest.v10_09.api import v10_09
from pyaoscx.user import User

PREFIX = "/rest/v10.16/"
KEY_1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq0 one@test"
KEY_2 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDq two@test"


class FakeSwitch(object):
    """Minimal session answering the system/users requests."""

    def __init__(self):
        self.api = v10_09()
        self.resource_prefix = PREFIX
        self.connected = True
        self.requests = []
        self.users = {
            "admin": {
                "group": "administrators",
                "origin": "built-in",
                "writable": self._writable("cipher-admin", {}),
            }
        }

    @staticmethod
    def _writable(password, keys):
        return {
            "authorized_keys": keys,
            "current_password": "",
            "is_disabled": False,
            "password": password,
        }

    @staticmethod
    def _cipher(password):
        if password is None or password.startswith("cipher-"):
            return password
        return "cipher-" + password

    def request(self, verb, uri, params=None, data=None, **kwargs):
        body = json.loads(data) if data else None
        self.requests.append((verb, uri, body))
        name = uri.split("/")[2] if uri.count("/") == 2 else None
        user = self.users.get(name)
        if verb == "GET" and name is None:
            return self._answer(
                200,
                {
                    n: "{0}system/users/{1}".format(PREFIX, n)
                    for n in self.users
                },
            )
        if verb == "POST":
            if body["name"] in self.users:
                return self._answer(500, "Internal service error.")
            group = (body.get("user_group") or "operators").split("/")[-1]
            self.users[body["name"]] = {
                "group": group,
                "origin": "configuration",
                "writable": self._writable(
                    self._cipher(body.get("password")),
                    body.get("authorized_keys", {}),
                ),
            }
            return self._answer(201, "")
        if user is None:
            return self._answer(404, "Resource not found")
        if verb == "GET":
            if "attributes" in params:
                return self._answer(
                    200,
                    {
                        "origin": user["origin"],
                        "user_group": {
                            user["group"]: "{0}system/user_groups/{1}".format(
                                PREFIX, user["group"]
                            )
                        },
                    },
                )
            # Built-in users only return their origin and group with the
            # status selector, never with the writable one.
            return self._answer(200, dict(user["writable"]))
        if verb == "PUT":
            if "user_group" in body:
                return self._answer(
                    400, "cannot modify the attribute: user_group"
                )
            # A PUT replaces the user: an omitted password is emptied.
            user["writable"] = self._writable(
                self._cipher(body.get("password")),
                body.get("authorized_keys", {}),
            )
            return self._answer(200, "")
        if verb == "DELETE":
            if user["origin"] == "built-in":
                return self._answer(400, "cannot delete a built-in user")
            del self.users[name]
            return self._answer(204, "")
        raise AssertionError("Unexpected request {0} {1}".format(verb, uri))

    @staticmethod
    def _answer(status_code, content):
        text = content if isinstance(content, str) else json.dumps(content)
        return SimpleNamespace(status_code=status_code, text=text)

    def writes(self):
        return [r for r in self.requests if r[0] != "GET"]


def test_class_is_registered():
    switch = FakeSwitch()
    assert switch.api.get_module_class(switch, "User") is User
    user = switch.api.get_module(switch, "User", "ops")
    assert user.path == "system/users/ops"


def test_create_user():
    switch = FakeSwitch()
    user = User(switch, "ops", user_group="auditors", password="Secret-1")
    user.set_authorized_keys([KEY_2, KEY_1])
    assert user.apply() is True
    assert switch.writes() == [
        (
            "POST",
            "system/users",
            {
                "name": "ops",
                "password": "Secret-1",
                "user_group": PREFIX + "system/user_groups/auditors",
                "authorized_keys": {"1": KEY_2, "2": KEY_1},
            },
        )
    ]
    assert user.materialized is True
    assert user.user_group == "auditors"
    assert user.origin == "configuration"
    assert user.password == "cipher-Secret-1"


def test_create_user_without_group():
    switch = FakeSwitch()
    user = User(switch, "ops", password="Secret-1")
    assert user.create() is True
    assert "user_group" not in switch.writes()[0][2]
    assert user.user_group == "operators"


def test_get_keeps_group_and_origin_out_of_the_put():
    switch = FakeSwitch()
    user = User(switch, "admin")
    user.get()
    assert user.user_group == "administrators"
    assert user.origin == "built-in"
    assert sorted(user.config_attrs) == [
        "authorized_keys",
        "current_password",
        "is_disabled",
        "password",
    ]


def test_update_without_change_is_idempotent():
    switch = FakeSwitch()
    User(switch, "ops", password="Secret-1").create()
    user = User(switch, "ops")
    user.get()
    user.user_group = "operators"
    assert user.set_authorized_keys([]) is False
    assert user.apply() is False
    assert len(switch.writes()) == 1


def test_update_keys_keeps_the_password():
    switch = FakeSwitch()
    User(switch, "ops", password="Secret-1").create()
    user = User(switch, "ops")
    user.get()
    assert user.set_authorized_keys([KEY_1]) is True
    assert user.apply() is True
    put = switch.writes()[-1]
    assert put[0] == "PUT"
    assert put[2]["password"] == "cipher-Secret-1"
    assert switch.users["ops"]["writable"]["password"] == "cipher-Secret-1"
    assert switch.users["ops"]["writable"]["authorized_keys"] == {"1": KEY_1}


def test_update_password():
    switch = FakeSwitch()
    User(switch, "ops", password="Secret-1").create()
    user = User(switch, "ops")
    user.get()
    user.password = "Secret-2"
    assert user.update() is True
    assert switch.users["ops"]["writable"]["password"] == "cipher-Secret-2"


def test_set_password_ciphertext_is_idempotent():
    switch = FakeSwitch()
    User(switch, "ops", password="Secret-1").create()
    user = User(switch, "ops")
    user.get()
    user.password = "cipher-Secret-1"
    assert user.update() is False


def test_set_authorized_keys_ignores_order_duplicates_and_spaces():
    user = User(FakeSwitch(), "ops")
    user.authorized_keys = {"1": KEY_1, "2": KEY_2}
    assert user.set_authorized_keys([" " + KEY_2, KEY_1, KEY_2]) is False
    assert user.authorized_keys == {"1": KEY_1, "2": KEY_2}
    assert user.set_authorized_keys([KEY_2]) is True
    assert user.authorized_keys == {"1": KEY_2}


@pytest.mark.parametrize("key", ["", "  ", None, 12])
def test_set_invalid_authorized_key(key):
    with pytest.raises(ParameterError):
        User(FakeSwitch(), "ops").set_authorized_keys([key])


def test_change_group_is_refused():
    switch = FakeSwitch()
    User(switch, "ops", password="Secret-1").create()
    user = User(switch, "ops")
    user.get()
    user.user_group = "administrators"
    with pytest.raises(ParameterError) as error:
        user.apply()
    assert "operators to administrators" in str(error.value)
    assert len(switch.writes()) == 1


def test_create_existing_user_fails():
    switch = FakeSwitch()
    with pytest.raises(GenericOperationError):
        User(switch, "admin", password="Secret-1").create()


def test_delete_user():
    switch = FakeSwitch()
    User(switch, "ops", password="Secret-1").create()
    user = User(switch, "ops")
    user.get()
    user.delete()
    assert "ops" not in switch.users
    assert switch.writes()[-1] == ("DELETE", "system/users/ops", None)


def test_delete_built_in_user_is_refused():
    switch = FakeSwitch()
    user = User(switch, "admin")
    user.get()
    with pytest.raises(ParameterError):
        user.delete()
    assert switch.writes() == []


def test_get_all():
    switch = FakeSwitch()
    User(switch, "ops", password="Secret-1").create()
    users = User.get_all(switch)
    assert sorted(users) == ["admin", "ops"]
    assert all(isinstance(u, User) for u in users.values())
