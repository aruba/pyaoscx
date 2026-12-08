# (C) Copyright 2026 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

import json
import logging

from pyaoscx.exceptions.generic_op_error import GenericOperationError
from pyaoscx.exceptions.parameter_error import ParameterError
from pyaoscx.exceptions.response_error import ResponseError

from pyaoscx.utils import util as utils

from pyaoscx.pyaoscx_module import PyaoscxModule


class User(PyaoscxModule):
    """
    Provide configuration management for local users on AOS-CX devices (CLI
        'user <name> group <group> password ...'). The user_group attribute
        holds the name of the group (administrators, operators, auditors or
        a user-defined group); the switch assumes operators when a user is
        created without a group. The password attribute holds the
        ciphertext read from the switch; set it to a plaintext password or
        to a ciphertext (as shown by 'show running-config') to change it.
    """

    collection_uri = "system/users"
    object_uri = collection_uri + "/{name}"

    indices = ["name"]
    resource_uri_name = "users"

    # Value of the origin attribute of the system-defined users (admin)
    BUILT_IN = "built-in"

    def __init__(self, session, name, **kwargs):
        self.session = session
        self.name = name
        self.config_attrs = []
        self.materialized = False
        self._original_attributes = {}
        utils.set_creation_attrs(self, **kwargs)
        self.__modified = False
        self.__original_user_group = None
        self.base_uri = self.collection_uri
        self.path = self.object_uri.format(name=self.name)

    def __str__(self):
        return "User name: '{0}'".format(self.name)

    @property
    def modified(self):
        return self.__modified

    @PyaoscxModule.connected
    def get(self, depth=None, selector=None):
        """
        Perform a GET call to retrieve data for a local user and fill the
            object with the incoming attributes.

        :param depth: Integer deciding how many levels into the API JSON that
            references will be returned.
        :param selector: Alphanumeric option to select specific information to
            return.
        :return: Returns True if there is not an exception raised.
        """
        logging.info("Retrieving %s from switch", self)
        self._get_and_copy_data(depth, selector, self.indices)
        # The group and the origin are not writable, and built-in users only
        # return them with the status selector: ask for them by name.
        try:
            response = self.session.request(
                "GET",
                self.path,
                params={"attributes": "origin,user_group"},
            )
        except Exception as e:
            raise ResponseError("GET", e)
        if not utils._response_ok(response, "GET"):
            raise GenericOperationError(response.text, response.status_code)
        data = json.loads(response.text)
        self.user_group = self._group_name(data.get("user_group"))
        self.origin = data.get("origin")
        self.__original_user_group = self.user_group
        self.materialized = True
        return True

    @classmethod
    def get_all(cls, session):
        """
        Perform a GET call to retrieve all local users and create a
            dictionary containing each respective user.

        :param cls: Object's class.
        :param session: pyaoscx.Session object used to represent a logical
            connection to the switch.
        :return: Dictionary containing user names as keys and User objects as
            values.
        """
        logging.info("Retrieving all %s data from switch", cls.__name__)
        try:
            response = session.request("GET", cls.collection_uri)
        except Exception as e:
            raise ResponseError("GET", e)

        if not utils._response_ok(response, "GET"):
            raise GenericOperationError(response.text, response.status_code)

        data = json.loads(response.text)
        collection = {}
        for uri in data.values():
            name, user = cls.from_uri(session, uri)
            collection[name] = user
        return collection

    @classmethod
    def from_uri(cls, session, uri):
        """
        Create a User object given its URI.

        :param cls: Object's class.
        :param session: pyaoscx.Session object used to represent a logical
            connection to the device.
        :param uri: a String with a URI.
        :return: Tuple with the user name and the User object.
        """
        name = uri.rstrip("/").split("/")[-1]
        return name, cls(session, name)

    @PyaoscxModule.connected
    def apply(self):
        """
        Main method used to either create or update a local user.

        :return: True if the object was modified.
        """
        if self.materialized:
            return self.update()
        return self.create()

    @PyaoscxModule.connected
    def update(self):
        """
        Perform a PUT call to apply changes to an existing local user. The
            whole writable configuration is sent, as a PUT without the
            password would leave the user with an empty password. As with
            the CLI, the group of an existing user cannot be changed.

        :return: True if object was modified and a PUT request was made.
        """
        group = getattr(self, "user_group", None)
        if (
            group is not None
            and self.__original_user_group is not None
            and self._group_name(group) != self.__original_user_group
        ):
            raise ParameterError(
                "The group of the user {0} cannot be changed from {1} to "
                "{2}: delete the user and create it again".format(
                    self.name,
                    self.__original_user_group,
                    self._group_name(group),
                )
            )
        data = utils.get_attrs(self, self.config_attrs)
        self.__modified = self._put_data(data)
        return self.__modified

    @PyaoscxModule.connected
    def create(self):
        """
        Perform a POST call to create a new local user. Exception is raised if
            the object is unable to be created.

        :return: Boolean, True if entry was created.
        """
        data = utils.get_attrs(self, self.config_attrs)
        data["name"] = self.name
        data.pop("origin", None)
        data.pop("user_group", None)
        group = getattr(self, "user_group", None)
        if group is not None:
            data["user_group"] = "{0}system/user_groups/{1}".format(
                self.session.resource_prefix, self._group_name(group)
            )
        self.__modified = self._post_data(data)
        return self.__modified

    @PyaoscxModule.connected
    def delete(self):
        """
        Perform a DELETE call to erase the local user. As with the CLI,
            built-in users such as admin cannot be deleted: ParameterError
            is raised when the user was read from the switch.
        """
        if getattr(self, "origin", None) == self.BUILT_IN:
            raise ParameterError(
                "The built-in user {0} cannot be deleted".format(self.name)
            )
        self._send_data(self.path, None, "DELETE", "Delete")
        utils.delete_attrs(self, self.config_attrs)

    def set_authorized_keys(self, keys):
        """
        Set the SSH public keys of the user (CLI 'user <name> authorized-key
            <key>'). The list replaces the current keys; changes are sent on
            apply(), create() or update().

        :param keys: List of public keys in the OpenSSH format, an empty list
            removes all the keys. Order, duplicates and surrounding spaces
            are ignored.
        :return: True if the set of keys differs from the current one.
        """
        wanted = []
        for key in keys or []:
            if not isinstance(key, str) or not key.strip():
                raise ParameterError(
                    "Invalid SSH public key {0} for the user {1}".format(
                        repr(key), self.name
                    )
                )
            if key.strip() not in wanted:
                wanted.append(key.strip())
        if "authorized_keys" not in self.config_attrs:
            self.config_attrs.append("authorized_keys")
        current = getattr(self, "authorized_keys", None) or {}
        if sorted(current.values()) == sorted(wanted):
            self.authorized_keys = current
            return False
        self.authorized_keys = {
            str(index): key for index, key in enumerate(wanted, start=1)
        }
        return True

    @staticmethod
    def _group_name(group):
        """
        Return the name of a user group given its name, its URI or the
            dictionary returned by the switch.

        :param group: Group name, URI, {name: URI} dictionary or None.
        :return: Group name, or None.
        """
        if isinstance(group, dict):
            return next(iter(group), None)
        if isinstance(group, str):
            return group.rstrip("/").split("/")[-1]
        return None

    @PyaoscxModule.deprecated
    def get_uri(self):
        """
        Method used to obtain the specific local user URI.

        :return: Object's URI.
        """
        return self.path

    @PyaoscxModule.deprecated
    def was_modified(self):
        """
        Getter method for the __modified attribute.

        :return: True if the object was recently modified.
        """
        return self.modified
