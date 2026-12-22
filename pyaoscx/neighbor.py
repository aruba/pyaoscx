# (C) Copyright 2024 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

import json
import logging
import re

from copy import deepcopy

from urllib.parse import quote_plus, unquote_plus

from pyaoscx.exceptions.generic_op_error import GenericOperationError
from pyaoscx.exceptions.parameter_error import ParameterError
from pyaoscx.exceptions.response_error import ResponseError

from pyaoscx.utils import util as utils

from pyaoscx.pyaoscx_module import PyaoscxModule


class Neighbor(PyaoscxModule):
    """
    Provide information from the ARP (IPv4) and ND (IPv6) neighbor table of a
        VRF on AOS-CX devices.
    """

    collection_uri = "system/vrfs/{vrf}/neighbors"
    object_uri = collection_uri + "/{ip_address},{port}"
    indices = ["ip_address", "port"]
    resource_uri_name = "neighbors"

    address_families = ["ipv4", "ipv6"]
    # Attributes referencing an Interface, as {"<name>": "<uri>"}
    interface_attrs = ["port", "phy_port"]

    def __init__(self, session, ip_address, port, parent_vrf):
        """
        :param session: pyaoscx.Session object used to represent a logical
            connection to the device.
        :param ip_address: String IPv4 or IPv6 address of the neighbor.
        :param port: Name or Interface object of the logical port on which
            the neighbor was learnt (for example '1/1/3', 'lag1' or
            'vlan10').
        :param parent_vrf: Name or Vrf object of the VRF of the neighbor.
        """
        self.session = session
        self.ip_address = ip_address
        self.port = (
            session.api.get_module(session, "Interface", port)
            if isinstance(port, str)
            else port
        )
        self._parent_vrf = (
            session.api.get_module(session, "Vrf", parent_vrf)
            if isinstance(parent_vrf, str)
            else parent_vrf
        )
        self.config_attrs = []
        self.materialized = False
        self._original_attributes = {}
        self.__modified = False
        uri_indices = {
            "vrf": quote_plus(self._parent_vrf.name),
            "ip_address": quote_plus(ip_address),
            "port": quote_plus(self.port.name),
        }
        self.collection_uri = self.collection_uri.format(**uri_indices)
        self.object_uri = self.object_uri.format(**uri_indices)
        self.base_uri = self.collection_uri
        self.path = self.object_uri

    @property
    def modified(self):
        """
        Return boolean with whether this object has been modified.
        """
        return self.__modified

    def _set_attributes(self, data):
        """
        Fill the object with the data returned by the switch, the interface
            references being converted to Interface objects.

        :param data: Dictionary with the attributes of the neighbor.
        """
        utils.create_attrs(self, data)
        self._original_attributes = deepcopy(data)
        for attr in self.interface_attrs:
            value = getattr(self, attr, None)
            if isinstance(value, dict) and value:
                setattr(
                    self,
                    attr,
                    self.session.api.get_module(
                        self.session, "Interface", next(iter(value))
                    ),
                )
        self.materialized = True

    @classmethod
    def _check_address_family(cls, address_family):
        """
        Check that the address family is 'ipv4', 'ipv6' or None.

        :param address_family: String address family to check.
        """
        if address_family not in [None] + cls.address_families:
            raise ParameterError(
                "Invalid address family {0}, it must be one of {1}".format(
                    address_family, ", ".join(cls.address_families)
                )
            )

    @PyaoscxModule.connected
    def get(self, depth=None, selector="status"):
        """
        Perform a GET call to retrieve data for a neighbor table entry and
            fill the object with the incoming attributes. The 'port' and
            'phy_port' attributes are Interface objects.

        :param depth: Integer deciding how many levels into the API JSON that
            references will be returned.
        :param selector: Alphanumeric option to select specific information to
            return.
        :return: Returns True if no exception is raised.
        """
        logging.info("Retrieving %s from switch", self)
        selector = selector or "status"
        data = self._get_data(depth, selector)
        self._set_attributes(data)
        return True

    @classmethod
    def get_all(cls, session, parent_vrf, address_family=None):
        """
        Perform a GET call to retrieve all the neighbors of a VRF (CLI 'show
            arp vrf <vrf>' and 'show ipv6 neighbors vrf <vrf>') and create a
            dictionary containing each Neighbor, filled with its attributes.

        :param cls: Object's class.
        :param session: pyaoscx.Session object used to represent a logical
            connection to the device.
        :param parent_vrf: Name or Vrf object of the VRF.
        :param address_family: Optional string, 'ipv4' to only return the ARP
            entries or 'ipv6' to only return the ND entries. All the entries
            are returned by default.
        :return: Dictionary containing '<ip_address>,<port>' as keys and
            Neighbor objects as values.
        """
        logging.info("Retrieving all %s data from switch", cls.__name__)
        cls._check_address_family(address_family)
        vrf_name = (
            parent_vrf if isinstance(parent_vrf, str) else parent_vrf.name
        )
        uri = cls.collection_uri.format(vrf=quote_plus(vrf_name))
        params = {"depth": 2}
        if address_family:
            params["filter"] = "address_family:{0}".format(address_family)
        try:
            response = session.request("GET", uri, params=params)
        except Exception as e:
            raise ResponseError("GET", e)

        if not utils._response_ok(response, "GET"):
            raise GenericOperationError(response.text, response.status_code)

        neighbors = {}
        for index, data in json.loads(response.text).items():
            port = next(iter(data["port"]))
            neighbor = cls(session, data["ip_address"], port, parent_vrf)
            neighbor._set_attributes(data)
            neighbors[index] = neighbor
        return neighbors

    @classmethod
    def get_facts(cls, session, address_family=None):
        """
        Perform a GET call to retrieve the neighbors of all the VRFs and their
            data.

        :param cls: Class reference.
        :param session: pyaoscx.Session object used to represent a logical
            connection to the device.
        :param address_family: Optional string, 'ipv4' to only return the ARP
            entries or 'ipv6' to only return the ND entries. All the entries
            are returned by default.
        :return facts: Dictionary containing VRF names as keys and
            dictionaries of '<ip_address>,<port>' keys and neighbor data as
            values.
        """
        logging.info("Retrieving the switch neighbors facts")
        cls._check_address_family(address_family)
        uri = cls.collection_uri.format(vrf=quote_plus("*"))
        params = {"depth": session.api.default_facts_depth}
        if address_family:
            params["filter"] = "address_family:{0}".format(address_family)
        try:
            response = session.request("GET", uri, params=params)
        except Exception as e:
            raise ResponseError("GET", e)

        if not utils._response_ok(response, "GET"):
            raise GenericOperationError(response.text, response.status_code)

        return json.loads(response.text)

    @classmethod
    def from_response(cls, session, response_data):
        """
        Create a Neighbor object given a response_data related to the
            Neighbor object.

        :param cls: Object's class.
        :param session: pyaoscx.Session object used to represent a logical
            connection to the device.
        :param response_data: The response must be a dictionary of the form:
            { "<ip_address>,<port>": URL }, with URL:
            ".../system/vrfs/<vrf>/neighbors/<ip_address>,<port>"
        :return: Neighbor object.
        """
        neighbor_uri = next(iter(response_data.values()))
        _, neighbor = cls.from_uri(session, neighbor_uri)
        return neighbor

    @classmethod
    def from_uri(cls, session, uri):
        """
        Create a Neighbor object given a URI.

        :param cls: Object's class.
        :param session: pyaoscx.Session object used to represent a logical
            connection to the device.
        :param uri: a String with a URI.
        :return: tuple containing both the '<ip_address>,<port>' index and the
            Neighbor object.
        """
        index_pattern = re.compile(
            r"(.*)vrfs/(?P<vrf>[^/]+)/neighbors/(?P<ip>[^,/]+),(?P<port>[^/]+)"
        )
        match = index_pattern.match(uri)
        ip_address = unquote_plus(match.group("ip"))
        port = unquote_plus(match.group("port"))
        neighbor = cls(
            session, ip_address, port, unquote_plus(match.group("vrf"))
        )
        return "{0},{1}".format(ip_address, port), neighbor

    @PyaoscxModule.connected
    def apply(self):
        """
        Not applicable for Neighbor, the neighbor table is read-only.
        """
        pass

    @PyaoscxModule.connected
    def update(self):
        """
        Not applicable for Neighbor, the neighbor table is read-only.
        """
        pass

    @PyaoscxModule.connected
    def create(self):
        """
        Not applicable for Neighbor, the neighbor table is read-only.
        """
        pass

    @PyaoscxModule.connected
    def delete(self):
        """
        Not applicable for Neighbor, the neighbor table is read-only.
        """
        pass

    def __str__(self):
        return "Neighbor {0} on {1} in VRF {2}".format(
            self.ip_address, self.port.name, self._parent_vrf.name
        )

    @property
    def info_format(self):
        """
        Method used to obtain correct object format for referencing inside
            other objects.

        return: Object format depending on the API Version.
        """
        return self.session.api.get_index(self)
