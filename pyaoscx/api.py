# (C) Copyright 2019-2022 Hewlett Packard Enterprise Development LP.
# Apache License 2.0

from abc import ABC, abstractmethod
from importlib import import_module

from pyaoscx.exceptions.parameter_error import ParameterError


class API(ABC):
    """
    Generic API class, that handles REST API versioning.
    """

    license = "Apache-2.0"

    def __str__(self):
        return self.version

    @classmethod
    def create(cls, target_version):
        """
        Translate the version string name to a valid python symbol.

        :param cls: API Class object.
        :param target_version: String with the API Version.
        :return api: API object.
        """
        version_name = "v" + target_version.replace(".", "_")

        if target_version == "latest":
            # Resolve "latest" to the newest shipped API version.
            from pkgutil import iter_modules
            from pyaoscx import rest

            versions = sorted(
                m.name
                for m in iter_modules(rest.__path__)
                if m.name.startswith("v10_")
            )
            version_name = versions[-1] if versions else "v10_09"

        try:
            # Import the appropriate API class based on the name.
            target_module = "pyaoscx.rest.{0}.api".format(version_name)
            api_class = getattr(import_module(target_module), version_name)

        except ModuleNotFoundError:
            raise ParameterError("Provided API version is not valid")

        return api_class()

    @classmethod
    @abstractmethod
    def __init__(self):
        """
        This method must be overwritten in the derived classes to set up the
            internal attributes, like version as minimum.
        """
        pass

    def valid_depth(self, depth):
        """
        Verifies if given depth is valid for the current API version.

        :param depth: Integer
        :return valid: Boolean True if depth is valid.
        """
        return depth in self.valid_depths

    def get_index(self, obj):
        """
        Method used to obtain the correct format of the objects information
            which depends on the Current API version.

        :param obj: PyaoscxModule object.
        :return info: Dictionary in the form of:
            "keepalive_vrf": {
            "keepalive_name": "Resource uri",
            }.
        """
        key_str = ""
        length = len(obj.indices)
        attributes = []
        for i in range(length):
            attr_name = obj.indices[i]
            attr_value = getattr(obj, attr_name)
            if not isinstance(attr_value, str):
                attr_value = str(attr_value)
            attributes.append(attr_value)

        key_str = ",".join(attributes)
        info = {key_str: obj.get_uri()}
        return info

    def get_keys(self, response_data, module_name=None):
        """
        Given a response_data obtain the indices of said dictionary and return
            them. Get keys should be used for only one element in the
            dictionary.

        :param response_data: a dictionary object in the form of:
            {
            "idx_1,idx_2": "/rest/v10.0X/system/<module>/<idx_1>,<idx_2>",
            }
        :return indices: List of indices.
        """
        indices = None
        for k, v in response_data.items():
            indices = k

        indices = indices.split(",")
        return indices

    def get_uri_from_data(self, data):
        """
        Given a response data, create a list of URI items. In this Version the
            data is a dict.

        :param data: Dictionary containing URI data in the form of:
            {
            '<name>': '/rest/v10.0X/system/<module>/<name>',
            '<name>': '/rest/v10.0X/system/<module>/<name>',
            '<name>': '/rest/v10.0X/system/<module>/<name>'
            }.
        :return uri_list: a list containing the input dictionary's values.
            Example:
            [
            '/rest/v10.0X/system/<module>/<name>',
            '/rest/v10.0X/system/<module>/<name>'
            ].
        """
        uri_list = []
        for k, v in data.items():
            uri_list.append(v)

        return uri_list

    def get_module_class(self, session, name):
        """
        Get a module's class given a session, and the module's name.

        :param session: pyaoscx.Session object used to represent a logical
            connection to the device.
        :param name: Name of the module's class to be imported.
        """
        module_names = {
            "Interface": "rest.v{0}.interface".format(
                self.version.replace(".", "_")
            ),
            "Aaa": "aaa",
            "AaaAccountingAttributes": "aaa_accounting_attributes",
            "AaaServerGroup": "aaa_server_group",
            "AaaServerGroupPrio": "aaa_server_group_prio",
            "ACL": "acl",
            "AclEntry": "acl_entry",
            "AggregateAddress": "aggregate_address",
            "AppRecognition": "app_recognition",
            "BgpAspathFilter": "bgp_aspath_filter",
            "BgpAspathFilterEntry": "bgp_aspath_filter_entry",
            "BgpCommunityFilter": "bgp_community_filter",
            "BgpCommunityFilterEntry": "bgp_community_filter_entry",
            "BgpNeighbor": "bgp_neighbor",
            "BgpRouter": "bgp_router",
            "CaptivePortalProfile": "captive_portal_profile",
            "Class": "class",
            "ClassEntry": "class_entry",
            "ClientProbeProfile": "client_probe_profile",
            "ClientProbeProfileEntry": "client_probe_profile_entry",
            "DhcpRelay": "dhcp_relay",
            "Dhcpv4SnoopingGuardPolicy": "dhcpv4_snooping_guard_policy",
            "Dhcpv6SnoopingGuardPolicy": "dhcpv6_snooping_guard_policy",
            "Evpn": "evpn",
            "EvpnVlan": "evpn_vlan",
            "EvpnVlanAwareBundle": "evpn_vlan_aware_bundle",
            "IpfixFlowExporter": "ipfix_flow_exporter",
            "IpfixFlowMonitor": "ipfix_flow_monitor",
            "IpfixFlowRecord": "ipfix_flow_record",
            "IpslaResponder": "ipsla_responder",
            "IpslaSource": "ipsla_source",
            "IpslaTrackObject": "ipsla_track_object",
            "Ipv6": "ipv6",
            "Ipv6DestinationGuardPolicy": "ipv6_destination_guard_policy",
            "Keychain": "keychain",
            "KeychainKey": "keychain_key",
            "LLDPNeighbor": "lldp_neighbor",
            "Mac": "mac",
            "MacsecPolicy": "macsec_policy",
            "Mirror": "mirror",
            "MirrorEndpoint": "mirror_endpoint",
            "MkaPolicy": "mka_policy",
            "NtpAssociation": "ntp_association",
            "NtpKey": "ntp_key",
            "ObjectGroup": "object_group",
            "OspfArea": "ospf_area",
            "OspfInterface": "ospf_interface",
            "OspfRouter": "ospf_router",
            "Ospfv3Router": "ospfv3_router",
            "OspfVlink": "ospf_virtual_link",
            "PbrActionList": "pbr_action_list",
            "PbrActionListEntry": "pbr_action_list_entry",
            "PoEInterface": "poe_interface",
            "PortAccessAbp": "port_access_abp",
            "PortAccessAuthConfiguration": "port_access_auth_configuration",
            "PortAccessCdpGroup": "port_access_device_group",
            "PortAccessGbp": "port_access_gbp",
            "PortAccessLldpGroup": "port_access_device_group",
            "PortAccessPolicy": "port_access_policy",
            "PortAccessRole": "port_access_role",
            "PortAccessVlanGroup": "port_access_vlan_group",
            "PrefixList": "prefix_list",
            "PrefixListEntry": "prefix_list_entry",
            "RadiusDynamicAuthorization": "radius_dynamic_authorization",
            "RadiusDynamicAuthorizationClient": (
                "radius_dynamic_authorization_client"
            ),
            "Aaa": "aaa",
            "PortAccessAuthConfiguration": "port_access_auth_configuration",
            "LLDPNeighbor": "lldp_neighbor",
            "Mac": "mac",
            "StaticMac": "static_mac",
            "Qos": "qos",
            "QosCos": "qos_cos",
            "QosDscp": "qos_dscp",
            "Queue": "queue",
            "QueueProfile": "queue_profile",
            "QueueProfileEntry": "queue_profile_entry",
            "RadiusConfigAttribute": "radius_config_attribute",
            "RadiusDynamicAuthorization": "radius_dynamic_authorization",
            "RadiusDynamicAuthorizationClient": "radius_dynamic_authorization_client",
            "RadiusDynauthProxyClientGroup": "radius_dynauth_proxy_client_group",
            "RadiusDynauthProxyProfile": "radius_dynauth_proxy_profile",
            "RadiusDynauthProxyServer": "radius_dynauth_proxy_server",
            "RadiusProxyClientGroup": "radius_proxy_client_group",
            "RadiusProxyProfile": "radius_proxy_profile",
            "RadiusServer": "radius_server",
            "RouteMap": "route_map",
            "RouteMapEntry": "route_map_entry",
            "SFlow": "sflow",
            "SFlowCollector": "sflow_collector",
            "SnmpCommunity": "snmp_community",
            "SnmpTrap": "snmp_trap",
            "SnmpView": "snmp_view",
            "SnmpViewEntry": "snmp_view_entry",
            "Snmpv3User": "snmpv3_user",
            "StaticIpBinding": "static_ip_binding",
            "StaticMac": "static_mac",
            "StaticNexthop": "static_nexthop",
            "StaticRoute": "static_route",
            "Stp": "stp",
            "SyslogRemote": "syslog_remote",
            "TacacsServer": "tacacs_server",
            "TrafficInsight": "traffic_insight",
            "TrafficInsightMonitor": "traffic_insight_monitor",
            "CaptivePortalProfile": "captive_portal_profile",
            "PortAccessRole": "port_access_role",
            "PortAccessVlanGroup": "port_access_vlan_group",
            "Class": "traffic_class",
            "ClassEntry": "class_entry",
            "PortAccessGbp": "port_access_gbp",
            "PortAccessAbp": "port_access_abp",
            "PortAccessPolicy": "port_access_policy",
            "GbpRole": "gbp_role",
            "AaaServerGroup": "aaa_server_group",
            "RadiusServer": "radius_server",
            "TacacsServer": "tacacs_server",
            "TunnelEndpoint": "tunnel_endpoint",
            "UdpBcastForwarderServer": "udp_bcast_forwarder_server",
            "User": "user",
            "Vlan": "vlan",
            "Vni": "vni",
            "Vrf": "vrf",
            "VrfAddressFamily": "vrf_address_family",
            "Vsx": "vsx",
        }
        if name not in module_names:
            raise ParameterError(
                "Wrong module name. {0} doesn't exist".format(name)
            )
        return getattr(import_module("pyaoscx." + module_names[name]), name)

    def get_module(self, session, module, index_id=None, **kwargs):
        """
        Create a module object given a response data and the module's type.

        :param session: pyaoscx.Session object used to represent a logical
            connection to the device
        :param module: Name representing the module which is about to be
            created
        :param index_id: The module index_id or ID
        :return object: Return object same as module
        """
        module_class = self.get_module_class(session, module)

        if module == "OspfArea":
            return self._create_ospf_area(
                module_class, session, index_id, **kwargs
            )
        elif module == "Vsx":
            return self._create_vsx(module_class, session, **kwargs)
        elif module == "Evpn":
            return module_class(session, **kwargs)
        else:
            return module_class(session, index_id, **kwargs)

    def _create_vsx(self, module_class, session, **kwargs):
        return module_class(session, **kwargs)
