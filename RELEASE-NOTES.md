# 2.7.0

## Notable Changes

**WARNING: TLS certificate validation is now enabled by default.** Sessions
that connect to a switch with a self-signed certificate must pass
`verify=False` (or the path of a CA bundle) explicitly.

* `Session`, `Session.login()` and `Session.from_session()` accept a `verify`
  parameter (`True` by default, or `False`, or a CA bundle path, like the
  `requests` library). Logout, requests, and firmware and file uploads honor
  the setting of the session. A TLS failure during login raises a
  `LoginError` with a hint.
* `Configuration.create_checkpoint()` no longer returns `False` when the
  switch refuses a duplicate checkpoint: it raises
  `DuplicateCheckpointError` (new, with the `identical_checkpoint` attribute
  when the optional `find_identical` parameter is set) when an identical
  checkpoint exists, or `CheckpointNameConflictError` (new) when the name is
  already used by a checkpoint with different content. Added
  `Configuration.list_checkpoints()`.
* Added `Configuration.set_auto_checkpoint()` and
  `Configuration.confirm_auto_checkpoint()` to arm and confirm the
  auto-checkpoint (confirmed commit) timer (CLI `checkpoint auto <N>` and
  `checkpoint auto confirm`).
* Sessions can be opened with the REST version `latest`, which uses the
  `/rest/latest/` endpoint and the newest REST API shipped with the library.
* Added many resource classes, mostly required by the matching modules of the
  Ansible collection:
  * AAA: `Aaa`, `AaaAccountingAttributes`, `AaaServerGroup`,
    `AaaServerGroupPrio`, `RadiusServer`, `TacacsServer`,
    `RadiusConfigAttribute`
  * RADIUS dynamic authorization and proxy:
    `RadiusDynamicAuthorization`, `RadiusDynamicAuthorizationClient`,
    `RadiusDynauthProxyClientGroup`, `RadiusDynauthProxyProfile`,
    `RadiusDynauthProxyServer`, `RadiusProxyClientGroup`,
    `RadiusProxyProfile`
  * Port access: `PortAccessGbp`, `PortAccessAbp`, `PortAccessPolicy`,
    `PortAccessCdpGroup`, `PortAccessLldpGroup` (and their entries),
    `PortAccessVlanGroup`, `CaptivePortalProfile`,
    `ClientProbeProfile`, `ClientProbeProfileEntry`
  * Routing: `PrefixList`, `PrefixListEntry`, `RouteMap`, `RouteMapEntry`,
    `BgpAspathFilter`, `BgpAspathFilterEntry`, `BgpCommunityFilter`,
    `BgpCommunityFilterEntry`, `PbrActionList`, `PbrActionListEntry`
  * EVPN: `Evpn`, `EvpnVlan`, `EvpnVlanAwareBundle`
  * Monitoring: `Mirror`, `MirrorEndpoint`, `SFlow`, `SFlowCollector`,
    `IpfixFlowRecord`, `IpfixFlowExporter`, `IpfixFlowMonitor`,
    `TrafficInsight`, `TrafficInsightMonitor`, `IpslaSource`,
    `IpslaResponder`, `IpslaTrackObject`, `SyslogRemote`
  * SNMP: `SnmpCommunity`, `SnmpTrap`, `SnmpView`, `SnmpViewEntry`,
    `Snmpv3User`
  * Security: `MacsecPolicy`, `MkaPolicy`, `Keychain`, `KeychainKey`,
    `Dhcpv4SnoopingGuardPolicy`, `Dhcpv6SnoopingGuardPolicy`,
    `Ipv6DestinationGuardPolicy`, `StaticIpBinding`
  * System: `User`, `Stp`, `NtpKey`, `NtpAssociation`, `AppRecognition`,
    `UdpBcastForwarderServer`
* `update()` of `Aaa`, `AaaAccountingAttributes`, `AaaServerGroup`,
  `AaaServerGroupPrio`, `RadiusDynamicAuthorization`, `Evpn` and
  `AppRecognition` now sends a PATCH instead of a PUT, so attributes the SDK
  does not read are preserved (new `PyaoscxModule._patch_data()`).
* Fixed `AppRecognition` `create()` and `get()` when the resource does not
  exist.
* Fixed the TCP flags of ACL entries (`AclEntry`): the capabilities
  `classifier_ace_tcp_flg` and `classifier_ace_est` advertised by the
  switches are now recognized, and a switch that does not advertise logging
  for permit entries only produces a warning instead of dropping `log`.
* Fixed `Ipv6.get_all()` (and so `Interface.get()`) failing when the switch
  returns the interface itself for an interface without IPv6 address.
* Fixed `DhcpRelay.get_all()` crashing on compound indexes, and
  `delete_attrs` crashing on read-only properties.
* Fixed `SnmpViewEntry.get_all()` with inline entry data, `Evpn` accepting a
  positional index, and `TunnelEndpoint` `network_id`, now kept as a
  multi-VNI map.
* Added the `Class` (`pyaoscx.traffic_class`) and `ClassEntry`
  (`pyaoscx.class_entry`) classes to manage traffic classes and their entries
  (CLI `class ip|ipv6|mac|gbp-ip|gbp-ipv6|gbp-mac|abp-ip|abp-ipv6`,
  `system/classes/{name},{type}`), required by the `aoscx_class` module.
* Added the `PortAccessRole` class to manage local port access roles (CLI
  `port-access role <name>`, `system/port_access_roles`), required by the
  `aoscx_port_access_role` module.
* Added `Device.set_virtual_mac()` to set or remove the global virtual MAC
  (CLI `virtual-mac`), advertised by EVPN as the router MAC of the symmetric
  IRB routes (`virtual_mac` attribute of `PUT /system`).
* Added `Device.set_gbp_enable()` to enable or disable Group Based Policy
  enforcement (CLI `gbp enable`, `GBP_enable` attribute of `PUT /system`).
* Added the `GbpRole` class to create, update or delete Group Based Policy
  roles (CLI `gbp role <name> <id>`, `system/gbp_role_name_id_maps`).
* Added `Configuration.upload_switch_config_cli_from_local()` and the
  `config_cli` / `operation` parameters of
  `Configuration.upload_switch_config()` to upload a local configuration in
  CLI format directly in the request payload (`PUT /configs/{name}`, no TFTP
  server needed), with `replace` (default) or `merge` operation.
  `Session.request()` accepts an optional `headers` parameter.
  When the switch rejects commands (HTTP 200 with `"state": "failure"`),
  a new `ConfigUploadError` is raised; its `errors` attribute holds the
  switch errors (`line`, `context`, `command`, `message`).
* Added `Interface.set_inter_vxlan_bridging_mode()` and an optional
  `inter_vxlan_bridging_mode` parameter to `Interface.configure_vxlan()` to
  manage the inter-VXLAN bridging mode (`deny`, `static-evpn`, `static-all`)
  of a VXLAN interface (CLI `inter-vxlan-bridging-mode`).
  A changed mode is first sent with a PATCH (`Session.request()` now accepts
  `PATCH`): the PUT used for the other attributes silently ignores attributes
  unknown to the firmware, while PATCH rejects them, so an unsupported mode
  raises `GenericOperationError` and nothing is applied.
* `GenericOperationError` states that the attribute is probably not supported
  by the switch platform or firmware version when the switch answers HTTP 400
  `invalid attribute: <name>`. A CLI configuration upload refused with HTTP
  400, 404, 405 or 415 raises a `GenericOperationError` stating that the CLI
  format upload is probably not supported by the switch.
* Fixed `PyaoscxFactory.bgp_neighbor()` raising `UnboundLocalError` when
  `family_type` was given; on an existing neighbor only the requested address
  family is now changed.
* Fixed `BgpRouter.create_bgp_neighbors()`: per address family settings
  (`activate`, `send_community`, `route_reflector_client`,
  `inbound_soft_reconfiguration`) are now sent as dictionaries keyed by
  address family, and merged with the existing neighbor configuration.
* Fixed `BgpNeighbor.update()` failing when no `local_interface` is set, and
  `BgpNeighbor.create()` sending an empty `local_interface`.
* `PyaoscxFactory.bgp_router_vrf()` accepts an optional `route_types` list
  (defaults to `["connected"]`), validates the address family, and keeps the
  redistribution of other address families.
* Fixed `BgpNeighbor.update()` sending create-only attributes
  (`is_peer_group`, `listen_ip_range`, `nbr_interface`, `origin`) in the PUT
  body.
* Fixed `BgpNeighbor` registering itself several times in its parent
  `BgpRouter`, and `BgpNeighbor.delete()` sending extra DELETE requests.
* `BgpRouter.create_bgp_neighbors()` accepts an `ebgp_hop_count` parameter
  (CLI `ebgp-multihop`, 1 to 255, 1 disables multihop).
* Fixed `BgpRouter` and `BgpNeighbor` updates failing once a route map is
  applied: `redistribute_route_map` and `route_maps` are returned by the
  switch with compound keys (`"ipv4-unicast,in"`) that it rejects on PUT.
  They are now converted to nested dictionaries when read (new
  `utils.nest_compound_keys()` helper).
* Added the `PortAccessAuthConfiguration` class to manage the per interface
  port access authentication settings (CLI `aaa authentication port-access
  dot1x authenticator | mac-auth` of an interface,
  `system/interfaces/{name}/port_access_auth_configurations/{method}`),
  required by the `aoscx_port_access_auth` module.
* Added `update_cfg_version()` to `Class` and to the port access policies
  (`PortAccessGbp`, `PortAccessAbp`, `PortAccessPolicy`): the switch only
  applies the entries of a traffic class or policy when its `cfg_version`
  changes (until then the running-config reports the user configuration as
  "currently being processed").
* Fixed `Aaa.update()` and `RadiusDynamicAuthorization.update()`: they sent a
  PUT of `/system` holding only their attribute, which reset every other
  system attribute (virtual MAC, NTP, GBP, ...) to its default value. They
  now send back the whole writable system configuration, like
  `Device.set_virtual_mac()`, through the new `utils.set_system_attribute()`
  helper.
* `RadiusServer.update()` now sends a PATCH with only the modified attributes
  instead of a PUT: the switch rejects the encrypted ClearPass password when
  it is sent back, while a PUT without it erases the ClearPass settings.
* `BgpRouter.networks_route_maps` and `BgpNeighbor.ORF_prefix_list` are also
  converted from compound keys to nested dictionaries, so that BGP routers
  and neighbors using them can be updated.
* Fixed `BgpNeighbor` URIs for unnumbered neighbors, which are named after
  their interface (for example `1/1/3`): the name is now encoded.
* Fixed `AggregateAddress`: `from_uri()` parsed the index of the URI
  wrongly, the object was never registered in a `BgpRouter` without
  aggregate addresses, and `delete()` sent extra DELETE requests.

* Fixed `VrfAddressFamily.update()`: the PUT body now includes the required
  `address_family` key, so import/export route targets of an existing VRF
  address family can be updated.
* Fixed duplicated entries in `Vrf.address_families`: a `VrfAddressFamily` is
  now registered exactly once in its parent VRF.

* Added REST API version modules for v10.13 and v10.16, enabling sessions and
  resources that require those API versions (for example, IPFIX, Traffic
  Insight, MACsec policies, and client probe profiles).

# 2.6.0

## Notable Changes

* Enhancements for ACL functionality
  * New functions for ACL attaching (interface, vlan)
  * Ports and protocols can be set by name, like in CLI
  * Validations of MAC and IP address
  * Validations of capabilities
  * New class to handle Object Groups
* Fixes for issues found internally

# 2.5.1

## Notable Changes

* Added support for LLDP neighbors

# 2.5.0

## Notable Changes

* Added support for LAG interface
* Added support for DNS configuration
* Added enhancements to VLAN module
  * New attributes: voice, igmp snooping and vsx-sync
* Bugfixes for Interface module related to vlan trunks

# 2.4.1

## Notable Changes

* Minor fix for Session
  * Remove printing of login resource URI

# 2.4.0

## Notable Changes

* Fixed bugs for firmware upload
* Fixed ACL entry functionality
* Added support MTU attribute to Interface class
* Fixed bugs for DHCP Relay class
* Added function to get firmware status
* Fully tested Port Security functionality
* Fixed OSPF active interface functionality
* Fixed readthedocs autogeneration
* New modules supported and fully tested:
  * mac.py
  * poe_interface.py
  * static_mac.py

# 2.3.1

## Notable Changes

* Fixed create_checkpoint function in configuration module
* Added support for Csrf Token
* Added support for Data planes
* Added support for REST v10.09
* Added function get_firmware_info to Device
* Remove repeated logic for open/login and close/logout functions in Session

# 2.3.0

## Notable Changes

* Fully tested the OSPFv2 and OSPFv3 functionality
* Bugfixes in other modules
* New modules supported for OSPF feature and fully tested:
  * ospf_area.py
  * ospf_interface.py
  * ospf_router.py
  * ospfv3_router.py
  * ospf_virtual_link.py
* This modules are not fully tested and therefore not supported yet:
  * bgp_neighbor.py
  * bgp_router.py
  * mac.py
  * poe_interface.py
  * static_mac.py
  * vrf.py
  * vsx.py
  * vrf_address_family.py

# 2.2.1

## Notable Changes

* Fixed VLAN Interface Active Gateway setting
* Removed type hinting for python version compliance
* Fixed bug when instantiating static nexthops
* Fixed port_security_enable()
  * invalid default values
  * MAC address validation
* Fixed bugs in PYAOSCX Exceptions instantiation
* Formatted python files with psf/black
* Fixed PEP8 compliance issues
* Added a deprecated decorator to warn about deprecated methods
* Made consistency changes on:
  * docstrings
  * string literal quotes and interpolation
  * whitespace
  * internal use of the connection session to the switch
  * code-formatting
* Deleted error.py
* Deleted exceptions/request_error.py

# 2.2.0

## Notable Changes

* Added support for the following modules:
   * Queue Profile
   * OSPF
   * QOS DSCP
   * VSX (in factory)
* Added updates to Interface modules for QoS
* Added global QoS profiles, QoS trust mode
* Added address family verification to Static Route
* Updated README.md with API requirements and note about Master branch
* Various Bugfixes
   * ACE modification
   * Missing self parameter in API method
   * Fixed circular import in VRF
   * Fixed Modifying dictionary during iteration error in ACL
   * Removed certain attributes when updating an ACL entry
   * Fixed QoS and QoSDSCP modules and imperative methods
   * Fixed interface for rate data type and trust mode in QoS
   * Fixed VRF in devices with different capabilities
   * Fixed invalid GET response for non-existing Interface
   * Fixed Schedule Profile attributes when updating
   * Remove call to get() in mac.py's get_all()
   * Fixed config_attrs if calling get() without selector
   * Shorten payloads for network requests
   * Verification added for missing PoE capability
   * Fixed isl_port interface instantiation
   * Added missing import and decorator in interface module
   * Added missing parameter to logging call in QoS


# 2.1.0

## Notable Changes

* Added support for the following modules:
   * MAC
   * QoS
   * PoE
* Added support for REST version 10.08
* Bug fixes in ACL and Interface modules
* General code quality improvements for maintainability
* netaddr was added as a dependency


# 2.0.0

## Notable Changes
**WARNING: V2 is NOT backwards compatible with v1 and earlier**
* Huge overhaul of the design - the libraries now use factories in order for the code to be more object oriented.
  Please read the [Design document](pyaoscx/DESIGN.md) file for more information.
* Removed previous workflow examples (defunct) and added /workflows/workflow.py as an example for using the new design
* Added directories for supporting files in /rest/v1 and /rest/v10_04
* Most of the previous libraries have been updated, but there are unsupported modules that are pending updates below:
   * ARP
   * Common_ops
   * EVPN
   * LLDP
   * Loop Protect
   * MAC
   * NAE
   * QoS
   * System
   * VXLAN
* Additionally, a few libraries have been migrated into other libraries:
   * bgp.py is now split between bgp_router.py and bgp_neighbor.py
   * config. py is now configuration.py
   * dhcp.py is now dhcp_relay.py
   * lag.py is now integrated into interface.py
   * ospf.py is now split between ospf_area.py, ospf_interface.py, and ospf_router.py


# 1.0.0

## Notable Changes
* Made changes to setup.py to update the PyPi information

# 0.3.0

## Notable Changes
* Added nae.py, a new module to provide functionality for interacting with NAE scripts and agents.
* Added a function 'create_first_password' to setup.py to support logging into a factory default switch and handling the mandatory password creation.

# 0.2.2

## Notable Changes
* Minor bug fix in system.py module

# 0.2.1

## Notable Changes
* Modified setup.py to mandate the Python3 requirement

# 0.2.0

## Notable Changes
Updates to the following files:

* access_security.py
* acl.py
* common_ops.py
* evpn.py
* interface.py
* lag.py
* ospf.py
* port.py
* qos.py
* vsx.py

# 0.1.2

## Notable Changes
* Fixed '_create_l3_lag_interface' to configure each member port to belong to the L3 LAG.

# 0.1.1

## Notable Changes
* None--a version-up was required due to accidentally uploading the wrong code as version 0.1.0 to PyPI and not being able to delete it nor re-use the version number.

# 0.1.0

## Notable Changes
* This is the initial release for the AOS-CX Python libraries, example sample data, and workflows.
* For this release, it is recommended to only utilize the v1 API due to current issues that are listed in the Known Issues section.

## Known Issues
 * Issue with v10.04 REST API prevents updating an Interface table entry's OSPF authentication information. This affects workflows:
    * configure_ospf.py
