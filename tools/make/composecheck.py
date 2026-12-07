"""The invariants compose.yaml's networks, mounts and settings must keep,
checked on the config compose renders (`docker compose config --format json`).

They hold the scanners' only ways out to the two egresses, and a Tor scan's
only way out to Tor:

- outrider is on default alone, outrider-egress on scan and outbound,
  outrider-egress-tor on scan and tor-link, outrider-tor on tor-link and
  tor-out, and every other service, a scanner, on scan alone. scan and
  tor-link are internal, and only outrider-egress and outrider-tor are on a
  network with a route out, outrider's default aside.
- tor-link has one pinned subnet, in which outrider-tor and
  outrider-egress-tor have fixed addresses. The Tor egress dials Tor's SOCKS
  port by address, since it resolves no name, and Tor admits only the Tor
  egress's address, so the settings that name them must agree with them.
  outrider-egress-tor runs in Tor mode, and outrider-egress sets neither Tor
  variable.
- Each named volume is mounted by the services listed for it, each read-only
  or read-write as listed, and by no other, and the file declares or mounts
  no volume the layout does not list. No service takes another container's
  volumes through volumes_from. The mounts are the access control between
  the server and the containers it shares no network with.
- No service mounts anything but named volumes, except outrider's bind of
  its state directory at /data, from wherever the install keeps it but the
  host's root, and its binds of the host's /etc/localtime and /etc/timezone,
  each at its own path. No named volume is external, names a driver but
  local or sets driver_opts, and the file declares no secrets or configs,
  since each can bind a host path past the mounts. So no container reaches a
  host path such as the Docker socket but through the state directory the
  install chooses. compose renders a service's tmpfs apart from its mounts.
- No service but outrider sets a time zone, locale or proxy variable or mounts
  the host's time zone, so the scanners' browsers look the same on both
  routes and no tool goes around egress.

Runs only inside the build container, as a gate step.
"""

from __future__ import annotations

import ipaddress
import posixpath
from dataclasses import dataclass
from typing import TYPE_CHECKING, TypeGuard

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

SERVER = "outrider"
EGRESS = "outrider-egress"
EGRESS_TOR = "outrider-egress-tor"
TOR = "outrider-tor"
TOR_LINK = "tor-link"
TOR_SOCKS_PORT = 9050

# The networks of each named service. Every other service is a scanner.
_NETWORKS = {
    SERVER: frozenset({"default"}),
    EGRESS: frozenset({"scan", "outbound"}),
    EGRESS_TOR: frozenset({"scan", TOR_LINK}),
    TOR: frozenset({TOR_LINK, "tor-out"}),
}
_SCANNER_NETWORKS = frozenset({"scan"})
_INTERNAL = ("scan", TOR_LINK)
# The services that may be on a network with a route out, besides the
# server's default.
_OUTBOUND = frozenset({EGRESS, TOR})

_RW = False
_RO = True
# Each named volume's mounters, and whether each mounts it read-only. A
# job-<name> volume's are the server and outrider-<name>, both read-write.
_VOLUMES: dict[str, dict[str, bool]] = {
    "scope": {SERVER: _RW, EGRESS: _RO},
    "scope-tor": {SERVER: _RW, EGRESS_TOR: _RO},
    "egress-log": {EGRESS: _RW, SERVER: _RO},
    "egress-tor-log": {EGRESS_TOR: _RW, SERVER: _RO},
    "tor-control": {SERVER: _RW, TOR: _RW},
    "tor-data": {TOR: _RW},
}
_JOB_PREFIX = "job-"
# Tor's state must outlive the container on a volume compose manages.
_TOR_DATA = "tor-data"

_TOR_VARIABLES = ("OUTRIDER_EGRESS_MODE", "OUTRIDER_EGRESS_TOR_SOCKS")
# Upper case. Any LC_ variable counts too.
_SERVER_ONLY_VARIABLES = frozenset(
    {"TZ", "LANG", "LANGUAGE", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY"}
)
_LOCALE_PREFIX = "LC_"
_SERVER_ONLY_MOUNTS = frozenset({"/etc/localtime", "/etc/timezone"})
# The one mount kind the layout takes, and the targets outrider alone may bind
# from the host: its state directory and the host's time zone.
_VOLUME = "volume"
_DATA = "/data"
_SERVER_BINDS = frozenset({_DATA}) | _SERVER_ONLY_MOUNTS
# The top-level keys whose entries a host file can back, past every mount.
_HOST_FILE_KEYS = ("configs", "secrets")
# The one volume driver the layout takes. compose renders a volume that names
# none without the key.
_LOCAL_DRIVER = "local"


@dataclass(frozen=True, slots=True)
class _Mount:
    kind: str
    source: str
    target: str
    read_only: bool


@dataclass(frozen=True, slots=True)
class _Service:
    name: str
    # Each network the service joins, with its fixed address there, empty
    # when it has none.
    networks: dict[str, str]
    mounts: tuple[_Mount, ...]
    # Whether the service sets volumes_from, which compose keeps as its own
    # key rather than as mounts.
    volumes_from: bool
    # A variable passed through without a value is empty.
    environment: dict[str, str]


@dataclass(frozen=True, slots=True)
class _Network:
    internal: bool
    subnets: tuple[str, ...]


def problems(config: Mapping[str, object]) -> list[str]:
    """Every invariant the rendered config breaks, one line each naming the
    service, network or volume. Empty when it keeps them all."""
    try:
        services = [_service(name, doc) for name, doc in _field(config, "services").items()]
        networks = {name: _network(name, doc) for name, doc in _field(config, "networks").items()}
        volumes = {
            name: _object(doc, f"volume {name}") for name, doc in _field(config, "volumes").items()
        }
    except ValueError as exc:
        return [str(exc)]
    declared = set(volumes)
    by_name = {service.name: service for service in services}
    found = [f"service {name} is missing" for name in _NETWORKS if name not in by_name]
    found += _network_problems(services, networks)
    found += _tor_link_problems(by_name, networks.get(TOR_LINK))
    found += _mode_problems(by_name)
    found += _volume_problems(services, declared)
    found += _mount_kind_problems(services)
    found += _host_path_problems(config, volumes)
    found += _server_only_problems(services)
    return found


def _network_problems(services: Iterable[_Service], networks: Mapping[str, _Network]) -> list[str]:
    found = [
        f"network {name} is not internal"
        for name in _INTERNAL
        if not (name in networks and networks[name].internal)
    ]
    for service in services:
        joined = frozenset(service.networks)
        want = _NETWORKS.get(service.name, _SCANNER_NETWORKS)
        if joined != want:
            found.append(f"service {service.name} is on {_list(joined)}, not {_list(want)}")
        found.extend(
            f"service {service.name} is on {name}, which is not internal"
            for name in sorted(joined)
            if not (name in networks and networks[name].internal)
            and service.name not in _OUTBOUND
            and (service.name, name) != (SERVER, "default")
        )
    return found


def _tor_link_problems(services: Mapping[str, _Service], link: _Network | None) -> list[str]:
    """Whether Tor and the Tor egress have fixed addresses on tor-link's one
    subnet, and name each other by them."""
    if link is None:
        return [f"network {TOR_LINK} is missing"]
    if len(link.subnets) != 1:
        return [f"network {TOR_LINK} has {len(link.subnets)} pinned subnets, not one"]
    try:
        subnet = ipaddress.ip_network(link.subnets[0])
    except ValueError:
        return [f"network {TOR_LINK}'s subnet {link.subnets[0]} is not a network"]
    found: list[str] = []
    addresses: dict[str, str] = {}
    for name in (TOR, EGRESS_TOR):
        service = services.get(name)
        # A missing service, or one off tor-link, is reported already.
        if service is None or TOR_LINK not in service.networks:
            continue
        address = service.networks[TOR_LINK]
        if not address:
            found.append(f"service {name} has no fixed address on {TOR_LINK}")
        elif not _within(address, subnet):
            found.append(f"service {name}'s address {address} is outside {TOR_LINK}'s {subnet}")
        else:
            addresses[name] = address
    if len(addresses) < len((TOR, EGRESS_TOR)):
        return found
    tor, egress_tor = addresses[TOR], addresses[EGRESS_TOR]
    found += _expect(services[TOR], "OUTRIDER_TOR_SOCKS_ADDRESS", tor)
    found += _expect(services[TOR], "OUTRIDER_TOR_CLIENT_ADDRESS", egress_tor)
    found += _expect(services[EGRESS_TOR], "OUTRIDER_EGRESS_TOR_SOCKS", f"{tor}:{TOR_SOCKS_PORT}")
    return found


def _mode_problems(services: Mapping[str, _Service]) -> list[str]:
    found: list[str] = []
    if EGRESS_TOR in services:
        found += _expect(services[EGRESS_TOR], "OUTRIDER_EGRESS_MODE", "tor")
    if EGRESS in services:
        found.extend(
            f"service {EGRESS} sets {name}, which only {EGRESS_TOR} may"
            for name in _TOR_VARIABLES
            if name in services[EGRESS].environment
        )
    return found


def _volume_problems(services: Iterable[_Service], declared: set[str]) -> list[str]:
    mounted: dict[str, set[tuple[str, bool]]] = {}
    found: list[str] = []
    for service in services:
        if service.volumes_from:
            found.append(
                f"service {service.name} sets volumes_from, which mounts another "
                "container's volumes past the layout"
            )
        for mount in service.mounts:
            if mount.kind == _VOLUME and mount.source:
                mounted.setdefault(mount.source, set()).add((service.name, mount.read_only))
    want = dict(_VOLUMES)
    for name in sorted(declared | set(mounted)):
        if name.startswith(_JOB_PREFIX):
            want[name] = {SERVER: _RW, f"outrider-{name.removeprefix(_JOB_PREFIX)}": _RW}
        elif name not in want:
            found.append(
                f"volume {name}, mounted by {_mounters(mounted.get(name, set()))}, "
                "is not one the layout lists"
            )
    found += [
        f"volume {name} is mounted by {_mounters(mounted.get(name, set()))}, "
        f"not {_mounters(set(mounters.items()))}"
        for name, mounters in want.items()
        if mounted.get(name, set()) != set(mounters.items())
    ]
    if _TOR_DATA not in declared:
        found.append(f"volume {_TOR_DATA} is not a named volume the file declares")
    return found


def _mount_kind_problems(services: Iterable[_Service]) -> list[str]:
    found: list[str] = []
    for service in services:
        for mount in service.mounts:
            if mount.kind == _VOLUME:
                continue
            if service.name == SERVER and mount.kind == "bind" and mount.target in _SERVER_BINDS:
                found += _server_bind_problems(mount)
            else:
                found.append(
                    f"service {service.name} mounts {mount.source or 'nothing'} at "
                    f"{mount.target} as a {mount.kind} mount, and the layout mounts only "
                    "named volumes"
                )
    return found


def _server_bind_problems(mount: _Mount) -> list[str]:
    """What is wrong with one of outrider's binds at _SERVER_BINDS. /data
    takes the install's state directory, wherever that is but the host's root,
    and a time zone file only the host's own at the same path."""
    if mount.target == _DATA:
        if posixpath.normpath(mount.source).strip("/"):
            return []
        return [f"service {SERVER} binds the host's root, {mount.source}, at {_DATA}"]
    if mount.source == mount.target:
        return []
    bound = f"service {SERVER} binds {mount.source} at {mount.target}"
    return [f"{bound}, which takes only the host's own {mount.target}"]


def _host_path_problems(
    config: Mapping[str, object], volumes: Mapping[str, Mapping[str, object]]
) -> list[str]:
    """The declarations that can bind a host path without a service's mount:
    a named volume made outside compose (external), one of a driver but the
    local one, such as a plugin's, one with driver_opts, such as the local
    driver's bind of a device, and any secret or config, each of which a file
    can back."""
    found: list[str] = []
    for name, doc in sorted(volumes.items()):
        if doc.get("external"):
            found.append(f"volume {name} is external, which can bind a host path past the layout")
        driver = doc.get("driver", _LOCAL_DRIVER)
        if driver != _LOCAL_DRIVER:
            found.append(
                f"volume {name} has the driver {driver!r}, not {_LOCAL_DRIVER!r}, which can "
                "bind a host path past the layout"
            )
        if doc.get("driver_opts"):
            found.append(
                f"volume {name} sets driver_opts, which can bind a host path past the layout"
            )
    found += [
        f"the file declares {key}, which can bind a host path past the layout"
        for key in _HOST_FILE_KEYS
        if config.get(key)
    ]
    return found


def _server_only_problems(services: Iterable[_Service]) -> list[str]:
    found: list[str] = []
    for service in services:
        if service.name == SERVER:
            continue
        found.extend(
            f"service {service.name} sets {name}, which only {SERVER} may"
            for name in sorted(service.environment)
            if name.upper() in _SERVER_ONLY_VARIABLES or name.upper().startswith(_LOCALE_PREFIX)
        )
        found.extend(
            f"service {service.name} mounts {mount.target}, which only {SERVER} may"
            for mount in service.mounts
            if mount.target in _SERVER_ONLY_MOUNTS
        )
    return found


def _expect(service: _Service, name: str, value: str) -> list[str]:
    got = service.environment.get(name)
    if got == value:
        return []
    shown = "nothing" if got is None else repr(got)
    return [f"service {service.name} sets {name} to {shown}, not {value!r}"]


def _within(address: str, subnet: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    try:
        return ipaddress.ip_address(address) in subnet
    except ValueError:
        return False


def _list(names: Iterable[str]) -> str:
    return ", ".join(sorted(names)) or "no network"


def _mounters(mounters: set[tuple[str, bool]]) -> str:
    shown = [f"{name} ({'ro' if read_only else 'rw'})" for name, read_only in sorted(mounters)]
    return ", ".join(shown) or "no service"


def _service(name: str, doc: object) -> _Service:
    """A service as compose renders it. A service with no networks, such as
    one with a network_mode, joins none."""
    what = f"service {name}"
    fields = _object(doc, what)
    networks: dict[str, str] = {}
    for network, settings in _field(fields, "networks", what).items():
        address = _object(settings, f"network {network} of {what}").get("ipv4_address")
        networks[network] = address if isinstance(address, str) else ""
    mounts = tuple(
        _mount(item, what) for item in _array(fields.get("volumes"), f"the volumes of {what}")
    )
    environment = {
        key: value if isinstance(value, str) else ""
        for key, value in _field(fields, "environment", what).items()
    }
    volumes_from = bool(_array(fields.get("volumes_from"), f"the volumes_from of {what}"))
    return _Service(
        name=name,
        networks=networks,
        mounts=mounts,
        volumes_from=volumes_from,
        environment=environment,
    )


def _mount(doc: object, owner: str) -> _Mount:
    fields = _object(doc, f"a mount of {owner}")
    kind, source, target = fields.get("type"), fields.get("source", ""), fields.get("target")
    if not (isinstance(kind, str) and isinstance(source, str) and isinstance(target, str)):
        msg = f"{owner} has a mount without a type, source and target: {doc!r}"
        # A config compose did not render is a ValueError, the one error
        # problems catches, whichever field is wrong.
        raise ValueError(msg)  # noqa: TRY004
    return _Mount(
        kind=kind, source=source, target=target, read_only=fields.get("read_only") is True
    )


def _network(name: str, doc: object) -> _Network:
    what = f"network {name}"
    fields = _object(doc, what)
    subnets: list[str] = []
    for item in _array(_field(fields, "ipam", what).get("config"), f"the ipam config of {what}"):
        subnet = _object(item, f"an address pool of {what}").get("subnet")
        if isinstance(subnet, str):
            subnets.append(subnet)
    return _Network(internal=fields.get("internal") is True, subnets=tuple(subnets))


def _field(doc: Mapping[str, object], key: str, owner: str = "the config") -> dict[str, object]:
    """doc's key, a JSON object, or an empty one when doc has none."""
    return _object(doc.get(key), f"the {key} of {owner}")


def _object(value: object, what: str) -> dict[str, object]:
    """value, a JSON object, or an empty one for null.

    Raises:
        ValueError: value is something else. The message names what.
    """
    if value is None:
        return {}
    if not _is_object(value):
        msg = f"{what} is not a mapping: {value!r}"
        raise ValueError(msg)
    return value


def _array(value: object, what: str) -> list[object]:
    """value, a JSON array, or an empty one for null.

    Raises:
        ValueError: value is something else. The message names what.
    """
    if value is None:
        return []
    if not _is_array(value):
        msg = f"{what} is not a list: {value!r}"
        raise ValueError(msg)
    return value


def _is_object(value: object) -> TypeGuard[dict[str, object]]:
    """A decoded JSON object. Its keys are always strings."""
    return isinstance(value, dict)


def _is_array(value: object) -> TypeGuard[list[object]]:
    return isinstance(value, list)
