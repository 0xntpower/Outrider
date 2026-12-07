from collections.abc import Mapping, Sequence

import pytest

from tools.make import composecheck

Doc = dict[str, object]
Settings = Mapping[str, object]

SCANNERS = ("feroxbuster", "nuclei", "testssl", "zap")
TOR = "10.234.0.2"
EGRESS_TOR = "10.234.0.3"


def volume(source: str, target: str, *, read_only: bool = False) -> Doc:
    """A named volume's mount, in the long syntax compose renders."""
    mount: Doc = {"type": "volume", "source": source, "target": target, "volume": {}}
    if read_only:
        mount["read_only"] = True
    return mount


def bind(source: str, target: str) -> Doc:
    """A bind mount, in the long syntax compose renders."""
    return {"type": "bind", "source": source, "target": target, "bind": {}}


def on(*networks: str) -> Settings:
    """A service's networks with no settings, as compose renders them."""
    return dict.fromkeys(networks)


def service(
    networks: Settings, mounts: Sequence[Doc], environment: Mapping[str, str | None] | None = None
) -> Doc:
    doc: Doc = {"image": "outrider", "networks": dict(networks), "volumes": list(mounts)}
    if environment is not None:
        doc["environment"] = dict(environment)
    return doc


def server(
    *extra: Doc,
    environment: Mapping[str, str | None] | None = None,
    data: str = "/srv/outrider/data",
) -> Doc:
    jobs = [volume(f"job-{name}", f"/jobs/{name}") for name in SCANNERS]
    mounts = [
        bind(data, "/data"),
        *jobs,
        volume("scope", "/scope"),
        volume("scope-tor", "/scope-tor"),
        volume("egress-log", "/egress-log", read_only=True),
        volume("egress-tor-log", "/egress-tor-log", read_only=True),
        volume("tor-control", "/run/tor-control"),
        *extra,
    ]
    return service(on("default"), mounts, environment or {"OUTRIDER_HOSTS": ""})


def egress(*extra: Doc, environment: Mapping[str, str | None] | None = None) -> Doc:
    mounts = [volume("scope", "/scope", read_only=True), volume("egress-log", "/log"), *extra]
    return service(on("scan", "outbound"), mounts, environment)


def egress_tor(
    *extra: Doc, networks: Settings | None = None, environment: Mapping[str, str] | None = None
) -> Doc:
    mounts = [
        volume("scope-tor", "/scope", read_only=True),
        volume("egress-tor-log", "/log"),
        *extra,
    ]
    settings = {"OUTRIDER_EGRESS_MODE": "tor", "OUTRIDER_EGRESS_TOR_SOCKS": f"{TOR}:9050"}
    nets: Settings = {"scan": None, "tor-link": {"ipv4_address": EGRESS_TOR}}
    return service(nets if networks is None else networks, mounts, environment or settings)


def tor(*mounts: Doc, environment: Mapping[str, str] | None = None) -> Doc:
    data = mounts or (volume("tor-data", "/var/lib/tor"),)
    settings = {"OUTRIDER_TOR_SOCKS_ADDRESS": TOR, "OUTRIDER_TOR_CLIENT_ADDRESS": EGRESS_TOR}
    nets: Settings = {"tor-link": {"ipv4_address": TOR}, "tor-out": None}
    return service(
        nets, [*data, volume("tor-control", "/run/tor-control")], environment or settings
    )


def scanner(
    name: str,
    *extra: Doc,
    networks: Settings | None = None,
    environment: Mapping[str, str | None] | None = None,
) -> Doc:
    mounts = [volume(f"job-{name}", "/job"), *extra]
    return service(on("scan") if networks is None else networks, mounts, environment)


def networks() -> dict[str, Settings]:
    """The networks of a conforming config, as compose renders them."""
    return {
        "default": {"name": "outrider_default", "ipam": {}},
        "scan": {"name": "outrider_scan", "ipam": {}, "internal": True},
        "outbound": {"name": "outrider_outbound", "ipam": {}},
        "tor-link": {
            "name": "outrider_tor-link",
            "ipam": {"config": [{"subnet": "10.234.0.0/29"}]},
            "internal": True,
        },
        "tor-out": {"name": "outrider_tor-out", "ipam": {}},
    }


def conforming(
    replace: Mapping[str, Doc] | None = None,
    nets: Mapping[str, Settings] | None = None,
    drop: Sequence[str] = (),
) -> Doc:
    """A minimal config that keeps every invariant, in the shape of
    `docker compose config --format json`, with replace's services and nets'
    networks in place of its own, and without the services drop names."""
    services: dict[str, Doc] = {
        "outrider": server(),
        "outrider-egress": egress(),
        "outrider-egress-tor": egress_tor(),
        "outrider-tor": tor(),
    }
    services |= {f"outrider-{name}": scanner(name) for name in SCANNERS}
    services |= replace or {}
    for name in drop:
        del services[name]
    names = ["scope", "scope-tor", "egress-log", "egress-tor-log", "tor-control", "tor-data"]
    names += [f"job-{name}" for name in SCANNERS]
    return {
        "name": "outrider",
        "services": services,
        "networks": networks() | dict(nets or {}),
        "volumes": {name: {"name": f"outrider_{name}"} for name in names},
    }


def naming(found: Sequence[str], *words: str) -> list[str]:
    """The lines of found that hold every one of words."""
    return [line for line in found if all(word in line for word in words)]


def test_conforming_config_has_no_problems() -> None:
    assert composecheck.problems(conforming()) == []


def test_scanner_on_outbound_is_a_problem() -> None:
    config = conforming({"outrider-zap": scanner("zap", networks=on("scan", "outbound"))})
    assert naming(composecheck.problems(config), "outrider-zap", "outbound")


def test_scanner_on_tor_link_is_a_problem() -> None:
    config = conforming({"outrider-nuclei": scanner("nuclei", networks=on("scan", "tor-link"))})
    assert naming(composecheck.problems(config), "outrider-nuclei", "tor-link")


def test_tor_egress_on_outbound_is_a_problem() -> None:
    nets: Settings = {"scan": None, "outbound": None, "tor-link": {"ipv4_address": EGRESS_TOR}}
    config = conforming({"outrider-egress-tor": egress_tor(networks=nets)})
    assert naming(composecheck.problems(config), "outrider-egress-tor", "outbound")


def test_tor_link_that_is_not_internal_is_a_problem() -> None:
    link: Settings = {
        "name": "outrider_tor-link",
        "ipam": {"config": [{"subnet": "10.234.0.0/29"}]},
    }
    found = composecheck.problems(conforming(nets={"tor-link": link}))
    assert naming(found, "tor-link", "internal")


@pytest.mark.parametrize(
    ("replace", "words"),
    [
        (
            {
                "outrider-egress-tor": egress_tor(
                    environment={
                        "OUTRIDER_EGRESS_MODE": "tor",
                        "OUTRIDER_EGRESS_TOR_SOCKS": "10.234.0.4:9050",
                    }
                )
            },
            ("outrider-egress-tor", "OUTRIDER_EGRESS_TOR_SOCKS"),
        ),
        (
            {
                "outrider-tor": tor(
                    environment={
                        "OUTRIDER_TOR_SOCKS_ADDRESS": "10.234.0.4",
                        "OUTRIDER_TOR_CLIENT_ADDRESS": EGRESS_TOR,
                    }
                )
            },
            ("outrider-tor", "OUTRIDER_TOR_SOCKS_ADDRESS"),
        ),
        (
            {
                "outrider-tor": tor(
                    environment={
                        "OUTRIDER_TOR_SOCKS_ADDRESS": TOR,
                        "OUTRIDER_TOR_CLIENT_ADDRESS": "10.234.0.4",
                    }
                )
            },
            ("outrider-tor", "OUTRIDER_TOR_CLIENT_ADDRESS"),
        ),
        (
            {"outrider-egress-tor": egress_tor(networks={"scan": None, "tor-link": None})},
            ("outrider-egress-tor", "address"),
        ),
        (
            {
                "outrider-egress-tor": egress_tor(
                    networks={"scan": None, "tor-link": {"ipv4_address": "10.234.1.3"}}
                )
            },
            ("outrider-egress-tor", "10.234.1.3"),
        ),
    ],
    ids=["egress-socks", "tor-socks", "tor-client", "no-fixed-address", "outside-subnet"],
)
def test_tor_addresses_that_disagree_are_a_problem(
    replace: Mapping[str, Doc], words: tuple[str, ...]
) -> None:
    assert naming(composecheck.problems(conforming(replace)), *words)


def test_tor_link_without_one_pinned_subnet_is_a_problem() -> None:
    link: Settings = {"name": "outrider_tor-link", "ipam": {}, "internal": True}
    found = composecheck.problems(conforming(nets={"tor-link": link}))
    assert naming(found, "tor-link", "subnet")


def test_scope_mounted_by_the_tor_egress_is_a_problem() -> None:
    mount = volume("scope", "/direct-scope", read_only=True)
    found = composecheck.problems(conforming({"outrider-egress-tor": egress_tor(mount)}))
    assert naming(found, "scope", "outrider-egress-tor")


def test_scope_tor_mounted_by_a_scanner_is_a_problem() -> None:
    mount = volume("scope-tor", "/scope", read_only=True)
    found = composecheck.problems(conforming({"outrider-zap": scanner("zap", mount)}))
    assert naming(found, "scope-tor", "outrider-zap")


def test_scope_mounted_read_write_by_egress_is_a_problem() -> None:
    mounts = [volume("scope", "/scope"), volume("egress-log", "/log")]
    config = conforming({"outrider-egress": service(on("scan", "outbound"), mounts)})
    assert naming(composecheck.problems(config), "scope", "outrider-egress (rw)")


def test_tor_control_mounted_by_the_tor_egress_is_a_problem() -> None:
    mount = volume("tor-control", "/run/tor-control")
    found = composecheck.problems(conforming({"outrider-egress-tor": egress_tor(mount)}))
    assert naming(found, "tor-control", "outrider-egress-tor")


def test_tor_data_as_a_bind_mount_is_a_problem() -> None:
    config = conforming({"outrider-tor": tor(bind("/srv/tor", "/var/lib/tor"))})
    assert naming(composecheck.problems(config), "tor-data")


def test_job_volume_of_another_scanner_is_a_problem() -> None:
    mount = volume("job-nuclei", "/other")
    found = composecheck.problems(conforming({"outrider-zap": scanner("zap", mount)}))
    assert naming(found, "job-nuclei", "outrider-zap")


@pytest.mark.parametrize("mounted", [True, False], ids=["mounted-by-a-scanner", "declared-only"])
def test_volume_outside_the_layout_is_a_problem(*, mounted: bool) -> None:
    replace = {"outrider-zap": scanner("zap", volume("shared", "/shared"))} if mounted else {}
    config = conforming(replace)
    volumes = config["volumes"]
    assert isinstance(volumes, dict)
    volumes["shared"] = {"name": "outrider_shared"}
    assert naming(composecheck.problems(config), "volume shared")


DOCKER_SOCKET = bind("/var/run/docker.sock", "/var/run/docker.sock")


@pytest.mark.parametrize(
    ("name", "doc"),
    [
        ("outrider-zap", scanner("zap", DOCKER_SOCKET)),
        ("outrider-egress", egress(DOCKER_SOCKET)),
        ("outrider-egress-tor", egress_tor(DOCKER_SOCKET)),
        ("outrider-tor", tor(volume("tor-data", "/var/lib/tor"), DOCKER_SOCKET)),
        ("outrider", server(DOCKER_SOCKET)),
    ],
    ids=["scanner", "egress", "egress-tor", "tor", "server"],
)
def test_docker_socket_bind_is_a_problem(name: str, doc: Doc) -> None:
    found = composecheck.problems(conforming({name: doc}))
    assert naming(found, name, "/var/run/docker.sock")


@pytest.mark.parametrize("target", ["/etc/localtime", "/etc/timezone"])
def test_zone_mount_on_the_server_is_allowed(target: str) -> None:
    config = conforming({"outrider": server(bind(target, target))})
    assert composecheck.problems(config) == []


@pytest.mark.parametrize(
    ("source", "target"),
    [
        ("/var/run/docker.sock", "/etc/localtime"),
        ("/", "/etc/timezone"),
        ("/etc/timezone", "/etc/localtime"),
    ],
    ids=["docker-socket", "host-root", "the-other-zone-file"],
)
def test_zone_mount_of_another_host_path_is_a_problem(source: str, target: str) -> None:
    config = conforming({"outrider": server(bind(source, target))})
    assert naming(composecheck.problems(config), "outrider", source, target)


@pytest.mark.parametrize("source", ["/", "//", "/srv/.."], ids=["root", "double-slash", "dotdot"])
def test_host_root_at_data_is_a_problem(source: str) -> None:
    config = conforming({"outrider": server(data=source)})
    assert naming(composecheck.problems(config), "outrider", "root", "/data")


def test_volume_with_driver_opts_is_a_problem() -> None:
    # The local driver's bind options mount a host path as a named volume.
    config = conforming()
    volumes = config["volumes"]
    assert isinstance(volumes, dict)
    volumes["scope"] = {
        "name": "outrider_scope",
        "driver_opts": {"type": "none", "o": "bind", "device": "/var/run"},
    }
    assert naming(composecheck.problems(config), "volume scope", "driver_opts")


@pytest.mark.parametrize(
    ("settings", "words"),
    [
        ({"external": True}, ("volume scope", "external")),
        ({"driver": "local-persist"}, ("volume scope", "local-persist")),
        ({"driver": ""}, ("volume scope", "driver")),
    ],
    ids=["external", "plugin-driver", "empty-driver"],
)
def test_volume_made_outside_compose_or_its_local_driver_is_a_problem(
    settings: Settings, words: tuple[str, ...]
) -> None:
    # Either can back a layout volume with a host path, made before compose
    # sees it or by a plugin, without driver_opts.
    config = conforming()
    volumes = config["volumes"]
    assert isinstance(volumes, dict)
    volumes["scope"] = {"name": "outrider_scope", **settings}
    assert naming(composecheck.problems(config), *words)


@pytest.mark.parametrize("key", ["secrets", "configs"])
def test_secrets_or_configs_are_a_problem(key: str) -> None:
    config = conforming()
    config[key] = {"socket": {"name": "outrider_socket", "file": "/var/run/docker.sock"}}
    assert naming(composecheck.problems(config), key)


def test_volumes_from_is_a_problem() -> None:
    # compose keeps volumes_from as its own key, apart from the mounts.
    zap = scanner("zap")
    zap["volumes_from"] = ["service:outrider-egress-tor:ro"]
    assert naming(
        composecheck.problems(conforming({"outrider-zap": zap})), "outrider-zap", "volumes_from"
    )


@pytest.mark.parametrize(
    "name",
    [
        "TZ",
        "tz",
        "LANG",
        "Language",
        "LC_ALL",
        "lc_time",
        "HTTP_PROXY",
        "https_proxy",
        "All_Proxy",
        "no_proxy",
        "FTP_PROXY",
    ],
)
def test_tz_or_proxy_variable_on_a_scanner_is_a_problem(name: str) -> None:
    config = conforming({"outrider-zap": scanner("zap", environment={name: "x"})})
    assert naming(composecheck.problems(config), "outrider-zap", name)


def test_tz_or_proxy_variable_on_the_server_is_allowed() -> None:
    config = conforming({"outrider": server(environment={"TZ": "UTC", "HTTPS_PROXY": ""})})
    assert composecheck.problems(config) == []


@pytest.mark.parametrize("target", ["/etc/localtime", "/etc/timezone"])
def test_localtime_mount_is_a_problem(target: str) -> None:
    mount = bind(target, target)
    found = composecheck.problems(
        conforming({"outrider-tor": tor(volume("tor-data", "/var/lib/tor"), mount)})
    )
    assert naming(found, "outrider-tor", target)


def test_egress_tor_not_in_tor_mode_is_a_problem() -> None:
    settings = {"OUTRIDER_EGRESS_MODE": "direct", "OUTRIDER_EGRESS_TOR_SOCKS": f"{TOR}:9050"}
    config = conforming({"outrider-egress-tor": egress_tor(environment=settings)})
    assert naming(composecheck.problems(config), "outrider-egress-tor", "OUTRIDER_EGRESS_MODE")


@pytest.mark.parametrize("name", ["OUTRIDER_EGRESS_MODE", "OUTRIDER_EGRESS_TOR_SOCKS"])
def test_tor_variable_on_the_direct_egress_is_a_problem(name: str) -> None:
    config = conforming({"outrider-egress": egress(environment={name: ""})})
    assert naming(composecheck.problems(config), "outrider-egress", name)


def test_missing_tor_service_is_a_problem() -> None:
    config = conforming(drop=["outrider-tor"])
    assert naming(composecheck.problems(config), "outrider-tor", "missing")


def test_network_mode_in_place_of_networks_is_a_problem() -> None:
    zap = scanner("zap")
    del zap["networks"]
    zap["network_mode"] = "host"
    assert naming(composecheck.problems(conforming({"outrider-zap": zap})), "outrider-zap")
