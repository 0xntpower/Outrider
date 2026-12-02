package egress

import "net/netip"

// refused holds every range egress never connects to: this network and the
// unspecified address, private, shared (CGNAT, which covers Tailscale),
// loopback, link-local, IETF protocol assignments, documentation,
// benchmarking, 6to4 relay, NAT64 translation, discard-only, unique-local,
// site-local, multicast and reserved space.
var refused = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// globalUnicast is the only IPv6 space egress connects to. The rest is
// unassigned, reserved or never routed on the internet, IPv4-compatible
// addresses such as ::7f00:1 among it.
var globalUnicast = netip.MustParsePrefix("2000::/3")

// IsPublic reports whether egress may connect to a, that is whether a lies
// outside every refused range and, for IPv6, inside global unicast space,
// 2000::/3. An IPv4-mapped IPv6 address is judged by its IPv4 form. A zone is
// dropped first, since netip.Prefix.Contains matches no zoned address. The
// zero Addr is not public.
func IsPublic(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap().WithZone("")
	if a.Is6() && !globalUnicast.Contains(a) {
		return false
	}
	for _, p := range refused {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
