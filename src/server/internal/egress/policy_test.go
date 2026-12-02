package egress_test

import (
	"net/netip"
	"testing"

	"outrider/internal/egress"
)

func TestIsPublic(t *testing.T) {
	// Each refused range with its last address, which a range one bit
	// narrower misses, and the addresses just below and just above it, one of
	// which a range one bit wider takes in. An address beside the range that
	// is refused anyway, by another range or by lying outside 2000::/3, or
	// that does not exist, is left empty.
	ranges := []struct{ prefix, inside, below, above string }{
		{"0.0.0.0/8", "0.255.255.255", "", "1.0.0.0"},
		{"10.0.0.0/8", "10.255.255.255", "9.255.255.255", "11.0.0.0"},
		{"100.64.0.0/10", "100.127.255.255", "100.63.255.255", "100.128.0.0"},
		{"127.0.0.0/8", "127.255.255.255", "126.255.255.255", "128.0.0.0"},
		{"169.254.0.0/16", "169.254.255.255", "169.253.255.255", "169.255.0.0"},
		{"172.16.0.0/12", "172.31.255.255", "172.15.255.255", "172.32.0.0"},
		{"192.0.0.0/24", "192.0.0.255", "191.255.255.255", "192.0.1.0"},
		{"192.0.2.0/24", "192.0.2.255", "192.0.1.255", "192.0.3.0"},
		{"192.88.99.0/24", "192.88.99.255", "192.88.98.255", "192.88.100.0"},
		{"192.168.0.0/16", "192.168.255.255", "192.167.255.255", "192.169.0.0"},
		{"198.18.0.0/15", "198.19.255.255", "198.17.255.255", "198.20.0.0"},
		{"198.51.100.0/24", "198.51.100.255", "198.51.99.255", "198.51.101.0"},
		{"203.0.113.0/24", "203.0.113.255", "203.0.112.255", "203.0.114.0"},
		{"224.0.0.0/4", "239.255.255.255", "223.255.255.255", ""},
		{"240.0.0.0/4", "255.255.255.255", "", ""},
		{"::/128", "::", "", ""},
		{"::1/128", "::1", "", ""},
		{"64:ff9b::/96", "64:ff9b::ffff:ffff", "", ""},
		{"64:ff9b:1::/48", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff", "", ""},
		{"100::/64", "100::ffff:ffff:ffff:ffff", "", ""},
		{"2001::/23", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:200::"},
		{"2001:db8::/32", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::"},
		{"2002::/16", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2003::"},
		{"3fff::/20", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::"},
		{"fc00::/7", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "", ""},
		{"fe80::/10", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "", ""},
		{"fec0::/10", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "", ""},
		{"ff00::/8", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "", ""},
	}
	for _, r := range ranges {
		p := netip.MustParsePrefix(r.prefix)
		in := netip.MustParseAddr(r.inside)
		if !p.Contains(in) {
			t.Fatalf("table row %s: %s is not inside it", p, in)
		}
		if egress.IsPublic(in) {
			t.Errorf("IsPublic(%s) = true, inside %s", in, p)
		}
		for _, s := range []string{r.below, r.above} {
			if s == "" {
				continue
			}
			out := netip.MustParseAddr(s)
			if p.Contains(out) {
				t.Fatalf("table row %s: %s is inside it", p, out)
			}
			if !egress.IsPublic(out) {
				t.Errorf("IsPublic(%s) = false, just outside %s", out, p)
			}
		}
	}

	others := []struct {
		addr netip.Addr
		want bool
	}{
		// An IPv4-mapped address is judged by its IPv4 form.
		{netip.MustParseAddr("::ffff:10.0.0.1"), false},
		{netip.MustParseAddr("::ffff:8.8.8.8"), true},
		// IPv6 outside global unicast, 2000::/3, that no range names:
		// unassigned, reserved and IPv4-compatible addresses.
		{netip.MustParseAddr("::2"), false},
		{netip.MustParseAddr("fe00::"), false},
		{netip.MustParseAddr("::7f00:1"), false},
		{netip.MustParseAddr("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), false},
		{netip.MustParseAddr("4000::"), false},
		{netip.MustParseAddr("2000::"), true},
		{netip.MustParseAddr("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), true},
		// A zone would keep the address out of every prefix.
		{netip.MustParseAddr("fe80::1%eth0"), false},
		{netip.Addr{}, false},
		{netip.MustParseAddr("8.8.8.8"), true},
		{netip.MustParseAddr("1.1.1.1"), true},
		{netip.MustParseAddr("2606:4700:4700::1111"), true},
	}
	for _, o := range others {
		if got := egress.IsPublic(o.addr); got != o.want {
			t.Errorf("IsPublic(%v) = %v, want %v", o.addr, got, o.want)
		}
	}
}
