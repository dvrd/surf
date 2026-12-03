package surf

import "core:net"
import "core:testing"

@(test)
address_policy_check_refuses_only_a_set_policy :: proc(t: ^testing.T) {
	public := net.Endpoint {
		address = net.IP4_Address{8, 8, 8, 8},
		port    = 443,
	}
	testing.expect_value(t, address_policy_check({}, "example.com", {public}).kind, .None)
	testing.expect_value(t, address_policy_check({}, "example.com", {}).kind, .None)

	seen: struct {
		host: string,
		n:    int,
	}
	allow := proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
		record := cast(^struct {
				host: string,
				n:    int,
			})user
		record.host = host
		record.n = len(addresses)
		return len(addresses) > 0
	}
	config := Config {
		address_policy      = allow,
		address_policy_data = &seen,
	}
	testing.expect_value(t, address_policy_check(config, "example.com", {public}).kind, .None)
	testing.expect_value(t, seen.host, "example.com")
	testing.expect_value(t, seen.n, 1)

	empty := address_policy_check(config, "example.com", {})
	testing.expect_value(t, empty.kind, .Address_Rejected)
	testing.expect_value(t, empty.phase, .Connect)
	testing.expect_value(t, empty.write_effect, .Not_Sent)

	refuse := proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {
		return false
	}
	config.address_policy = refuse
	testing.expect_value(t, address_policy_check(config, "example.com", {public}).kind, .Address_Rejected)
}

@(test)
address_policy_public_only_refuses_non_global_addresses :: proc(t: ^testing.T) {
	v4 :: proc(a, b, c, d: u8) -> net.Endpoint {
		return {address = net.IP4_Address{a, b, c, d}, port = 443}
	}
	v6 :: proc(words: [8]u16) -> net.Endpoint {
		address: net.IP6_Address
		for word, i in words {
			address[i] = u16be(word)
		}
		return {address = address, port = 443}
	}

	testing.expect(t, !address_policy_public_only("", {}, nil))
	testing.expect(t, !address_policy_public_only("", {net.Endpoint{}}, nil))
	testing.expect(t, address_policy_public_only("", {v4(8, 8, 8, 8)}, nil))
	testing.expect(t, address_policy_public_only("", {v4(1, 1, 1, 1)}, nil))

	for endpoint in ([]net.Endpoint {
			v4(0, 0, 0, 1),
			v4(10, 1, 2, 3),
			v4(127, 0, 0, 1),
			v4(100, 64, 0, 1),
			v4(100, 127, 0, 1),
			v4(169, 254, 169, 254),
			v4(172, 16, 0, 1),
			v4(172, 31, 255, 255),
			v4(192, 168, 1, 1),
			v4(224, 0, 0, 1),
			v4(240, 0, 0, 1),
			v6({0, 0, 0, 0, 0, 0, 0, 0}),
			v6({0, 0, 0, 0, 0, 0, 0, 1}),
			v6({0xfe80, 0, 0, 0, 0, 0, 0, 1}),
			v6({0xfc00, 0, 0, 0, 0, 0, 0, 1}),
			v6({0xff00, 0, 0, 0, 0, 0, 0, 1}),
			v6({0x0064, 0xff9b, 0, 0, 0, 0, 0, 1}),
			v6({0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001}),
			v4(192, 0, 2, 1),
			v4(192, 88, 99, 1),
			v4(198, 18, 0, 1),
			v4(198, 19, 255, 1),
			v4(198, 51, 100, 1),
			v4(203, 0, 113, 1),
			v6({0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 1}),
			v6({0x2002, 0x0a00, 0x0001, 0, 0, 0, 0, 0}),
			v6({0x2001, 0, 0, 0, 0, 0, 0, 1}),
			v6({0xfec0, 0, 0, 0, 0, 0, 0, 1}),
			v6({0, 0, 0, 0, 0, 0, 0x0a00, 0x0001}),
		}) {
		testing.expect(t, !address_policy_public_only("example.com", {endpoint}, nil))
	}

	public := v6({0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888})
	testing.expect(t, address_policy_public_only("", {public}, nil))
	testing.expect(t, !address_policy_public_only("", {public, v4(10, 0, 0, 1)}, nil))
	testing.expect(t, address_policy_public_only("", {v4(100, 63, 0, 1), v4(172, 15, 0, 1)}, nil))
}
