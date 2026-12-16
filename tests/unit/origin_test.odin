package surf

import "core:net"
import "core:testing"
import "core:time"
import "shared:async"

@(test)
origin_sni_lowers_ascii_letters :: proc(t: ^testing.T) {
	o: Origin
	o.host = "AbC-9.Example"
	testing.expect_value(t, origin_sni(&o), "abc-9.example")
	testing.expect_value(t, o.host, "AbC-9.Example")
}

@(test)
origin_h3_follows_decode_config_and_the_advertised_port :: proc(t: ^testing.T) {
	s: Client_State
	o: Origin
	o.host = "example.com"
	o.port = 443
	o.decode = {.Gzip}
	testing.expect(t, !origin_h3(&s, &o))

	o.decode = {}
	s.config.http3 = true
	testing.expect(t, origin_h3(&s, &o))

	s.config.http3 = false
	testing.expect(t, !origin_h3(&s, &o))

	cache: Alt_Svc_Cache
	now := time.now()
	s.config.alt_svc = &cache
	testing.expect(
		t,
		alt_svc_note(&cache, o.host, "h3=\":443\"; ma=60", true, true, now, o.port),
	)
	testing.expect(t, origin_h3(&s, &o))

	o.port = 8443
	testing.expect(t, !origin_h3(&s, &o))

	testing.expect(
		t,
		alt_svc_note(&cache, o.host, "h3=\":9443\"; ma=60", true, true, now, o.port),
	)
	testing.expect(t, !origin_h3(&s, &o))
}

@(test)
origin_policy_refuses_with_the_url_host :: proc(t: ^testing.T) {
	s: Client_State
	o: Origin
	o.s = &s
	o.host = "example.com"
	seen: struct {
		host: string,
		n:    int,
	}
	record := proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
		got := cast(^struct {
				host: string,
				n:    int,
			})user
		got.host = host
		got.n = len(addresses)
		return true
	}
	s.config.address_policy = record
	s.config.address_policy_data = &seen
	endpoint := net.Endpoint {
		address = net.IP4_Address{8, 8, 8, 8},
		port    = 443,
	}
	testing.expect(t, origin_policy("ignored.example", {endpoint}, &o))
	testing.expect(t, !o.refused)
	testing.expect_value(t, seen.host, "example.com")
	testing.expect_value(t, seen.n, 1)

	refuse := proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {
		return false
	}
	s.config.address_policy = refuse
	testing.expect(t, !origin_policy("example.com", {endpoint}, &o))
	testing.expect(t, o.refused)

	o.refused = false
	s.config.address_policy = record
	testing.expect(t, !origin_policy("example.com", {}, &o))
	testing.expect(t, o.refused)
	testing.expect_value(t, seen.n, 1)
}

@(test)
origin_policy_stores_the_latest_answer :: proc(t: ^testing.T) {
	s: Client_State
	o: Origin
	o.s = &s
	o.host = "example.com"
	endpoint := net.Endpoint {
		address = net.IP4_Address{8, 8, 8, 8},
		port    = 443,
	}

	refuse := proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {
		return false
	}

	s.config.address_policy = refuse
	testing.expect(t, !origin_policy("example.com", {endpoint}, &o))
	testing.expect(t, o.refused)

	allow := proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {
		return true
	}

	s.config.address_policy = allow
	testing.expect(t, origin_policy("example.com", {endpoint}, &o))
	testing.expect(t, !o.refused)
	testing.expect(t, !origin_policy("example.com", {}, &o))
	testing.expect(t, o.refused)
}

@(test)
client_roots_borrows_configured_roots :: proc(t: ^testing.T) {
	s: Client_State
	testing.expect(t, client_roots(&s) == nil)

	roots: Trust_Roots
	s.config.tls.roots = &roots
	testing.expect(t, client_roots(&s) == &roots._pool)
	testing.expect(t, client_credentials(&s) == nil)
	testing.expect(t, client_session_cache(&s) == nil)
	testing.expect(t, client_name_servers(&s) == nil)

	pool: HTTP3_Pool
	s.config.http3_pool = &pool
	testing.expect(t, client_h3_pool(&s) == &pool._pool)
	testing.expect(t, s.h3_pool == &pool._pool)
	testing.expect(t, !s.own_h3)
}

@(test)
origin_config_names_the_lowered_host_and_tcp_protocols :: proc(t: ^testing.T) {
	s: Client_State
	roots: Trust_Roots
	s.config.tls.roots = &roots
	s.config.timeout = 5 * time.Second
	s.capacities.requests = 4
	s.capacities.connections_per_origin = 3
	s.allocator = context.allocator
	allow := proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {
		return true
	}
	s.config.address_policy = allow

	o: Origin
	o.s = &s
	o.host = "Example.COM"
	o.dial_host = o.host
	o.port = 8443
	o.secure = true
	built := origin_config(&s, &o)
	testing.expect_value(t, built.dial.host, "Example.COM")
	testing.expect_value(t, built.dial.port, 8443)
	tls, present := built.dial.tls.?
	testing.expect(t, present)
	testing.expect_value(t, tls.server_name, "example.com")
	testing.expect(t, tls.root_cas == &roots._pool)
	testing.expect(t, !tls.remember_tickets)
	testing.expect(t, built.dial.address_policy == origin_policy)
	testing.expect(t, built.dial.address_policy_user == rawptr(&o))
	testing.expect(t, .HTTP1 in built.protocols)
	testing.expect(t, .HTTP2 in built.protocols)
	testing.expect(t, .HTTP3 not_in built.protocols)
	testing.expect_value(t, built.dial_timeout, 5 * time.Second)
	testing.expect_value(t, built.max_connections, 3)
	testing.expect_value(t, built.max_queued, 4)
	testing.expect_value(t, built.body_idle_timeout, async.CLIENT_BODY_IDLE_OFF)
	testing.expect_value(t, built.max_connection_duration, 0)

	s.config.body_idle_timeout = 2 * time.Second
	s.config.max_connection_duration = time.Minute
	bounded := origin_config(&s, &o)
	testing.expect_value(t, bounded.body_idle_timeout, 2 * time.Second)
	testing.expect_value(t, bounded.max_connection_duration, time.Minute)
	s.config.body_idle_timeout = 0
	s.config.max_connection_duration = 0
	testing.expect_value(t, built.http1.max_drain_bytes, async.H1_DRAIN_OFF)
	testing.expect(t, s.h3_pool == nil)

	o.secure = false
	plain := origin_config(&s, &o)
	_, plain_tls := plain.dial.tls.?
	testing.expect(t, !plain_tls)
	testing.expect(t, .HTTP3 not_in plain.protocols)
}

@(test)
host_needs_dns_leaves_literals_and_localhost_to_the_dial :: proc(t: ^testing.T) {
	for host in ([]string{"127.0.0.1", "::1", "localhost", "LOCALHOST", "localhost.", "api.localhost", "a.b.Localhost"}) {
		testing.expectf(t, !host_needs_dns(host), "%s", host)
	}

	for host in ([]string{"example.com", "notlocalhost", "localhost.com", "xlocalhost.", "local"}) {
		testing.expectf(t, host_needs_dns(host), "%s", host)
	}
}
