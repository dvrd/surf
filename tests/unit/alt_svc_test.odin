package surf

import "core:testing"
import "core:time"

@(test)
alt_svc_is_noted_only_for_an_authenticated_https_origin :: proc(t: ^testing.T) {
	cache: Alt_Svc_Cache
	now := time.now()
	value := "h3=\":443\"; ma=60"

	testing.expect(t, !alt_svc_note(&cache, "synthetic.invalid", value, false, true, now))
	testing.expect(t, !alt_svc_note(&cache, "synthetic.invalid", value, true, false, now))
	testing.expect(
		t,
		!alt_svc_note(&cache, "synthetic.invalid", "h3=\":443\"; ma=0", true, true, now),
	)
	testing.expect(t, !alt_svc_note(nil, "synthetic.invalid", value, true, true, now))
	testing.expect(t, alt_svc_note(&cache, "synthetic.invalid", value, true, true, now))

	port, ok := alt_svc_lookup(&cache, "synthetic.invalid", now)
	testing.expect(t, ok && port == 443)

	later := time.time_add(now, 61 * time.Second)
	port, ok = alt_svc_lookup(&cache, "synthetic.invalid", later)
	testing.expect(t, !ok && port == 0)

	_, still := alt_svc_lookup(&cache, "synthetic.invalid", now)
	testing.expect(t, !still)
}

@(test)
alt_svc_is_kept_per_origin_port :: proc(t: ^testing.T) {
	cache: Alt_Svc_Cache
	now := time.now()

	testing.expect(
		t,
		alt_svc_note(&cache, "localhost", "h3=\":9443\"; ma=60", true, true, now, 8443),
	)
	testing.expect(
		t,
		alt_svc_note(&cache, "localhost", "h3=\":9444\"; ma=60", true, true, now, 443),
	)

	port, ok := alt_svc_lookup(&cache, "localhost", now, 8443)
	testing.expect(t, ok && port == 9443)
	port, ok = alt_svc_lookup(&cache, "localhost", now, 443)
	testing.expect(t, ok && port == 9444)
}

FUZZ_ALT_SVC_PIECES := []string {
	"h3=\"",
	"h3",
	"=",
	"\"",
	":",
	";",
	",",
	" ",
	"ma=",
	"ma",
	"h2=\":443\"",
	"clear",
	"persist=1",
	"0",
	"1",
	"9",
	"443",
	"65535",
	"65536",
	"99999999999999999999",
	"-",
	"\x00",
	"\xff",
}

@(test)
alt_svc_note_stores_same_origin_h3_and_honors_clear :: proc(t: ^testing.T) {
	now := time.now()
	cache: Alt_Svc_Cache
	testing.expect(t, alt_svc_note(&cache, "example.com", "h3=\":443\"; ma=60", true, true, now))
	port, ok := alt_svc_lookup(&cache, "example.com", now)
	testing.expect(t, ok && port == 443)

	testing.expect(t, !alt_svc_note(&cache, "example.com", "h3=\"443\"; ma=60", true, true, now))
	testing.expect(t, !alt_svc_note(&cache, "example.com", "h3=\"other.example:443\"; ma=60", true, true, now))
	testing.expect(t, !alt_svc_note(&cache, "example.com", "blah3=\":443\"; ma=60", true, true, now))
	testing.expect(t, !alt_svc_note(&cache, "example.com", "h3=\":0\"; ma=60", true, true, now))
	testing.expect(t, !alt_svc_note(&cache, "example.com", "h3=\":65536\"; ma=60", true, true, now))
	testing.expect(t, !alt_svc_note(&cache, "example.com", "h3=\":44a\"; ma=60", true, true, now))
	testing.expect(t, !alt_svc_note(&cache, "example.com", "h3=\":443\"; ma=0", true, true, now))
	port, ok = alt_svc_lookup(&cache, "example.com", now)
	testing.expect(t, ok && port == 443)

	testing.expect(t, alt_svc_note(&cache, "example.com", "clear", true, true, now))
	_, ok = alt_svc_lookup(&cache, "example.com", now)
	testing.expect(t, !ok)
	testing.expect(t, !alt_svc_note(&cache, "example.com", "clear", true, true, now))

	capped: Alt_Svc_Cache
	testing.expect(t, alt_svc_note(&capped, "example.com", "h3=\":443\"; ma=999999999", true, true, now))
	testing.expect(
		t,
		capped.slots[0].expires == time.time_add(now, time.Duration(ALT_SVC_MAX_AGE) * time.Second),
	)

	testing.expect(t, !alt_svc_note(nil, "example.com", "h3=\":443\"; ma=60", true, true, now))
	testing.expect(t, !alt_svc_note(nil, "example.com", "clear", true, true, now))

	missing: Alt_Svc_Cache
	testing.expect(t, alt_svc_note(&missing, "example.com", "h3=\":443\"", true, true, now))
	port, ok = alt_svc_lookup(&missing, "example.com", now)
	testing.expect(t, ok && port == 443)
	testing.expect(
		t,
		missing.slots[0].expires == time.time_add(now, time.Duration(86400) * time.Second),
	)

	folded: Alt_Svc_Cache
	testing.expect(t, alt_svc_note(&folded, "example.com", "H3=\":443\"; ma=60", true, true, now))
	port, ok = alt_svc_lookup(&folded, "example.com", now)
	testing.expect(t, ok && port == 443)

	mixed: Alt_Svc_Cache
	testing.expect(
		t,
		alt_svc_note(
			&mixed,
			"example.com",
			"h3=\"other.example:9\"; ma=10, h3=\":443\"; ma=60",
			true,
			true,
			now,
		),
	)
	port, ok = alt_svc_lookup(&mixed, "example.com", now)
	testing.expect(t, ok && port == 443)

	kept: Alt_Svc_Cache
	testing.expect(t, alt_svc_note(&kept, "example.com", "h3=\":9443\"; ma=60", true, true, now, 8443))
	testing.expect(t, !alt_svc_note(&kept, "example.com", "clear", true, true, now, 443))
	port, ok = alt_svc_lookup(&kept, "example.com", now, 8443)
	testing.expect(t, ok && port == 9443)
	testing.expect(t, alt_svc_note(&kept, "example.com", "clear", true, true, now, 8443))
	_, ok = alt_svc_lookup(&kept, "example.com", now, 8443)
	testing.expect(t, !ok)
}

@(test)
alt_svc_replaces_the_oldest_host_and_matches_it_exactly :: proc(t: ^testing.T) {
	cache: Alt_Svc_Cache
	now := time.now()
	value := "h3=\":443\"; ma=60"
	testing.expect(t, !alt_svc_note(&cache, "", value, true, true, now))

	long: [257]u8
	for &byte in long {
		byte = 'a'
	}
	testing.expect(t, !alt_svc_note(&cache, string(long[:]), value, true, true, now))

	port, ok := alt_svc_lookup(nil, "example.com", now)
	testing.expect(t, !ok && port == 0)

	testing.expect(t, alt_svc_note(&cache, "Example.com", value, true, true, now))
	_, ok = alt_svc_lookup(&cache, "example.com", now)
	testing.expect(t, !ok)
	port, ok = alt_svc_lookup(&cache, "Example.com", now)
	testing.expect(t, ok && port == 443)

	fresh: Alt_Svc_Cache
	testing.expect(t, alt_svc_note(&fresh, "a.example", "h3=\":1\"; ma=60", true, true, now))
	testing.expect_value(t, fresh.next, 1)
	testing.expect(t, alt_svc_note(&fresh, "a.example", "h3=\":2\"; ma=60", true, true, now))
	testing.expect_value(t, fresh.next, 1)
	port, ok = alt_svc_lookup(&fresh, "a.example", now)
	testing.expect(t, ok && port == 2)

	hosts := []string{"h0.example", "h1.example", "h2.example", "h3.example", "h4.example"}
	replaced: Alt_Svc_Cache

	for host, i in hosts {
		advertised := "h3=\":443\"; ma=60"
		testing.expect(t, alt_svc_note(&replaced, host, advertised, true, true, now, 100 + i))
	}

	testing.expect_value(t, replaced.next, 5)
	_, ok = alt_svc_lookup(&replaced, "h0.example", now, 100)
	testing.expect(t, !ok)
	port, ok = alt_svc_lookup(&replaced, "h4.example", now, 104)
	testing.expect(t, ok && port == 443)

	zero: Alt_Svc_Cache
	testing.expect(t, alt_svc_note(&zero, "example.com", value, true, true, now, 0))
	port, ok = alt_svc_lookup(&zero, "example.com", now, 443)
	testing.expect(t, ok && port == 443)
	port, ok = alt_svc_lookup(&zero, "example.com", now, 0)
	testing.expect(t, ok && port == 443)
	_, ok = alt_svc_lookup(&zero, "example.com", now, 8443)
	testing.expect(t, !ok)
}

@(test)
fuzz_alt_svc_h3_stays_in_range :: proc(t: ^testing.T) {
	buffer: [FUZZ_INPUT_MAX]u8

	for _ in 0 ..< FUZZ_ROUNDS {
		value := fuzz_input(buffer[:], FUZZ_ALT_SVC_PIECES)
		port, ma, _, ok := alt_svc_h3(value)

		if ok {
			in_range := port >= 1 && port <= 65535 && ma >= 1 && ma <= ALT_SVC_MAX_AGE
			testing.expectf(t, in_range, "seed %v: %q gave port %v ma %v", t.seed, value, port, ma)
		} else {
			testing.expectf(t, port == 0, "seed %v: %q refused with port %v", t.seed, value, port)
		}

		if testing.failed(t) {
			return
		}
	}
}
