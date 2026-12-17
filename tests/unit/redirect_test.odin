package surf

import "core:math/rand"
import "core:net"
import "core:strings"
import "core:testing"
import "shared:async"

// The runner seeds context.random_generator from t.seed and prints the seed, so
// a failure replays with -define:ODIN_TEST_RANDOM_SEED=n.
FUZZ_ROUNDS :: 20_000
FUZZ_INPUT_MAX :: 96

FUZZ_PATH_PIECES := []string {
	"/",
	"/",
	"/",
	".",
	"..",
	"...",
	"a",
	"bc",
	"%2e",
	"%2F",
	"?",
	"=",
	"&",
	";",
	" ",
}

FUZZ_LOCATION_PIECES := []string {
	"/",
	"/",
	"//",
	".",
	"..",
	"a",
	"bc",
	"?",
	"#",
	":",
	"@",
	"[",
	"]",
	"%2e",
	"http",
	"https",
	"ftp",
	"://",
	"example.com",
	"localhost",
	":8443",
	":0",
	":99999",
	" ",
	"\\",
	"\r\n",
	"\x00",
	"\xff",
}

fuzz_input :: proc(buffer: []u8, pieces: []string) -> string {
	at := 0
	count := rand.int_max(12)

	for _ in 0 ..< count {
		piece := rand.choice(pieces)

		if at + len(piece) > len(buffer) {
			break
		}

		at += copy(buffer[at:], piece)
	}

	return cast(string)buffer[:at]
}

fuzz_path_has_dot_segment :: proc(target: string) -> bool {
	path := target

	if i := strings.index_byte(path, '?'); i >= 0 {
		path = path[:i]
	}

	for len(path) > 0 {
		end := len(path)

		if i := strings.index_byte(path, '/'); i >= 0 {
			end = i
		}

		segment := path[:end]

		if segment == "." || segment == ".." {
			return true
		}

		if end == len(path) {
			break
		}

		path = path[end + 1:]
	}

	return false
}

@(test)
redirect_next_resolves_a_location_or_refuses_it :: proc(t: ^testing.T) {
	base, parse := async.http_url_parse("https://example.com/a/b?x=1")
	testing.expect(t, parse == nil)
	plain, plain_parse := async.http_url_parse("http://example.com/a")
	testing.expect(t, plain_parse == nil)

	request := async.HTTP_Request {
		method = .GET,
		url    = "https://example.com/a/b?x=1",
	}
	config := Config {
		max_redirects = 2,
		allow_http    = true,
	}

	for sample in ([]struct {
			location, want: string,
			cause:          Error,
		} {
			{"/final#section", "https://example.com/final", nil},
			{"https://example.com/a/b?y=2#frag", "https://example.com/a/b?y=2", nil},
			{"?y=2#frag", "https://example.com/a/b?y=2", nil},
			{"//cdn.example/z#top", "https://cdn.example/z", nil},
			{"https://example.com/a%23b", "https://example.com/a%23b", nil},
			{"#section", "", Request_Error.Invalid_Redirect},
			{"wss://example.com/chat", "", Request_Error.Invalid_Redirect},
			{"ws://example.com/chat", "", Request_Error.Invalid_Redirect},
			{"WSS://example.com/chat", "", Request_Error.Invalid_Redirect},
			{"ftp://example.com/file", "", Request_Error.Invalid_Redirect},
			{"http://example.com/final", "", async.Error(async.HTTP_Error.Insecure_URL)},
			{"", "", Request_Error.Invalid_Redirect},
		}) {
		headers := []async.HTTP_Header {
			{name = "Location", value = sample.location},
		}
		url, error := redirect_next(.Found, headers, request, base, config, 0, context.allocator)
		testing.expect(t, error.cause == sample.cause)
		testing.expect_value(t, url, sample.want)

		if url != "" {
			delete(url, context.allocator)
		}
	}

	open := async.HTTP_Request {
		method = .GET,
		url    = "http://example.com/a",
	}
	ws := []async.HTTP_Header {
		{name = "Location", value = "ws://example.com/chat"},
	}
	url, error := redirect_next(.Found, ws, open, plain, config, 0, context.allocator)
	testing.expect(t, error.cause == Request_Error.Invalid_Redirect)
	testing.expect_value(t, url, "")

	both := []async.HTTP_Header {
		{name = "Location", value = "/final"},
		{name = "Location", value = "/other"},
	}
	url, error = redirect_next(.Found, both, request, base, config, 0, context.allocator)
	testing.expect(t, error.cause == Request_Error.Invalid_Redirect)
	testing.expect_value(t, url, "")

	post := request
	post.method = .POST
	kept := []async.HTTP_Header {
		{name = "Location", value = "/final"},
	}
	url, error = redirect_next(.Found, kept, post, base, config, 0, context.allocator)
	testing.expect(t, error.cause == Request_Error.Unsafe_Redirect)
	testing.expect_value(t, url, "")

	url, error = redirect_next(.See_Other, kept, post, base, config, 0, context.allocator)
	testing.expect(t, error.cause == Request_Error.Unsafe_Redirect)
	testing.expect_value(t, url, "")

	url, error = redirect_next(.Temporary_Redirect, kept, post, base, config, 0, context.allocator)
	testing.expect(t, error.cause == nil)
	testing.expect_value(t, url, "https://example.com/final")
	delete(url, context.allocator)

	url, error = redirect_next(.Permanent_Redirect, kept, post, base, config, 0, context.allocator)
	testing.expect(t, error.cause == nil)
	testing.expect_value(t, url, "https://example.com/final")
	delete(url, context.allocator)

	url, error = redirect_next(.Found, kept, request, base, config, config.max_redirects, context.allocator)
	testing.expect(t, error.cause == Request_Error.Redirect_Limit)
	testing.expect_value(t, url, "")
}

@(test)
redirect_origin_safe_keeps_credentials_on_the_same_origin :: proc(t: ^testing.T) {
	same, same_parse := async.http_url_parse("https://example.com/a")
	testing.expect(t, same_parse == nil)
	again, again_parse := async.http_url_parse("https://example.com/b")
	testing.expect(t, again_parse == nil)
	other, other_parse := async.http_url_parse("https://cdn.example/a")
	testing.expect(t, other_parse == nil)
	ported, port_parse := async.http_url_parse("https://example.com:8443/a")
	testing.expect(t, port_parse == nil)

	authorized := async.HTTP_Request {
		method  = .GET,
		headers = {{name = "Authorization", value = "Bearer x"}},
	}
	testing.expect(t, redirect_origin_safe(authorized, same, again))
	testing.expect(t, !redirect_origin_safe(authorized, same, other))
	testing.expect(t, !redirect_origin_safe(authorized, same, ported))

	cookie := async.HTTP_Request {
		method  = .GET,
		headers = {{name = "Cookie", value = "a=b"}},
	}
	testing.expect(t, !redirect_origin_safe(cookie, same, other))

	public := async.HTTP_Request {
		method = .GET,
		headers = {
			{name = "Accept", value = "*/*"},
			{name = "Content-Type", value = "text/plain"},
			{name = "Origin", value = "https://app.example"},
			{name = "User-Agent", value = "surf"},
		},
	}
	testing.expect(t, redirect_origin_safe(public, same, other))

	post := async.HTTP_Request {
		method = .POST,
	}
	testing.expect(t, !redirect_origin_safe(post, same, other))
	testing.expect(t, redirect_origin_safe(post, same, again))
}

@(test)
redirect_path_normalize_removes_dot_segments_and_keeps_the_query :: proc(t: ^testing.T) {
	buf: [128]u8

	for sample in ([]struct {
			target, want: string,
		} {
			{"/a/./b", "/a/b"},
			{"/a/../b", "/b"},
			{"/a/b/..", "/a/"},
			{"/..", "/"},
			{"/a/./b?x=1", "/a/b?x=1"},
			{"/a/%2e/b", "/a/%2e/b"},
			{"/a/%2e%2e/b", "/a/%2e%2e/b"},
		}) {
		n := redirect_path_normalize(buf[:], sample.target)
		testing.expect_value(t, string(buf[:n]), sample.want)
	}

	base, parse := async.http_url_parse("https://example.com/old/page")
	testing.expect(t, parse == nil)
	url, error := redirect_url(base, "../next/./here?q=1", context.allocator)
	testing.expect(t, error.cause == nil)
	testing.expect_value(t, url, "https://example.com/next/here?q=1")
	delete(url, context.allocator)
}

@(test)
redirect_next_checks_an_address_literal_before_the_hop :: proc(t: ^testing.T) {
	base, parse := async.http_url_parse("http://example.com/a")
	testing.expect(t, parse == nil)
	secure, secure_parse := async.http_url_parse("https://example.com/a")
	testing.expect(t, secure_parse == nil)
	request := async.HTTP_Request {
		method = .GET,
		url    = "http://example.com/a",
	}
	refuse := proc(_: string, _: []net.Endpoint, _: rawptr) -> bool {
		return false
	}
	config := Config {
		max_redirects   = 1,
		allow_http      = true,
		address_policy  = refuse,
	}
	literal := []async.HTTP_Header {
		{name = "Location", value = "http://127.0.0.1/a"},
	}
	url, error := redirect_next(.Found, literal, request, base, config, 0, context.allocator)
	testing.expect(t, error_cause(error) == .Policy_Refused)
	testing.expect_value(t, error.phase, .Connect)
	testing.expect_value(t, url, "")

	named := []async.HTTP_Header {
		{name = "Location", value = "https://cdn.example/z"},
	}
	secure_request := async.HTTP_Request {
		method = .GET,
		url    = "https://example.com/a",
	}
	url, error = redirect_next(.Found, named, secure_request, secure, config, 0, context.allocator)
	testing.expect(t, error.cause == nil)
	testing.expect_value(t, url, "https://cdn.example/z")
	delete(url, context.allocator)
}

@(test)
fuzz_redirect_path_normalize_removes_every_dot_segment :: proc(t: ^testing.T) {
	buffer: [FUZZ_INPUT_MAX]u8
	first: [FUZZ_INPUT_MAX]u8
	second: [FUZZ_INPUT_MAX]u8

	for _ in 0 ..< FUZZ_ROUNDS {
		buffer[0] = '/'
		target := cast(string)buffer[:1 + len(fuzz_input(buffer[1:], FUZZ_PATH_PIECES))]

		n := redirect_path_normalize(first[:], target)
		once := cast(string)first[:n]
		testing.expectf(t, n <= len(target), "seed %v: %q grew to %q", t.seed, target, once)
		testing.expectf(
			t,
			n > 0 && once[0] == '/',
			"seed %v: %q lost its root: %q",
			t.seed,
			target,
			once,
		)
		testing.expectf(
			t,
			!fuzz_path_has_dot_segment(once),
			"seed %v: %q kept a dot segment: %q",
			t.seed,
			target,
			once,
		)

		query := ""

		if i := strings.index_byte(target, '?'); i >= 0 {
			query = target[i:]
		}

		testing.expectf(
			t,
			strings.has_suffix(once, query),
			"seed %v: %q changed its query: %q",
			t.seed,
			target,
			once,
		)

		m := redirect_path_normalize(second[:], once)
		twice := cast(string)second[:m]
		testing.expectf(
			t,
			once == twice,
			"seed %v: %q is not stable: %q then %q",
			t.seed,
			target,
			once,
			twice,
		)

		if testing.failed(t) {
			return
		}
	}
}

@(test)
fuzz_redirect_url_resolves_to_a_normalized_url_or_refuses :: proc(t: ^testing.T) {
	bases := []string {
		"https://example.com",
		"https://example.com/",
		"https://example.com/a/b/c?x=1",
		"http://localhost:8080/a/",
		"https://[::1]:8443/a/../b?q",
	}
	buffer: [FUZZ_INPUT_MAX]u8

	for _ in 0 ..< FUZZ_ROUNDS {
		base_text := rand.choice(bases)
		base, be := async.http_url_parse(base_text)
		testing.expect(t, be == nil)

		location := fuzz_input(buffer[:], FUZZ_LOCATION_PIECES)
		url, error := redirect_url(base, location, context.allocator)

		if error.cause != nil {
			testing.expectf(
				t,
				error.cause == Request_Error.Invalid_Redirect && url == "",
				"seed %v: %q + %q failed with %v",
				t.seed,
				base_text,
				location,
				error.cause,
			)
		} else {
			parsed, pe := async.http_url_parse(url)
			testing.expectf(
				t,
				pe == nil,
				"seed %v: %q + %q gave unparseable %q",
				t.seed,
				base_text,
				location,
				url,
			)
			testing.expectf(
				t,
				!fuzz_path_has_dot_segment(parsed.target),
				"seed %v: %q + %q kept a dot segment: %q",
				t.seed,
				base_text,
				location,
				url,
			)
			testing.expectf(
				t,
				len(url) <= async.HTTP_MAX_HEADER_SIZE,
				"seed %v: %q + %q is too long",
				t.seed,
				base_text,
				location,
			)
			delete(url, context.allocator)
		}

		if testing.failed(t) {
			return
		}
	}
}
