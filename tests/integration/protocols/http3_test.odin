package tests

import "../../support/site"
import "core:sync"
import "core:testing"
import "shared:async"
import "core:time"
import "shared:surf"

h3_roots :: proc(t: ^testing.T) -> ^async.Cert_Pool {
	return peer_roots(t, "tests/support/http3/localhost.pem")
}

@(test)
http3_cleartext_is_refused :: proc(t: ^testing.T) {
	response, error := surf.execute(
		{method = .GET, url = "http://127.0.0.1:9/saba"},
		{http3 = true, allow_http = true, timeout = 2 * time.Second},
	)
	surf.response_destroy(&response)
	testing.expect(t, surf.error_cause(error) == async.HTTP_Error.Insecure_URL)
	testing.expect_value(t, error.phase, .Configuration)
	testing.expect_value(t, error.write_effect, .Not_Sent)
}

@(test)
http3_get_reaches_an_http3_peer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	roots := h3_roots(t)

	if roots == nil {
		return
	}
	defer peer_roots_free(roots)

	s := new(site.Site)
	defer free(s)

	if !testing.expect(t, site.start(s, {.HTTP1, .HTTP2, .HTTP3})) {
		return
	}
	defer site.stop(s)

	response, error := surf.execute(
		{method = .GET, url = site.url(s, "/protocol")},
		{http3 = true, tls = {roots = roots}, timeout = 8 * time.Second},
	)
	defer surf.response_destroy(&response)
	testing.expectf(t, error.cause == nil, "%v", error)
	testing.expect_value(t, response.status, .OK)
	testing.expect_value(t, string(response.body), "HTTP/3")
	testing.expect_value(t, site.requests(s, .HTTP3), 1)
	testing.expect_value(t, site.requests(s, .HTTP1) + site.requests(s, .HTTP2), 0)
}

@(test)
http3_body_over_the_limit_fails :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	roots := h3_roots(t)

	if roots == nil {
		return
	}
	defer peer_roots_free(roots)

	s := new(site.Site)
	defer free(s)

	if !testing.expect(t, site.start(s, {.HTTP1, .HTTP2, .HTTP3})) {
		return
	}
	defer site.stop(s)

	response, error := surf.execute(
		{method = .GET, url = site.url(s, "/protocol")},
		{
			http3 = true,
			tls = {roots = roots},
			timeout = 8 * time.Second,
			max_body_size = 1,
		},
	)
	defer surf.response_destroy(&response)
	testing.expect(t, surf.error_cause(error) == async.HTTP_Error.Body_Oversized)
}

// Nothing answers HTTP/3 at the port, but TCP does. A GET falls back to TCP
// once; a POST is never sent again over TCP.
@(test)
http3_get_falls_back_to_tcp_once_and_post_is_not_replayed :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	roots := h3_roots(t)

	if roots == nil {
		return
	}
	defer peer_roots_free(roots)

	s := new(site.Site)
	defer free(s)

	if !testing.expect(t, site.start(s, {.HTTP1, .HTTP2})) {
		return
	}
	defer site.stop(s)

	config := surf.Config {
		http3 = true,
		tls = {roots = roots},
		timeout = 5 * time.Second,
	}
	response, error := surf.execute({method = .GET, url = site.url(s, "/protocol")}, config)
	testing.expectf(t, error.cause == nil, "%v", error)
	testing.expect_value(t, response.status, .OK)
	testing.expect(t, string(response.body) == "HTTP/2" || string(response.body) == "HTTP/1.1")
	surf.response_destroy(&response)
	tcp := site.requests(s, .HTTP1) + site.requests(s, .HTTP2)
	testing.expect_value(t, tcp, 1)
	posted, post_error := surf.execute(
		{method = .POST, url = site.url(s, "/echo"), body = transmute([]u8)string("once")},
		config,
	)
	surf.response_destroy(&posted)
	testing.expect(t, post_error.cause != nil)
	testing.expect(t, post_error.write_effect != .Response_Received)
	testing.expect_value(t, site.requests(s, .HTTP1) + site.requests(s, .HTTP2), tcp)
}

@(test)
alt_svc_on_the_same_port_opens_http3 :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 60 * time.Second)
	roots := h3_roots(t)

	if roots == nil {
		return
	}
	defer peer_roots_free(roots)

	s := new(site.Site)
	defer free(s)

	if !testing.expect(t, site.start(s, {.HTTP1, .HTTP2, .HTTP3})) {
		return
	}
	defer site.stop(s)

	cache: surf.Alt_Svc_Cache
	config := surf.Config {
		http3 = false,
		tls = {roots = roots},
		timeout = 8 * time.Second,
		alt_svc = &cache,
	}
	first, first_error := surf.execute({method = .GET, url = site.url(s, "/alt-svc")}, config)
	defer surf.response_destroy(&first)
	testing.expectf(t, first_error.cause == nil, "%v", first_error)
	testing.expect_value(t, first.status, .OK)
	second, second_error := surf.execute({method = .GET, url = site.url(s, "/protocol")}, config)
	defer surf.response_destroy(&second)
	testing.expectf(t, second_error.cause == nil, "%v", second_error)
	testing.expect_value(t, string(second.body), "HTTP/3")
	testing.expect(t, site.requests(s, .HTTP3) >= 1)
}

// The client's HTTP/3 pool has a task of its own on the caller's runtime, and
// the client ends while that runtime goes on.
@(test)
client_that_used_http3_is_destroyed_on_a_live_runtime :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	roots := h3_roots(t)

	if roots == nil {
		return
	}
	defer peer_roots_free(roots)

	s := new(site.Site)
	defer free(s)

	if !testing.expect(t, site.start(s, {.HTTP1, .HTTP2, .HTTP3})) {
		return
	}
	defer site.stop(s)

	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 64, io_capacity = 256}) == nil)
	assert(async.start(&r) == nil)

	for _ in 0 ..< 8 {
		c: surf.Client
		config := surf.Config {
			http3 = true,
			tls = {roots = roots},
			timeout = 8 * time.Second,
		}
		assert(surf.client_init(&c, &r, {http = config}).kind == .None)

		response, error := surf.client_execute(
			&c,
			{method = .GET, url = site.url(s, "/protocol")},
		)
		testing.expectf(t, error.cause == nil, "%v", error)
		testing.expect_value(t, string(response.body), "HTTP/3")
		surf.response_destroy(&response)

		surf.client_close(&c)

		for !surf.client_quiescent(&c) {
			time.sleep(time.Millisecond)
		}

		testing.expect_value(t, surf.client_destroy(&c).kind, surf.Client_Error_Kind.None)
	}

	// Every task the clients started has ended.
	testing.expect(t, async.wait_idle(&r) == nil)
	async.shutdown(&r)
	async.join(&r)
	testing.expect(t, async.destroy(&r) == nil)
}

Blocking_Call :: struct {
	task:  async.Task,
	c:     ^surf.Client,
	error: surf.HTTP_Error,
	done:  sync.Sema,
}

// A blocking call from a worker of the client's runtime could hold the worker
// the client's task is on, for good. It is refused from every one of them.
@(test)
client_execute_is_refused_on_a_worker_of_its_runtime :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	r: async.Runtime
	assert(async.init(&r, {workers = 2, task_capacity = 64, io_capacity = 256}) == nil)
	assert(async.start(&r) == nil)
	c: surf.Client
	assert(surf.client_init(&c, &r, {http = {allow_http = true}}).kind == .None)

	for _ in 0 ..< 4 {
		call := Blocking_Call {
			c = &c,
		}
		call.task = {
			data = &call,
			resume = proc(data: rawptr) -> async.Resume_Result {
				call := cast(^Blocking_Call)data
				_, call.error = surf.client_execute(
					call.c,
					{method = .GET, url = "http://127.0.0.1:9/"},
				)

				return .Done
			},
			on_done = proc(data: rawptr) {
				sync.post(&(cast(^Blocking_Call)data).done)
			},
		}
		assert(async.spawn(&r, &call.task) == nil)
		sync.wait(&call.done)
		testing.expect(t, surf.error_cause(call.error) == async.HTTP_Error.Invalid_Config)
		testing.expect_value(t, call.error.write_effect, surf.HTTP_Write_Effect.Not_Sent)
	}

	surf.client_close(&c)

	for !surf.client_quiescent(&c) {
		time.sleep(time.Millisecond)
	}

	testing.expect_value(t, surf.client_destroy(&c).kind, surf.Client_Error_Kind.None)
	async.shutdown(&r)
	async.join(&r)
	testing.expect(t, async.destroy(&r) == nil)
}
