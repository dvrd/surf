package surf

import "core:testing"
import "core:time"

@(test)
client_start_bounds_connections_per_origin :: proc(t: ^testing.T) {
	for sample in ([]struct {
			connections: int,
			kind:        Client_Error_Kind,
		} {
			{0, .Invalid_Config},
			{CLIENT_MAX_CONNECTIONS + 1, .Invalid_Config},
			{CLIENT_MAX_CONNECTIONS, .None},
		}) {
		c: Client
		capacities := DEFAULT_CAPACITIES
		capacities.connections_per_origin = sample.connections
		started := client_start(&c, {capacities = capacities})
		testing.expect_value(t, started.kind, sample.kind)

		if started.kind == .None {
			client_destroy(&c)
		}
	}
}

@(test)
released_requests_leave_no_completion_behind :: proc(t: ^testing.T) {
	c: Client
	capacities := DEFAULT_CAPACITIES
	capacities.requests = 2

	if !testing.expect_value(
		t,
		client_start(&c, {capacities = capacities, http = {allow_http = true}}).kind,
		Client_Error_Kind.None,
	) {
		return
	}
	defer client_destroy(&c)

	// client_execute releases each request without calling client_poll.
	for _ in 0 ..< 4 * capacities.requests {
		response, error := client_execute(&c, {method = .GET, url = "http://127.0.0.1:1/"})
		response_destroy(&response)
		testing.expect_value(t, error.phase, HTTP_Phase.Connect)
	}

	testing.expect_value(t, len(c._state.completions), 0)
	_, reported := client_poll(&c)
	testing.expect(t, !reported)
}

@(test)
client_start_refuses_a_nil_or_a_second_start :: proc(t: ^testing.T) {
	testing.expect_value(t, client_start(nil, {}).kind, .Invalid_Config)
	testing.expect_value(t, client_close(nil).kind, .Invalid_State)
	testing.expect_value(t, client_destroy(nil).kind, .Invalid_State)
	testing.expect(t, !client_quiescent(nil))

	idle: Client
	testing.expect_value(t, client_destroy(&idle).kind, .Invalid_State)

	c: Client
	testing.expect_value(t, client_start(&c, {}).kind, .None)
	testing.expect_value(t, client_start(&c, {}).kind, .Invalid_Config)
	testing.expect_value(t, client_destroy(&c).kind, .None)
}

@(test)
client_start_applies_capacity_and_idle_defaults :: proc(t: ^testing.T) {
	c: Client
	capacities := DEFAULT_CAPACITIES
	capacities.websockets = 0
	started := client_start(&c, {capacities = capacities})
	testing.expect_value(t, started.kind, .None)
	testing.expect_value(t, c._state.capacities.websockets, CLIENT_DEFAULT_WEBSOCKETS)
	testing.expect_value(t, c._state.idle_timeout, CLIENT_DEFAULT_IDLE_TIMEOUT)
	client_destroy(&c)

	negative := client_start(&c, {idle_timeout = -time.Second})
	testing.expect_value(t, negative.kind, .Invalid_Config)

	timeout := client_start(&c, {http = {timeout = -time.Second}})
	testing.expect_value(t, timeout.kind, .Invalid_Config)

	capacities = DEFAULT_CAPACITIES
	capacities.origins = 0
	origins := client_start(&c, {capacities = capacities})
	testing.expect_value(t, origins.kind, .Invalid_Config)
}

@(test)
client_close_refuses_a_new_request :: proc(t: ^testing.T) {
	c: Client

	if !testing.expect_value(
		t,
		client_start(&c, {http = {allow_http = true}}).kind,
		.None,
	) {
		return
	}
	defer client_destroy(&c)

	testing.expect_value(t, client_close(&c).kind, .None)
	_, error := client_submit(&c, {method = .GET, url = "http://127.0.0.1:1/"})
	testing.expect_value(t, error.kind, .Closed)
}
