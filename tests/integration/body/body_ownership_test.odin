package tests

import "../../support/loopback"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:testing"
import "core:time"
import "shared:async"
import "shared:surf"

body_fetch :: proc(
	t: ^testing.T,
	wire: string,
	allocator: mem.Allocator,
) -> (
	surf.Response,
	bool,
) {
	peer := loopback.Server {
		answer = {wire = wire},
	}

	if !testing.expect(t, loopback.server_start(&peer)) {
		return {}, false
	}
	defer loopback.server_stop(&peer)

	url := fmt.tprintf("http://127.0.0.1:%d/", peer.port)
	response, error := surf.execute(
		{method = .GET, url = url},
		{allow_http = true, timeout = 5 * time.Second},
		allocator,
	)

	if !testing.expect(t, error.cause == nil) {
		surf.response_destroy(&response)
		return {}, false
	}

	return response, true
}

@(test)
response_body_transfer_survives_response_destroy :: proc(t: ^testing.T) {
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	allocator := mem.tracking_allocator(&tracker)
	response, ok := body_fetch(
		t,
		"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Fixture: yes\r\n\r\nbody",
		allocator,
	)

	if !ok {
		return
	}

	defer surf.response_destroy(&response)
	value, found := surf.response_header(&response, "x-fixture")
	testing.expect(t, found && value == "yes")
	original := raw_data(response.body)
	capacity := cap(response.body_storage)
	chunk, transfer_error := surf.response_take_body(&response)
	defer async.owned_destroy(&chunk)
	testing.expect(t, transfer_error == nil)
	testing.expect(t, raw_data(chunk.data) == original && string(chunk.data) == "body")
	testing.expect_value(t, len(chunk.storage), capacity)
	testing.expect(t, response.body == nil && cap(response.body_storage) == 0)
	_, again := surf.response_take_body(&response)
	testing.expect(t, again == async.Owned_Error.Invalid_Input)
	surf.response_destroy(&response)
	testing.expect_value(t, string(chunk.data), "body")
	testing.expect_value(t, tracker.current_memory_allocated, i64(capacity))
	async.owned_destroy(&chunk)
	testing.expect_value(t, tracker.current_memory_allocated, 0)
	frees := tracker.total_free_count
	async.owned_destroy(&chunk)
	surf.response_destroy(&response)
	testing.expect_value(t, tracker.total_free_count, frees)
}

@(test)
response_body_rejection_preserves_original_response :: proc(t: ^testing.T) {
	borrowed := []u8{'a', 'b'}
	response := surf.Response {
		status = .OK,
		body   = borrowed,
	}

	_, error := surf.response_take_body(&response)
	testing.expect(t, error == async.Owned_Error.Invalid_Input)
	testing.expect(
		t,
		response.status == .OK &&
		raw_data(response.body) == raw_data(borrowed) &&
		len(response.body) == 2,
	)
	_, nil_error := surf.response_take_body(nil)
	testing.expect(t, nil_error == async.Owned_Error.Invalid_Input)
	// Mismatched views must not drop the response's actual owning storage.
	response.body_storage = make([dynamic]u8, 2, 8)
	defer delete(response.body_storage)
	original := raw_data(response.body_storage)
	_, mismatch := surf.response_take_body(&response)
	testing.expect(t, mismatch == async.Owned_Error.Invalid_Input)
	testing.expect(
		t,
		raw_data(response.body_storage) == original && cap(response.body_storage) == 8,
	)
}

@(test)
empty_body_can_transfer_as_an_owned_zero_byte_chunk :: proc(t: ^testing.T) {
	response, ok := body_fetch(
		t,
		"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		context.allocator,
	)

	if !ok {
		return
	}

	defer surf.response_destroy(&response)
	capacity := cap(response.body_storage)
	chunk, error := surf.response_take_body(&response)
	defer async.owned_destroy(&chunk)
	testing.expect(t, error == nil)
	testing.expect(
		t,
		async.owned_valid(&chunk) &&
		len(chunk.data) == 0 &&
		len(chunk.storage) == capacity,
	)
	surf.response_destroy(&response)
	async.owned_destroy(&chunk)
}

// A body whose size the head gives is read into one allocation of that size.
@(test)
body_of_known_size_is_allocated_once :: proc(t: ^testing.T) {
	body := strings.repeat("x", 200000, context.temp_allocator)
	tracker: mem.Tracking_Allocator
	mem.tracking_allocator_init(&tracker, context.allocator)
	defer mem.tracking_allocator_destroy(&tracker)
	response, ok := body_fetch(
		t,
		fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body),
		mem.tracking_allocator(&tracker),
	)

	if !ok {
		return
	}

	defer surf.response_destroy(&response)
	testing.expect(t, string(response.body) == body)
	testing.expect_value(t, cap(response.body_storage), len(body))
	// The header strings, the header fields and the body.
	testing.expect_value(t, tracker.total_allocation_count, 3)
}

// Without a size the body grows, also past the read buffer.
@(test)
body_of_unknown_size_is_whole :: proc(t: ^testing.T) {
	body := strings.repeat("0123456789", 20000, context.temp_allocator)
	response, ok := body_fetch(
		t,
		fmt.tprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n",
			len(body),
			body,
		),
		context.allocator,
	)

	if !ok {
		return
	}

	defer surf.response_destroy(&response)
	testing.expect(t, string(response.body) == body)
}
