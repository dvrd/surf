package surf

import "core:testing"
import "shared:async"

@(test)
client_submit_stream_refuses_a_nil_client :: proc(t: ^testing.T) {
	_, error := client_submit_stream(nil, {})
	testing.expect_value(t, error.kind, .Invalid_State)

	head: Stream_Head
	stream_head_destroy(&head)
}

@(test)
client_submit_stream_refuses_a_body_that_cannot_be_repeated :: proc(t: ^testing.T) {
	c: Client

	if !testing.expect_value(
		t,
		client_start(&c, {http = {allow_http = true, max_redirects = 1}}).kind,
		.None,
	) {
		return
	}

	defer client_destroy(&c)

	_, followed := client_submit_stream(
		&c,
		{method = .PUT, url = "http://127.0.0.1:1/"},
		{upload_length = 4},
	)
	testing.expect_value(t, followed.kind, .Request_Error)
	testing.expect(t, error_cause(followed.http) == async.HTTP_Error.Invalid_Config)

	plain: Client

	if !testing.expect_value(t, client_start(&plain, {http = {allow_http = true}}).kind, .None) {
		return
	}

	defer client_destroy(&plain)

	_, method := client_submit_stream(
		&plain,
		{method = .GET, url = "http://127.0.0.1:1/"},
		{upload_length = 4},
	)
	testing.expect_value(t, method.kind, .Request_Error)
	testing.expect(t, error_cause(method.http) == async.HTTP_Error.Invalid_Method)
}

@(test)
stream_guards_refuse_the_wrong_slot_before_a_chunk :: proc(t: ^testing.T) {
	c: Client

	if !testing.expect_value(t, client_start(&c, {http = {allow_http = true}}).kind, .None) {
		return
	}

	defer client_destroy(&c)

	handle, submitted := client_submit_stream(
		&c,
		{method = .PUT, url = "http://127.0.0.1:1/"},
		{upload_length = 1},
	)
	testing.expect_value(t, submitted.kind, .None)

	status, upload_error := client_upload_submit(&c, handle, nil)
	testing.expect_value(t, status, .Invalid)
	testing.expect_value(t, upload_error.kind, .None)

	_, next_error := client_stream_next(&c, handle, nil)
	testing.expect_value(t, next_error.kind, .Invalid_State)
	testing.expect_value(t, client_upload_finish(&c, handle).kind, .None)
	testing.expect_value(t, client_release(&c, handle).kind, .None)

	get, get_error := client_submit(&c, {method = .GET, url = "http://127.0.0.1:1/"})
	testing.expect_value(t, get_error.kind, .None)
	testing.expect_value(t, client_upload_finish(&c, get).kind, .Invalid_State)

	head: Stream_Head
	testing.expect_value(t, client_stream_take_head(&c, get, &head).kind, .Invalid_State)
	testing.expect_value(t, client_stream_take_head(&c, {}, &head).kind, .Invalid_Handle)
	_, missing := client_stream_next(&c, {}, &async.Owned_Chunk{})
	testing.expect_value(t, missing.kind, .Invalid_Handle)
	testing.expect_value(t, client_release(&c, get).kind, .None)
}

@(test)
request_fail_keeps_a_published_head_until_it_is_taken :: proc(t: ^testing.T) {
	slots := make([]Slot, 1)
	defer delete(slots)

	s: Client_State
	s.slots = slots
	s.completions = make([dynamic]u32, 0, 2)
	defer delete(s.completions)

	slot := &s.slots[0]
	slot.stream = true
	slot.phase = .Active
	slot.head_ready = true
	slot.head_taken = false
	slot.response.status = .Partial_Content
	slot.response.allocator = context.allocator
	slot.response.headers = make([]Header, 1)
	slot.response.headers[0] = {
		name  = "Content-Type",
		value = "text/plain",
	}

	request_fail(&s, slot, http_failure(async.HTTP_Error.Body_Oversized, .Body_Limit))

	testing.expect_value(t, slot.head_ready, true)
	testing.expect_value(t, slot.head_taken, false)
	testing.expect_value(t, slot.response.status, .Partial_Content)
	testing.expect_value(t, len(slot.response.headers), 1)
	testing.expect_value(t, slot.response.headers[0].name, "Content-Type")
	testing.expect_value(t, slot.response.headers[0].value, "text/plain")
	testing.expect_value(t, slot.phase, .Done)
	testing.expect(t, error_cause(slot.error) == async.HTTP_Error.Body_Oversized)

	slot.phase = .Active
	slot.head_ready = true
	slot.head_taken = true
	slot.in_completions = false
	slot.response.status = .Partial_Content
	request_fail(&s, slot, http_failure(async.HTTP_Error.Body_Oversized, .Body_Limit))
	testing.expect_value(t, slot.response.status, {})
}
