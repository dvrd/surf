package surf

import "core:testing"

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
	testing.expect_value(t, followed.http.kind, .Invalid_Config)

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
	testing.expect_value(t, method.http.kind, .Invalid_Method)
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
	_, missing := client_stream_next(&c, {}, &Body_Chunk{})
	testing.expect_value(t, missing.kind, .Invalid_Handle)
	testing.expect_value(t, client_release(&c, get).kind, .None)
}
