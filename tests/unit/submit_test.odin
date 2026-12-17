package surf

import "core:mem"
import "core:testing"
import "core:time"
import "shared:async"

@(test)
request_validate_refuses_framing_and_bad_input_before_send :: proc(t: ^testing.T) {
	config := Config{}
	url := "https://example.com/upload"
	body := []u8{1, 2, 3, 4}

	for name in ([]string {
			"Transfer-Encoding",
			"Content-Length",
			"Connection",
			"Host",
			"TE",
			"Expect",
			"Accept-Encoding",
			"Upgrade",
			"Trailer",
		}) {
		headers := []Header{{name = name, value = "x"}}
		error := request_validate(
			config,
			{method = .POST, url = url, headers = headers, body = body},
			{},
		)
		testing.expect(t, error_cause(error) == async.HTTP_Error.Reserved_Header)
		testing.expect_value(t, error.phase, .Configuration)
		testing.expect_value(t, error.write_effect, .Not_Sent)
	}

	// surf opens no tunnel, and Unknown has no token to send. TRACE is sent.
	for method in ([]Method{.CONNECT, .Unknown}) {
		testing.expect(t, error_cause(request_validate(config, {method = method, url = url}, {})) == async.HTTP_Error.Invalid_Method)
	}
	testing.expect(t, request_validate(config, {method = .TRACE, url = url}, {}).cause == nil)
	testing.expect(t, request_validate(config, {method = .PROPFIND, url = url, body = body}, {}).cause == nil)
	testing.expect(t, error_cause(request_validate(config, {method = .TRACE, url = url, body = body}, {})) == async.HTTP_Error.Invalid_Method)

	bad := []Header{{name = "X-Test", value = "a\r\nb"}}
	testing.expect(t, error_cause(request_validate(config, {method = .GET, url = url, headers = bad}, {})) == async.HTTP_Error.Invalid_Header)
	testing.expect(t, error_cause(request_validate(config, {method = .GET, url = "ftp://x"}, {})) == async.HTTP_Error.Invalid_URL)
	testing.expect(t, error_cause(request_validate(config, {method = .GET, url = "http://example.com/"}, {})) == async.HTTP_Error.Insecure_URL)
	cleartext := Config {
		allow_http = true,
	}
	testing.expect(t, request_validate(cleartext, {method = .GET, url = "http://example.com/"}, {}).cause == nil)
	testing.expect(t, request_validate({http3 = true}, {method = .GET, url = url}, {}).cause == nil)
	testing.expect(
		t,
		error_cause(request_validate(
			{http3 = true, allow_http = true},
			{method = .GET, url = "http://example.com/"},
			{},
		)) == async.HTTP_Error.Insecure_URL,
	)

	trailers := []Header{{name = "X-Trace", value = "1"}}
	testing.expect(t, error_cause(request_validate(config, {method = .GET, url = url, trailers = trailers}, {})) == async.HTTP_Error.Invalid_Trailer)

	for url in ([]string {
			"ws://example.com/",
			"wss://example.com/chat",
			"WS://example.com/",
			"WSS://example.com/chat",
		}) {
		refused := request_validate(config, {method = .GET, url = url}, {})
		testing.expect(t, error_cause(refused) == async.HTTP_Error.Invalid_URL)
		testing.expect_value(t, refused.phase, .Configuration)
		testing.expect_value(t, refused.write_effect, .Not_Sent)
		testing.expect(t, error_cause(request_validate(cleartext, {method = .GET, url = url}, {})) == async.HTTP_Error.Invalid_URL)
	}

	testing.expect(t, error_cause(request_validate(config, {method = .GET, url = url, body = body}, {})) == async.HTTP_Error.Invalid_Method)

	upload := Submit_Options {
		upload        = .Queue,
		upload_length = 4,
	}
	follow := Config {
		max_redirects = 1,
	}
	testing.expect(t, error_cause(request_validate(follow, {method = .PUT, url = url}, upload)) == async.HTTP_Error.Invalid_Config)
	testing.expect(t, request_validate(config, {method = .PUT, url = url}, upload).cause == nil)

	allowed := []Header {
		{name = "Authorization", value = "Bearer x"},
		{name = "Content-Type", value = "a/b"},
	}
	testing.expect(t, request_validate(config, {method = .POST, url = url, headers = allowed, body = body}, {}).cause == nil)
}

@(test)
client_calls_refuse_a_nil_client :: proc(t: ^testing.T) {
	_, reported := client_poll(nil)
	testing.expect(t, !reported)

	_, submitted := client_submit(nil, {})
	testing.expect_value(t, submitted.kind, .Invalid_State)

	taken := client_take(nil, {}, nil)
	testing.expect_value(t, taken.kind, .Invalid_State)

	released := client_release(nil, {})
	testing.expect_value(t, released.kind, .Invalid_State)

	cancelled := client_cancel(nil, {})
	testing.expect_value(t, cancelled.kind, .Invalid_State)

	_, stage := client_request_stage(nil, {})
	testing.expect_value(t, stage.kind, .Invalid_State)
}

@(test)
execute_refuses_a_bad_config_before_a_runtime :: proc(t: ^testing.T) {
	_, negative := execute({}, {timeout = -time.Second})
	testing.expect(t, error_cause(negative) == async.HTTP_Error.Invalid_Config)
	testing.expect_value(t, negative.phase, .Configuration)
	testing.expect_value(t, negative.write_effect, .Not_Sent)

	_, redirects := execute({}, {max_redirects = async.HTTP_MAX_REDIRECTS + 1})
	testing.expect(t, error_cause(redirects) == async.HTTP_Error.Invalid_Config)
	testing.expect_value(t, redirects.phase, .Configuration)
}

@(test)
execute_upload_refuses_a_replayable_body :: proc(t: ^testing.T) {
	request := Request {
		method = .POST,
		url    = "https://example.com/",
	}
	source := Upload_Source {
		stream         = {procedure = upload_stream_proc},
		content_length = 4,
	}
	_, followed := execute_upload(request, source, {max_redirects = 1})
	testing.expect(t, error_cause(followed) == async.HTTP_Error.Invalid_Config)
	testing.expect_value(t, followed.phase, .Configuration)
	testing.expect_value(t, followed.write_effect, .Not_Sent)

	source.content_length = -1
	_, negative := execute_upload(request, source, {})
	testing.expect(t, error_cause(negative) == async.HTTP_Error.Invalid_Config)
	testing.expect_value(t, negative.write_effect, .Not_Sent)
}

@(test)
execute_reports_a_url_the_parser_refuses :: proc(t: ^testing.T) {
	_, error := execute({method = .GET, url = "ftp://example.com/"}, {})
	testing.expect(t, error_cause(error) == async.HTTP_Error.Invalid_URL)
	testing.expect_value(t, error.phase, .Configuration)
	testing.expect_value(t, error.write_effect, .Not_Sent)
}

@(test)
client_error_http_passes_an_http_cause_through :: proc(t: ^testing.T) {
	passed := client_error_http({
		kind = .Allocation_Failed,
		http = http_failure(async.HTTP_Error.Invalid_URL, .Read),
	})
	testing.expect(t, error_cause(passed) == async.HTTP_Error.Invalid_URL)
	testing.expect_value(t, passed.phase, .Read)

	allocation := client_error_http({kind = .Allocation_Failed})
	testing.expect(t, error_cause(allocation) == mem.Allocator_Error.Out_Of_Memory)
	testing.expect_value(t, allocation.phase, .Admission)
	testing.expect_value(t, allocation.write_effect, .Not_Sent)

	closed := client_error_http({kind = .Closed})
	testing.expect(t, error_cause(closed) == .Handle_Closed)
	testing.expect_value(t, closed.phase, .Cancellation)
	testing.expect_value(t, closed.write_effect, .Not_Sent)

	capacity := client_error_http({kind = .Capacity})
	testing.expect(t, error_cause(capacity) == async.General_Error.Capacity)
	testing.expect_value(t, capacity.phase, .Admission)
	testing.expect_value(t, capacity.write_effect, .Not_Sent)

	other := client_error_http({kind = .Invalid_Handle})
	testing.expect(t, error_cause(other) == async.HTTP_Error.Invalid_Config)
	testing.expect_value(t, other.phase, .Configuration)
	testing.expect_value(t, other.write_effect, .Not_Sent)

	none := client_error_http({})
	testing.expect(t, error_cause(none) == async.HTTP_Error.Invalid_Config)
}
