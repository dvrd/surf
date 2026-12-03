package surf

import "core:net"
import "core:testing"
import "core:time"
import "shared:async"

@(test)
config_validate_accepts_zero_and_refuses_bounds :: proc(t: ^testing.T) {
	testing.expect_value(t, config_validate({}).kind, .None)
	testing.expect_value(t, effective_timeout({}), 30 * time.Second)
	testing.expect_value(t, effective_timeout({timeout = time.Second}), time.Second)
	testing.expect_value(t, effective_body_limit({}), async.HTTP_DEFAULT_MAX_BODY_SIZE)
	testing.expect_value(t, effective_body_limit({max_body_size = 64}), 64)

	servers: [DNS_MAX_NAME_SERVERS + 1]net.Endpoint
	for sample in ([]Config {
			{max_body_size = -1},
			{max_body_size = async.HTTP_MAX_BODY_SIZE + 1},
			{max_redirects = -1},
			{max_redirects = async.HTTP_MAX_REDIRECTS + 1},
			{timeout = -time.Second},
			{setup_timeout = -time.Second},
			{body_idle_timeout = -time.Second},
			{max_connection_duration = -time.Second},
			{http3_qpack = {blocked_streams = -1}},
			{resolver = {name_servers = servers[:]}},
		}) {
		error := config_validate(sample)
		testing.expect_value(t, error.kind, .Invalid_Config)
		testing.expect_value(t, error.phase, .Configuration)
		testing.expect_value(t, error.write_effect, .Not_Sent)
	}

	testing.expect_value(t, config_validate({max_redirects = async.HTTP_MAX_REDIRECTS}).kind, .None)
}

@(test)
header_reserved_names_the_framing_fields :: proc(t: ^testing.T) {
	for name in ([]string {
			"Host",
			"connection",
			"Content-Length",
			"transfer-encoding",
			"Accept-Encoding",
			"Expect",
			"Upgrade",
			"Trailer",
			"te",
		}) {
		testing.expect(t, header_reserved(name))
	}

	testing.expect(t, !header_reserved("Authorization"))
	testing.expect(t, !header_reserved("X-Request"))
}

@(test)
response_header_and_trailer_match_without_case :: proc(t: ^testing.T) {
	value, found := response_header(nil, "A")
	testing.expect_value(t, value, "")
	testing.expect(t, !found)
	_, trailer_found := response_trailer(nil, "A")
	testing.expect(t, !trailer_found)
	response_destroy(nil)

	response := Response {
		headers = {{name = "Content-Type", value = "text/plain"}},
		trailers = {{name = "X-Trace", value = "1"}},
	}
	content_type, ok := response_header(&response, "content-type")
	testing.expect(t, ok && content_type == "text/plain")
	_, missing := response_header(&response, "Accept")
	testing.expect(t, !missing)
	trace, trace_ok := response_trailer(&response, "x-trace")
	testing.expect(t, trace_ok && trace == "1")
}

@(test)
http_protocol_error_keeps_an_http_cause :: proc(t: ^testing.T) {
	testing.expect_value(t, http_protocol_error(.None).kind, .None)
	error := http_protocol_error(.Body_Oversized)
	testing.expect_value(t, error.kind, .Body_Oversized)
	testing.expect_value(t, error.phase, .Protocol)
}

@(test)
response_take_body_moves_only_the_owned_body :: proc(t: ^testing.T) {
	_, missing := response_take_body(nil)
	testing.expect_value(t, missing.kind, .Invalid_Input)

	borrowed := Response {
		body = []u8{1},
	}
	_, refused := response_take_body(&borrowed)
	testing.expect_value(t, refused.kind, .Invalid_Input)
	testing.expect_value(t, borrowed.body[0], u8(1))

	source := Response {
		status = 200,
		headers = {{name = "Content-Type", value = "text/plain"}},
		body = {9, 8, 7},
	}
	cloned, failure := response_clone(&source, context.allocator)
	testing.expect_value(t, failure.kind, .None)

	chunk, taken := response_take_body(&cloned)
	testing.expect_value(t, taken.kind, .None)
	testing.expect(t, body_chunk_valid(&chunk))
	testing.expect_value(t, len(chunk.data), 3)
	testing.expect_value(t, chunk.data[0], u8(9))
	testing.expect_value(t, len(cloned.body), 0)
	value, ok := response_header(&cloned, "Content-Type")
	testing.expect(t, ok && value == "text/plain")

	body_chunk_release(&chunk)
	response_destroy(&cloned)
}
