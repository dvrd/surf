package surf

import "core:io"
import "core:mem"
import "core:net"
import "core:testing"
import "shared:async"

@(test)
error_cause_is_the_part_async_reported :: proc(t: ^testing.T) {
	testing.expect(t, error_cause({}) == nil)
	testing.expect(t, error_cause(http_failure(net.Dial_Error.Refused)) == net.Dial_Error.Refused)
	testing.expect(t, error_cause({cause = Request_Error.Redirect_Limit}) == nil)
	testing.expect(t, error_cause({cause = io.Error.Unexpected_EOF}) == nil)

	// No failure in any member is no failure in the union.
	none: async.Error
	testing.expect(t, HTTP_Error{cause = none}.cause == nil)
	source: io.Error
	testing.expect(t, HTTP_Error{cause = source}.cause == nil)
}

@(test)
http_error_classify_fills_phase_from_the_cause :: proc(t: ^testing.T) {
	untouched := http_error_classify({}, .Read, .Not_Sent, .OK)
	testing.expect(t, untouched.cause == nil)
	testing.expect_value(t, untouched.status, async.HTTP_Status.None)

	kept := http_error_classify(
		http_failure(net.Connection_Error.Protocol_Failed, .TLS),
		.Read,
		.Unknown,
	)
	testing.expect_value(t, kept.phase, .TLS)
	testing.expect_value(t, kept.write_effect, .Unknown)

	for sample in ([]struct {
			cause: async.Error,
			phase: HTTP_Phase,
		} {
			{async.HTTP_Error.Invalid_Config, .Configuration},
			{async.HTTP_Error.Invalid_URL, .Configuration},
			{async.HTTP_Error.Insecure_URL, .Configuration},
			{async.HTTP_Error.Invalid_Method, .Configuration},
			{async.HTTP_Error.Reserved_Header, .Configuration},
			{async.HTTP_Error.Body_Oversized, .Body_Limit},
			{async.HTTP_Error.Deadline_Failed, .Deadline},
			{async.HTTP_Error.Invalid_Status, .Protocol},
			{async.HTTP_Error.Conflicting_Framing, .Protocol},
			{async.HTTP_Error.Unsupported_Transfer_Encoding, .Protocol},
			{async.HTTP_Error.Invalid_Content_Length, .Protocol},
			{async.HTTP_Error.Invalid_Chunk, .Protocol},
			{async.HTTP_Error.Invalid_Trailer, .Protocol},
			{async.HTTP_Error.Header_Oversized, .Protocol},
			{async.HTTP_Error.Header_Limit, .Protocol},
			{async.HTTP_Error.Too_Many_Informational, .Protocol},
			{async.HTTP_Error.Unexpected_EOF, .Read},
			{async.General_Error.Deadline_Exceeded, .Deadline},
			{async.General_Error.Host_Cancelled, .Cancellation},
			{async.General_Error.Policy_Refused, .Connect},
			{async.Coding_Decode_Error.Malformed, .Decode},
			{async.TLS_Protocol_Error.Unknown_Ca, .TLS},
			{async.TLS_General_Error.Invalid_Trust_Roots, .Configuration},
			{async.Certificate_Error.Busy, .TLS},
			{net.Dial_Error.Refused, .Connect},
			{net.Resolve_Error.Unable_To_Resolve, .DNS},
			{mem.Allocator_Error.Out_Of_Memory, .Read},
		}) {
		error := http_error_classify(http_failure(sample.cause), .Read, .Not_Sent, .Found)
		testing.expectf(t, error.phase == sample.phase, "%v: %v", sample.cause, error.phase)
		testing.expect_value(t, error.write_effect, .Not_Sent)
		testing.expect_value(t, error.status, async.HTTP_Status.Found)
	}

	for cause in Request_Error {
		if cause != .None {
			error := http_error_classify({cause = cause}, .Read, .Not_Sent)
			testing.expect_value(t, error.phase, .Protocol)
		}
	}

	source := http_error_classify({cause = io.Error.Unexpected_EOF}, .Read, .Unknown)
	testing.expect_value(t, source.phase, .Write)

	invalid := http_failure(async.HTTP_Error.Invalid_Header)
	testing.expect_value(
		t,
		http_error_classify(invalid, .Configuration, .Not_Sent).phase,
		.Configuration,
	)
	testing.expect_value(t, http_error_classify(invalid, .Read, .Not_Sent).phase, .Protocol)
}

@(test)
http_error_classify_lets_tls_timeouts_and_cancellation_override_phase :: proc(t: ^testing.T) {
	for sample in ([]struct {
			cause: async.Error,
			phase: HTTP_Phase,
			want:  HTTP_Phase,
		} {
			{async.TLS_General_Error.Invalid_Config, .TLS, .Configuration},
			{async.TLS_General_Error.Invalid_State, .TLS, .Configuration},
			{async.TLS_General_Error.Invalid_Trust_Roots, .TLS, .Configuration},
			{async.TLS_General_Error.Cancelled, .Read, .Cancellation},
			{async.TLS_Protocol_Error.Unknown_Ca, .Read, .TLS},
			{async.TLS_Protocol_Error.Close_Notify, .Read, .Read},
			{net.TCP_Recv_Error.Timeout, .Read, .Deadline},
			{net.Connection_Error.Cancelled, .Write, .Cancellation},
			{net.Dial_Error.Refused, .Write, .Write},
		}) {
		error := http_error_classify(http_failure(sample.cause, sample.phase), .Read, .Unknown)
		testing.expectf(t, error.phase == sample.want, "%v: %v", sample.cause, error.phase)
	}
}

@(test)
error_phase_names_each_carried_cause :: proc(t: ^testing.T) {
	for sample in ([]struct {
			cause: async.Error,
			phase: HTTP_Phase,
		} {
			{nil, .Unknown},
			{net.Resolve_Error.Unable_To_Resolve, .DNS},
			{net.Dial_Error.Timeout, .Deadline},
			{net.Dial_Error.Refused, .Connect},
			{net.TCP_Recv_Error.Timeout, .Deadline},
			{net.TCP_Recv_Error.Connection_Closed, .Read},
			{net.TCP_Send_Error.Timeout, .Deadline},
			{net.TCP_Send_Error.Connection_Closed, .Write},
			{net.Connection_Error.Cancelled, .Cancellation},
			{net.Connection_Error.Protocol_Failed, .Unknown},
			{net.Create_Socket_Error.Insufficient_Resources, .Connect},
		}) {
		testing.expectf(t, error_phase(sample.cause) == sample.phase, "%v", sample.cause)
	}
}

@(test)
error_is_tls_leaves_out_the_socket_and_a_close :: proc(t: ^testing.T) {
	testing.expect(t, error_is_tls(async.TLS_Protocol_Error.Unknown_Ca))
	testing.expect(t, error_is_tls(async.TLS_IO_Error.Handshake_Timeout))
	testing.expect(t, error_is_tls(async.TLS_General_Error.Invalid_Trust_Roots))
	testing.expect(t, error_is_tls(async.Certificate_Error.Busy))
	testing.expect(t, !error_is_tls(async.TLS_Protocol_Error.Close_Notify))
	testing.expect(t, !error_is_tls(async.TLS_IO_Error.Invalid_Post_Handshake))
	testing.expect(t, !error_is_tls(net.Dial_Error.Refused))
	testing.expect(t, !error_is_tls(nil))
}

@(test)
owned_cause_keeps_each_reason :: proc(t: ^testing.T) {
	testing.expect(t, owned_cause(nil) == nil)
	testing.expect(t, owned_cause(async.Owned_Error.Invalid_Input) == async.General_Error.Invalid_Config)
	testing.expect(t, owned_cause(async.Owned_Error.Limit_Exceeded) == .Capacity)
	testing.expect(
		t,
		owned_cause(mem.Allocator_Error.Out_Of_Memory) == mem.Allocator_Error.Out_Of_Memory,
	)
}
