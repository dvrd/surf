package surf

import "core:mem"
import "core:net"
import "core:testing"
import "shared:async"

@(test)
status_redirect_names_the_statuses_that_are_followed :: proc(t: ^testing.T) {
	for status in ([]int{301, 302, 303, 307, 308}) {
		testing.expect(t, status_redirect(status))
	}

	testing.expect(t, !status_redirect(300))
	testing.expect(t, !status_redirect(304))
	testing.expect(t, !status_redirect(200))
}

@(test)
header_find_matches_without_case :: proc(t: ^testing.T) {
	headers := []async.HTTP_Header {
		{name = "Content-Type", value = "text/plain"},
	}
	value, found := header_find(headers, "content-type")
	testing.expect(t, found)
	testing.expect_value(t, value, "text/plain")
	_, missing := header_find(headers, "Accept")
	testing.expect(t, !missing)
	_, empty := header_find(nil, "Accept")
	testing.expect(t, !empty)
}

@(test)
head_coding_undecoded_requires_a_coded_body :: proc(t: ^testing.T) {
	slot: Slot
	gzip := []async.HTTP_Header {
		{name = "Content-Encoding", value = "gzip"},
	}
	identity := []async.HTTP_Header {
		{name = "content-encoding", value = "identity"},
	}
	head := async.Client_Response {
		coding         = .Identity,
		content_length = 4,
		headers        = gzip,
	}
	testing.expect(t, !head_coding_undecoded(&slot, head))

	slot.decode = {.Gzip}
	testing.expect(t, head_coding_undecoded(&slot, head))

	head.content_length = 0
	testing.expect(t, !head_coding_undecoded(&slot, head))

	head.content_length = -1
	testing.expect(t, head_coding_undecoded(&slot, head))

	head.headers = identity
	testing.expect(t, !head_coding_undecoded(&slot, head))

	head.headers = gzip
	head.coding = .Gzip
	testing.expect(t, !head_coding_undecoded(&slot, head))
}

@(test)
response_limit_uses_the_stream_bound_when_one_is_set :: proc(t: ^testing.T) {
	s: Client_State
	slot: Slot
	s.config.max_body_size = 100
	testing.expect_value(t, response_limit(&s, &slot), u64(100))

	slot.stream = true
	slot.limits.max_decoded_bytes = 12
	testing.expect_value(t, response_limit(&s, &slot), u64(12))

	slot.limits.max_decoded_bytes = 0
	testing.expect_value(t, response_limit(&s, &slot), u64(100))
}

@(test)
dial_tls_failed_is_a_protocol_failure :: proc(t: ^testing.T) {
	testing.expect(t, dial_tls_failed(net.Connection_Error.Protocol_Failed))
	testing.expect(t, !dial_tls_failed(net.Dial_Error.Refused))
	testing.expect(t, !dial_tls_failed(nil))
}

@(test)
exchange_error_classifies_a_call_before_a_dial :: proc(t: ^testing.T) {
	s: Client_State
	slot: Slot
	origin: Origin
	origin.refused = true
	slot.origin = &origin

	deadline := exchange_error(&s, &slot, .Deadline_Exceeded)
	testing.expect_value(t, deadline.kind, .Deadline_Failed)
	testing.expect_value(t, deadline.phase, .Deadline)

	cancelled := exchange_error(&s, &slot, .Host_Cancelled)
	testing.expect_value(t, cancelled.kind, .IO_Failed)
	testing.expect_value(t, cancelled.phase, .Cancellation)
	testing.expect(t, cancelled.transport == net.Connection_Error.Cancelled)

	allocation: async.Error = mem.Allocator_Error.Out_Of_Memory
	failed := exchange_error(&s, &slot, allocation)
	testing.expect_value(t, failed.kind, .Allocation_Failed)
	testing.expect_value(t, failed.allocation, .Out_Of_Memory)

	slot.origin = nil
	unbound: async.Error = async.General_Error.Wrong_Phase
	dial := exchange_error(&s, &slot, unbound)
	testing.expect_value(t, dial.kind, .Dial_Failed)
	testing.expect_value(t, dial.phase, .Connect)
	testing.expect(t, dial.network == nil)

	refused: async.Error = net.Dial_Error.Refused
	dial = exchange_error(&s, &slot, refused)
	testing.expect_value(t, dial.kind, .Dial_Failed)
	testing.expect_value(t, dial.phase, .Unknown)
	testing.expect(t, dial.network == net.Dial_Error.Refused)

	slot.parsed.secure = true
	dial = exchange_error(&s, &slot, refused)
	testing.expect_value(t, dial.kind, .Dial_Failed)

	handshake: async.Error = net.Connection_Error.Protocol_Failed
	tls := exchange_error(&s, &slot, handshake)
	testing.expect_value(t, tls.kind, .TLS_Failed)
	testing.expect_value(t, tls.phase, .TLS)

	slot.origin = &origin
	rejected := exchange_error(&s, &slot, unbound)
	testing.expect_value(t, rejected.kind, .Address_Rejected)
	testing.expect_value(t, rejected.phase, .Connect)
}

@(test)
begin_error_keeps_a_config_refusal_that_has_no_http_detail :: proc(t: ^testing.T) {
	slot: Slot
	invalid: async.Error = async.General_Error.Invalid_Config
	config := begin_error(&slot, invalid)
	testing.expect_value(t, config.kind, .Invalid_Config)
	testing.expect_value(t, config.phase, .Configuration)
	testing.expect_value(t, config.write_effect, .Not_Sent)

	unsupported := begin_error(&slot, .Unsupported_Operation)
	testing.expect_value(t, unsupported.kind, .Insecure_URL)

	closed := begin_error(&slot, .Handle_Closed)
	testing.expect_value(t, closed.kind, .IO_Failed)
	testing.expect_value(t, closed.phase, .Cancellation)
	testing.expect(t, closed.transport == net.Connection_Error.Cancelled)

	cancelled := begin_error(&slot, .Host_Cancelled)
	testing.expect_value(t, cancelled.kind, .IO_Failed)
	testing.expect_value(t, cancelled.phase, .Cancellation)

	allocation: async.Error = mem.Allocator_Error.Out_Of_Memory
	failed := begin_error(&slot, allocation)
	testing.expect_value(t, failed.kind, .Allocation_Failed)
	testing.expect_value(t, failed.phase, .Admission)
	testing.expect_value(t, failed.allocation, .Out_Of_Memory)

	other := begin_error(&slot, .Deadline_Exceeded)
	testing.expect_value(t, other.kind, .IO_Failed)
	testing.expect_value(t, other.phase, .Configuration)

	dial: async.Error = net.Dial_Error.Refused
	other = begin_error(&slot, dial)
	testing.expect_value(t, other.kind, .IO_Failed)
	testing.expect_value(t, other.phase, .Configuration)
}

@(test)
slot_attach_decodes_each_streamed_coding_asked_for :: proc(t: ^testing.T) {
	s: Client_State
	s.allocator = context.allocator

	Case :: struct {
		stream:   bool,
		decoding: bit_set[Content_Decoding],
		decode:   bit_set[async.Coding],
	}

	cases := []Case {
		{stream = true},
		{stream = true, decoding = {.Gzip}, decode = {.Gzip}},
		{stream = true, decoding = {.Brotli}, decode = {.Brotli}},
		{stream = true, decoding = {.Gzip, .Brotli}, decode = {.Gzip, .Brotli}},
		{decoding = {.Gzip, .Brotli}},
	}

	for c in cases {
		slot: Slot
		prepared: Slot_Prepared
		slot_attach(&s, &slot, &prepared, {}, {stream = c.stream, limits = {decoding = c.decoding}})
		testing.expect_value(t, slot.decode, c.decode)
	}
}
