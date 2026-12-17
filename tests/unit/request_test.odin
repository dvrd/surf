package surf

import "core:mem"
import "core:net"
import "core:testing"
import "shared:async"

@(test)
status_redirect_names_the_statuses_that_are_followed :: proc(t: ^testing.T) {
	for status in ([]async.HTTP_Status {
			.Moved_Permanently,
			.Found,
			.See_Other,
			.Temporary_Redirect,
			.Permanent_Redirect,
		}) {
		testing.expect(t, status_redirect(status))
	}

	testing.expect(t, !status_redirect(async.HTTP_Status(300)))
	testing.expect(t, !status_redirect(.Not_Modified))
	testing.expect(t, !status_redirect(.OK))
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
exchange_error_classifies_a_call_before_a_dial :: proc(t: ^testing.T) {
	slot: Slot

	for sample in ([]struct {
			error:  async.Error,
			secure: bool,
			phase:  HTTP_Phase,
		} {
			{.Deadline_Exceeded, false, .Deadline},
			{.Host_Cancelled, false, .Cancellation},
			{.Policy_Refused, false, .Connect},
			{async.General_Error.Wrong_Phase, false, .Connect},
			{net.Dial_Error.Refused, false, .Connect},
			{net.Dial_Error.Refused, true, .Connect},
			{net.Resolve_Error.Unable_To_Resolve, true, .DNS},
			{net.Connection_Error.Protocol_Failed, true, .TLS},
			{net.Connection_Error.Protocol_Failed, false, .Connect},
		}) {
		slot.parsed.secure = sample.secure
		failed := http_error_classify(exchange_error(&slot, sample.error), .Read, .Not_Sent)
		testing.expect(t, error_cause(failed) == sample.error)
		testing.expectf(t, failed.phase == sample.phase, "%v: %v", sample.error, failed.phase)
	}
}

@(test)
begin_error_keeps_a_config_refusal_that_has_no_http_detail :: proc(t: ^testing.T) {
	slot: Slot

	for sample in ([]struct {
			error: async.Error,
			cause: async.Error,
			phase: HTTP_Phase,
		} {
			{async.General_Error.Invalid_Config, async.General_Error.Invalid_Config, .Configuration},
			{.Unsupported_Operation, async.HTTP_Error.Insecure_URL, .Configuration},
			{.Handle_Closed, .Handle_Closed, .Cancellation},
			{.Host_Cancelled, .Host_Cancelled, .Cancellation},
			{mem.Allocator_Error.Out_Of_Memory, mem.Allocator_Error.Out_Of_Memory, .Admission},
			{.Deadline_Exceeded, .Deadline_Exceeded, .Configuration},
			{net.Dial_Error.Refused, net.Dial_Error.Refused, .Configuration},
		}) {
		failed := begin_error(&slot, sample.error)
		testing.expectf(t, error_cause(failed) == sample.cause, "%v: %v", sample.error, failed.cause)
		testing.expect_value(t, failed.phase, sample.phase)
		testing.expect_value(t, failed.write_effect, .Not_Sent)
	}
}

@(test)
response_body_size_is_known_only_when_a_body_follows :: proc(t: ^testing.T) {
	slot: Slot
	slot.method = .GET
	testing.expect_value(t, response_body_size(&slot, {status = .OK, content_length = 9}), 9)
	testing.expect_value(t, response_body_size(&slot, {status = .OK, content_length = -1}), 0)
	testing.expect_value(t, response_body_size(&slot, {status = .Not_Modified, content_length = 9}), 0)
	testing.expect_value(
		t,
		response_body_size(&slot, {status = .OK, content_length = 9, coding = .Gzip}),
		0,
	)
	slot.stream = true
	testing.expect_value(t, response_body_size(&slot, {status = .OK, content_length = 9}), 0)
	slot.stream = false
	slot.method = .HEAD
	testing.expect_value(t, response_body_size(&slot, {status = .OK, content_length = 9}), 0)
}

@(test)
slot_attach_decodes_each_streamed_coding_asked_for :: proc(t: ^testing.T) {
	s: Client_State
	s.allocator = context.allocator

	Case :: struct {
		stream:   bool,
		decoding: bit_set[async.Coding],
		decode:   bit_set[async.Coding],
	}

	cases := []Case {
		{stream = true},
		{stream = true, decoding = {.Gzip}, decode = {.Gzip}},
		{stream = true, decoding = {.Brotli}, decode = {.Brotli}},
		{stream = true, decoding = {.Gzip, .Brotli}, decode = {.Gzip, .Brotli}},
		{stream = true, decoding = {.Identity}},
		{stream = true, decoding = {.Identity, .Gzip}, decode = {.Gzip}},
		{decoding = {.Gzip, .Brotli}},
	}

	for c in cases {
		slot: Slot
		prepared: Slot_Prepared
		slot_attach(&s, &slot, &prepared, {}, {stream = c.stream, limits = {decoding = c.decoding}})
		testing.expect_value(t, slot.decode, c.decode)
	}
}
