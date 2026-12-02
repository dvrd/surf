package surf

import "core:mem"
import "core:net"
import "core:testing"
import "shared:async"

@(test)
method_and_header_conversion_round_trips :: proc(t: ^testing.T) {
	for method in Method {
		testing.expect_value(t, method_from_async(method_async(method)), method)
	}

	headers := []Header {
		{name = "Accept", value = "text/plain"},
	}
	again := headers_from_async(headers_async(headers))
	testing.expect_value(t, again[0].name, "Accept")
	testing.expect_value(t, again[0].value, "text/plain")

	request := request_async({
		method = .PUT,
		url = "https://example.com/a",
		headers = headers,
		body = {1, 2},
	})
	testing.expect_value(t, request.method, .PUT)
	testing.expect_value(t, request.url, "https://example.com/a")
	testing.expect_value(t, len(request.body), 2)

	qpack := http3_qpack({table_capacity = 99, blocked_streams = 3})
	testing.expect_value(t, qpack.table_capacity, u32(99))
	testing.expect_value(t, qpack.blocked_streams, 3)
}

@(test)
http_error_kind_names_each_http_cause :: proc(t: ^testing.T) {
	for kind in async.HTTP_Error {
		mapped := http_error_kind(kind)
		if kind == .None {
			testing.expect_value(t, mapped, .None)
			continue
		}
		testing.expect(t, mapped != .None)
	}

	testing.expect_value(t, http_error_kind(.Unexpected_EOF), .Unexpected_EOF)
	testing.expect_value(t, http_error_kind(.No_Progress), .No_Progress)
	testing.expect_value(t, http_error_kind(.Destination_Undersized), .Destination_Undersized)
	testing.expect_value(t, http_error_kind(.Deadline_Failed), .Deadline_Failed)
	testing.expect_value(t, http_error_kind(.Content_Decoding_Failed), .Content_Decoding_Failed)
}

@(test)
tls_failure_maps_the_engine_cause :: proc(t: ^testing.T) {
	for alert in async.TLS_Protocol_Error {
		got := tls_alert_failure(alert)
		switch alert {
		case .None:
			testing.expect_value(t, got, .None)
		case .Unknown_Ca:
			testing.expect_value(t, got, .Unknown_CA)
		case .Unknown_Psk_Identity:
			testing.expect_value(t, got, .Unknown_PSK_Identity)
		case .User_Canceled:
			testing.expect_value(t, got, .User_Canceled)
		case .General_Error:
			testing.expect_value(t, got, .General_Alert)
		case .Close_Notify, .Unexpected_Message, .Bad_Record_Mac, .Record_Overflow, .Handshake_Failure,
		     .Bad_Certificate, .Unsupported_Certificate, .Certificate_Revoked, .Certificate_Expired,
		     .Certificate_Unknown, .Illegal_Parameter, .Access_Denied, .Decode_Error, .Decrypt_Error,
		     .Protocol_Version, .Insufficient_Security, .Internal_Error, .Inappropriate_Fallback,
		     .Missing_Extension, .Unsupported_Extension, .Unrecognized_Name,
		     .Bad_Certificate_Status_Response, .Certificate_Required, .No_Application_Protocol:
			testing.expect(t, got != .None)
		}
	}

	for cause in async.TLS_General_Error {
		got := tls_general_failure(cause)
		switch cause {
		case .Nonblocking_Socket:
			testing.expect_value(t, got, .Nonblocking_Socket)
		case .Invalid_SNI_Hostname:
			testing.expect_value(t, got, .Invalid_Server_Name)
		case .Failed_Key_Share_Generation:
			testing.expect_value(t, got, .Key_Share_Failed)
		case .Unsupported_Client_Certificate_Requested:
			testing.expect_value(t, got, .Client_Certificate_Unsupported)
		case .Invalid_State, .Destination_Undersized:
			testing.expect_value(t, got, .Invalid_State)
		case .Invalid_Input, .Invalid_Config:
			testing.expect_value(t, got, .Invalid_Config)
		case .Invalid_Trust_Roots:
			testing.expect_value(t, got, .Invalid_Trust_Roots)
		case .Name_Resolution_Failed:
			testing.expect_value(t, got, .Name_Resolution_Failed)
		case .Cancelled:
			testing.expect_value(t, got, .Cancelled)
		case .Deadline_Unsupported:
			testing.expect_value(t, got, .Deadline_Unsupported)
		case .Limit_Exceeded:
			testing.expect_value(t, got, .Limit_Exceeded)
		case .Entropy_Unavailable:
			testing.expect_value(t, got, .Entropy_Unavailable)
		case .Clock_Unavailable:
			testing.expect_value(t, got, .Clock_Unavailable)
		case .Early_Data_Rejected:
			testing.expect_value(t, got, .Early_Data_Rejected)
		case .Address_Refused:
			testing.expect_value(t, got, .Address_Refused)
		}
	}

	alert: async.Error = async.TLS_Protocol_Error.Unknown_Ca
	failure, carried := tls_failure(alert)
	testing.expect_value(t, failure, .Unknown_CA)
	testing.expect(t, carried == nil)

	timeout: async.Error = async.TLS_IO_Error.Handshake_Timeout
	failure, _ = tls_failure(timeout)
	testing.expect_value(t, failure, .Deadline_Unsupported)

	transport: async.Error = async.TLS_IO_Error.Invalid_Post_Handshake
	failure, _ = tls_failure(transport)
	testing.expect_value(t, failure, .Transport)

	credential: async.Error = async.Certificate_Error.Busy
	failure, _ = tls_failure(credential)
	testing.expect_value(t, failure, .Credential_Failed)

	dial: async.Error = net.Dial_Error.Refused
	failure, _ = tls_failure(dial)
	testing.expect_value(t, failure, .None)
}

@(test)
decode_and_budget_failure_keep_each_reason :: proc(t: ^testing.T) {
	for reason in async.Budget_Scope_Error {
		testing.expect_value(t, int(budget_failure(reason)), int(reason))
	}

	for reason in async.Coding_Decode_Error {
		testing.expect_value(t, int(decode_failure(reason)), int(reason))
	}
}

@(test)
trust_roots_and_credentials_map_loader_failures :: proc(t: ^testing.T) {
	testing.expect_value(t, trust_roots_outcome(true, nil), .None)
	testing.expect_value(t, trust_roots_outcome(false, nil), .Invalid_Roots)

	allocation: async.TLS_Error = mem.Allocator_Error.Out_Of_Memory
	testing.expect_value(t, trust_roots_outcome(false, allocation), .Allocation_Failed)

	for cause in async.TLS_General_Error {
		error: async.TLS_Error = cause
		got := trust_roots_outcome(true, error)
		switch cause {
		case .Invalid_State:
			testing.expect_value(t, got, .Invalid_State)
		case .Limit_Exceeded:
			testing.expect_value(t, got, .Limit_Exceeded)
		case .Nonblocking_Socket:
			// The zero general error is nil in the shared-nil TLS union.
			testing.expect_value(t, got, .None)
		case .Invalid_SNI_Hostname, .Failed_Key_Share_Generation,
		     .Unsupported_Client_Certificate_Requested, .Destination_Undersized, .Invalid_Input,
		     .Invalid_Config, .Invalid_Trust_Roots, .Name_Resolution_Failed, .Cancelled,
		     .Deadline_Unsupported, .Entropy_Unavailable, .Clock_Unavailable, .Early_Data_Rejected,
		     .Address_Refused:
			testing.expect_value(t, got, .Invalid_Roots)
		}
	}

	alert: async.TLS_Error = async.TLS_Protocol_Error.Unknown_Ca
	testing.expect_value(t, trust_roots_outcome(true, alert), .Invalid_Roots)
	testing.expect_value(t, credentials_error(nil), .None)
	testing.expect_value(t, credentials_error(allocation), .Allocation_Failed)
	testing.expect_value(t, credentials_error(alert), .Failed)

	for cause in async.TLS_General_Error {
		error: async.TLS_Error = cause
		got := credentials_error(error)
		switch cause {
		case .Invalid_Input:
			testing.expect_value(t, got, .Invalid_Input)
		case .Invalid_Config:
			testing.expect_value(t, got, .Invalid_Config)
		case .Limit_Exceeded:
			testing.expect_value(t, got, .Capacity)
		case .Nonblocking_Socket:
			testing.expect_value(t, got, .None)
		case .Invalid_SNI_Hostname, .Failed_Key_Share_Generation,
		     .Unsupported_Client_Certificate_Requested, .Invalid_State, .Destination_Undersized,
		     .Invalid_Trust_Roots, .Name_Resolution_Failed, .Cancelled, .Deadline_Unsupported,
		     .Entropy_Unavailable, .Clock_Unavailable, .Early_Data_Rejected, .Address_Refused:
			testing.expect_value(t, got, .Failed)
		}
	}

	for cause in async.Certificate_Error {
		error: async.TLS_Error = cause
		got := credentials_error(error)
		switch cause {
		case .None:
			testing.expect_value(t, got, .None)
		case .Invalid_Limits:
			testing.expect_value(t, got, .Invalid_Config)
		case .Invalid_Handle:
			testing.expect_value(t, got, .Invalid_Store)
		case .Invalid_Lease:
			testing.expect_value(t, got, .Invalid_Lease)
		case .Certificate_Closed:
			testing.expect_value(t, got, .Closed)
		case .No_Certificates:
			testing.expect_value(t, got, .Empty)
		case .Busy:
			testing.expect_value(t, got, .Busy)
		case .Too_Many_Generations, .Identity_Exhausted:
			testing.expect_value(t, got, .Capacity)
		case .Input_Limit, .Storage_Limit, .No_Certificate_PEM, .No_Key_PEM, .Key_PEM_Is_Certificate,
		     .Malformed_PEM, .Malformed_Key, .Unsupported_Key, .Key_Mismatch, .Key_Type_Mismatch:
			testing.expect_value(t, got, .Invalid_Input)
		case .Invalid_Index, .Output_Too_Small, .Output_Aliases_Owner, .Signing_Failed,
		     .Unsupported_Signing_Scheme:
			testing.expect_value(t, got, .Failed)
		}
	}
}

@(test)
error_extractors_keep_the_union_arm :: proc(t: ^testing.T) {
	dial: async.Error = net.Dial_Error.Refused
	testing.expect(t, error_network(dial) == net.Dial_Error.Refused)
	testing.expect(t, error_allocation(dial) == nil)
	testing.expect_value(t, error_platform(dial), i32(0))

	allocation: async.Error = mem.Allocator_Error.Out_Of_Memory
	testing.expect(t, error_network(allocation) == nil)
	testing.expect_value(t, error_allocation(allocation), .Out_Of_Memory)

	platform: async.Error = async.Platform_Error(9)
	testing.expect_value(t, error_platform(platform), i32(9))

	runtime_dial: async.Runtime_Error = net.Dial_Error.Network_Unreachable
	testing.expect(t, runtime_network(runtime_dial) == net.Dial_Error.Network_Unreachable)
	ran_out: async.Runtime_Error = mem.Allocator_Error.Out_Of_Memory
	testing.expect_value(t, runtime_allocation(ran_out), .Out_Of_Memory)
	platform_cause: async.Runtime_Error = async.Platform_Error(4)
	testing.expect_value(t, runtime_platform(platform_cause), i32(4))
	testing.expect(t, runtime_network(ran_out) == nil)
}

@(test)
body_chunk_copy_owns_a_bounded_copy :: proc(t: ^testing.T) {
	_, refused := body_chunk_copy([]u8{1, 2, 3}, 2)
	testing.expect_value(t, refused.kind, .Limit_Exceeded)

	chunk, error := body_chunk_copy([]u8{1, 2, 3}, 8)
	testing.expect_value(t, error.kind, .None)
	testing.expect(t, body_chunk_valid(&chunk))
	testing.expect_value(t, len(chunk.data), 3)
	testing.expect_value(t, chunk.data[2], u8(3))
	body_chunk_release(&chunk)
	testing.expect(t, !body_chunk_valid(&chunk))
	body_chunk_release(nil)
	testing.expect(t, !body_chunk_valid(nil))
}

@(test)
trust_roots_and_pools_refuse_a_nil_owner :: proc(t: ^testing.T) {
	testing.expect_value(t, trust_roots_load_file(nil, "missing.pem"), .Invalid_State)
	testing.expect_value(t, trust_roots_parse(nil, nil), .Invalid_State)
	testing.expect_value(t, trust_roots_load_system(nil), .Invalid_State)
	testing.expect_value(t, trust_roots_count(nil), 0)
	trust_roots_destroy(nil)

	roots: Trust_Roots
	testing.expect_value(t, trust_roots_parse(&roots, transmute([]u8)string("not a certificate")), .Invalid_Roots)
	testing.expect_value(t, trust_roots_count(&roots), 0)
	trust_roots_destroy(&roots)

	missing := trust_roots_load_file(&roots, "tests/support/credentials/does-not-exist.pem")
	testing.expect(t, missing == .Invalid_Roots || missing == .Invalid_State)
	trust_roots_destroy(&roots)

	credentials, error := client_credentials_from_pem(transmute([]u8)string("no"), transmute([]u8)string("no"))
	testing.expect(t, error != .None)
	testing.expect_value(t, client_credentials_destroy(&credentials), .None)
	testing.expect_value(t, client_credentials_destroy(nil), .None)

	testing.expect(t, !http3_pool_init(nil))
	testing.expect(t, !http3_pool_destroy(nil))

	pool: HTTP3_Pool
	testing.expect(t, http3_pool_init(&pool, 1))
	testing.expect(t, http3_pool_destroy(&pool))
}
