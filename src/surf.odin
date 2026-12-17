package surf

import "core:mem"
import "core:net"
import "core:strings"
import "core:time"
import "shared:async"

HTTP_Error :: struct {
	cause:        Error,
	phase:        HTTP_Phase,
	write_effect: HTTP_Write_Effect,
	status:       async.HTTP_Status,
	peer_code:    u64,
}

Address_Policy :: async.Address_Policy

TLS_Config :: struct {
	roots:         ^async.Cert_Pool,
	certificates:  []^async.Certificate,
	session_cache: ^async.Session_Cache,
}

Config :: struct {
	tls:                 TLS_Config,
	max_body_size:       int,
	max_redirects:       int,
	timeout:             time.Duration,
	allow_http:          bool,
	setup_timeout:       time.Duration,
	body_idle_timeout:   time.Duration,
	max_connection_duration: time.Duration,
	resolver:            net.Resolver_Options,
	address_policy:      Address_Policy,
	address_policy_data: rawptr,
	scope:               async.Budget_Scope,
	allocator_scope:     async.Budget_Scope,
	http3:               bool,
	http3_qpack:         async.H3_Qpack_Config,
	http3_ecn:           bool,
	alt_svc:             ^Alt_Svc_Cache,
	http3_pool:          ^async.H3_Pool,
}

Response :: struct {
	using http:       async.HTTP_Response,
	trailer_storage:  []u8,
	allocator:        mem.Allocator,
	header_storage:   []u8,
	body_storage:     [dynamic]u8,
	_allocator_scope: async.Budget_Scope,
}

response_destroy :: proc(response: ^Response) {
	if response == nil {
		return
	}

	old := response^
	response^ = {}

	if old.allocator.procedure != nil {
		delete(old.trailers, old.allocator)
		delete(old.trailer_storage, old.allocator)
		delete(old.headers, old.allocator)
		delete(old.header_storage, old.allocator)
		delete(old.body_storage)
	}

	async.budget_release_scope(&old._allocator_scope)
}

response_header :: proc(response: ^Response, name: string) -> (string, bool) {
	if response == nil {
		return "", false
	}

	for h in response.headers {
		if strings.equal_fold(h.name, name) {
			return h.value, true
		}
	}

	return "", false
}

response_trailer :: proc(response: ^Response, name: string) -> (string, bool) {
	if response == nil {
		return "", false
	}

	for h in response.trailers {
		if strings.equal_fold(h.name, name) {
			return h.value, true
		}
	}

	return "", false
}

config_validate :: proc(c: Config) -> HTTP_Error {
	if c.max_body_size < 0 ||
	   c.max_body_size > async.HTTP_MAX_BODY_SIZE ||
	   c.max_redirects < 0 ||
	   c.max_redirects > async.HTTP_MAX_REDIRECTS ||
	   c.timeout < 0 ||
	   c.setup_timeout < 0 ||
	   c.body_idle_timeout < 0 ||
	   c.max_connection_duration < 0 ||
	   c.http3_qpack.blocked_streams < 0 ||
	   len(c.resolver.name_servers) > DNS_MAX_NAME_SERVERS {
		return http_failure(async.HTTP_Error.Invalid_Config, .Configuration, .Not_Sent)
	}

	return {}
}

effective_timeout :: proc(c: Config) -> time.Duration {
	if c.timeout == 0 {
		return 30 * time.Second
	}

	return c.timeout
}

effective_body_limit :: proc(c: Config) -> int {
	if c.max_body_size == 0 {
		return async.HTTP_DEFAULT_MAX_BODY_SIZE
	}

	return c.max_body_size
}

http_protocol_error :: proc(error: async.HTTP_Error) -> HTTP_Error {
	if error == .None {
		return {}
	}

	return http_failure(error, .Protocol)
}

response_take_body :: proc(response: ^Response) -> (async.Owned_Chunk, async.Owned_Chunk_Error) {
	if response == nil ||
	   len(response.body) != len(response.body_storage) ||
	   raw_data(response.body) != raw_data(response.body_storage) {
		return {}, async.Owned_Error.Invalid_Input
	}

	owned, error := async.owned_take_dynamic(&response.body_storage)
	if error != nil {
		return {}, error
	}

	response.body = nil

	return owned, nil
}

header_reserved :: proc(name: string) -> bool {
	reserved := [?]string {
		"host",
		"connection",
		"content-length",
		"transfer-encoding",
		"accept-encoding",
		"expect",
		"upgrade",
		"trailer",
		"te",
	}

	for r in reserved {
		if strings.equal_fold(name, r) {
			return true
		}
	}

	return false
}

HTTP_Phase :: enum {
	Unknown,
	Configuration,
	DNS,
	Connect,
	TLS,
	Write,
	Read,
	Protocol,
	Body_Limit,
	Deadline,
	Cancellation,
	Admission,
	Decode,
}

HTTP_Write_Effect :: enum {
	Unknown,
	Not_Sent,
	Response_Received,
}
