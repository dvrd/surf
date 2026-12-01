package surf

import "core:net"
import "core:testing"

@(test)
http_error_classify_fills_phase_from_the_kind :: proc(t: ^testing.T) {
	untouched := http_error_classify({}, .Read, .Not_Sent, 200)
	testing.expect_value(t, untouched.kind, .None)
	testing.expect_value(t, untouched.status, 0)

	kept := http_error_classify(
		{kind = .Dial_Failed, phase = .TLS},
		.Read,
		.Unknown,
		0,
	)
	testing.expect_value(t, kept.phase, .TLS)
	testing.expect_value(t, kept.write_effect, .Unknown)

	for sample in ([]struct {
			kind:  HTTP_Error_Kind,
			phase: HTTP_Phase,
		} {
			{.Invalid_Config, .Configuration},
			{.Invalid_URL, .Configuration},
			{.Insecure_URL, .Configuration},
			{.Invalid_Method, .Configuration},
			{.Reserved_Header, .Configuration},
			{.Body_Oversized, .Body_Limit},
			{.Deadline_Failed, .Deadline},
			{.TLS_Failed, .TLS},
			{.Address_Rejected, .Connect},
			{.Invalid_Status, .Protocol},
			{.Conflicting_Framing, .Protocol},
			{.Unsupported_Transfer_Encoding, .Protocol},
			{.Invalid_Content_Length, .Protocol},
			{.Invalid_Chunk, .Protocol},
			{.Invalid_Trailer, .Protocol},
			{.Header_Oversized, .Protocol},
			{.Header_Limit, .Protocol},
			{.Too_Many_Informational, .Protocol},
			{.Redirect_Limit, .Protocol},
			{.Invalid_Redirect, .Protocol},
			{.Unsafe_Redirect, .Protocol},
		}) {
		error := http_error_classify({kind = sample.kind}, .Read, .Not_Sent, 307)
		testing.expect_value(t, error.phase, sample.phase)
		testing.expect_value(t, error.write_effect, .Not_Sent)
		testing.expect_value(t, error.status, 307)
	}

	header := http_error_classify({kind = .Invalid_Header}, .Configuration, .Not_Sent)
	testing.expect_value(t, header.phase, .Configuration)
	header = http_error_classify({kind = .Invalid_Header}, .Read, .Not_Sent)
	testing.expect_value(t, header.phase, .Protocol)

	dial := http_error_classify(
		{kind = .Dial_Failed, network = net.Dial_Error.Refused},
		.Read,
		.Not_Sent,
	)
	testing.expect_value(t, dial.phase, .Connect)

	dns := http_error_classify(
		{kind = .Dial_Failed, network = net.Resolve_Error.Unable_To_Resolve},
		.Read,
		.Not_Sent,
	)
	testing.expect_value(t, dns.phase, .DNS)
}

@(test)
http_error_classify_lets_tls_and_transport_override_phase :: proc(t: ^testing.T) {
	configured := http_error_classify(
		{kind = .TLS_Failed, tls_error = .Invalid_Config},
		.Read,
		.Not_Sent,
	)
	testing.expect_value(t, configured.phase, .Configuration)

	state := http_error_classify(
		{kind = .TLS_Failed, tls_error = .Invalid_State},
		.Read,
		.Not_Sent,
	)
	testing.expect_value(t, state.phase, .Configuration)
	roots := http_error_classify(
		{kind = .TLS_Failed, tls_error = .Invalid_Trust_Roots},
		.Read,
		.Not_Sent,
	)
	testing.expect_value(t, roots.phase, .Configuration)

	cancelled := http_error_classify(
		{kind = .IO_Failed, tls_error = .Cancelled, phase = .Read},
		.Read,
		.Unknown,
	)
	testing.expect_value(t, cancelled.phase, .Cancellation)

	alert := http_error_classify(
		{kind = .IO_Failed, tls_error = .Unknown_CA, phase = .Read},
		.Read,
		.Response_Received,
	)
	testing.expect_value(t, alert.phase, .TLS)

	left := http_error_classify(
		{kind = .IO_Failed, tls_error = .Close_Notify, phase = .Read},
		.Write,
		.Unknown,
	)
	testing.expect_value(t, left.phase, .Read)

	timed := http_error_classify(
		{kind = .IO_Failed, phase = .Read, transport = net.TCP_Recv_Error.Timeout},
		.Read,
		.Unknown,
	)
	testing.expect_value(t, timed.phase, .Deadline)

	stopped := http_error_classify(
		{kind = .IO_Failed, phase = .Write, transport = net.Connection_Error.Cancelled},
		.Write,
		.Unknown,
	)
	testing.expect_value(t, stopped.phase, .Cancellation)
}

@(test)
http_network_phase_names_each_carried_cause :: proc(t: ^testing.T) {
	testing.expect_value(t, http_network_phase(nil), .Unknown)
	testing.expect_value(t, http_network_phase(net.Resolve_Error.Unable_To_Resolve), .DNS)
	testing.expect_value(t, http_network_phase(net.DNS_Error.Timeout), .Deadline)
	testing.expect_value(t, http_network_phase(net.DNS_Error.Server_Error), .DNS)
	testing.expect_value(t, http_network_phase(net.Dial_Error.Timeout), .Deadline)
	testing.expect_value(t, http_network_phase(net.Dial_Error.Refused), .Connect)
	testing.expect_value(t, http_network_phase(net.TCP_Recv_Error.Timeout), .Deadline)
	testing.expect_value(t, http_network_phase(net.TCP_Recv_Error.Connection_Closed), .Read)
	testing.expect_value(t, http_network_phase(net.TCP_Send_Error.Timeout), .Deadline)
	testing.expect_value(t, http_network_phase(net.TCP_Send_Error.Connection_Closed), .Write)
	testing.expect_value(t, http_network_phase(net.Connection_Error.Cancelled), .Cancellation)
	testing.expect_value(t, http_network_phase(net.Connection_Error.Peer_Closed), .Unknown)
	testing.expect_value(t, http_network_phase(net.Create_Socket_Error.Invalid_Argument), .Connect)
	testing.expect_value(t, http_network_phase(net.Parse_Endpoint_Error.Bad_Port), .Configuration)
	testing.expect_value(t, http_network_phase(net.Listen_Error.Address_In_Use), .Unknown)
}
