package surf

import "core:crypto/x509"
import "core:io"
import "core:mem"
import "core:net"
import "shared:async"

http_failure :: proc(
	cause: async.Error,
	phase: HTTP_Phase = .Unknown,
	write_effect: HTTP_Write_Effect = .Unknown,
) -> HTTP_Error {
	assert(cause != nil)

	return {cause = cause, phase = phase, write_effect = write_effect}
}

// The cause async reported: nil when the request succeeded, or failed for one
// of surf's own reasons or the upload source's.
error_cause :: proc(error: HTTP_Error) -> async.Error {
	cause, _ := error.cause.(async.Error)

	return cause
}

// Classify only facts available from existing typed diagnostics. A received
// response is not proof of business success, transaction commit, or replay safety.
http_error_classify :: proc(
	error: HTTP_Error,
	fallback: HTTP_Phase,
	effect: HTTP_Write_Effect,
	status: async.HTTP_Status = .None,
) -> HTTP_Error {
	result := error
	if result.cause == nil {
		return result
	}

	known := error_phase(result.cause)

	if result.phase == .Unknown {
		result.phase = known if known != .Unknown else fallback

		if fallback == .Configuration && error_cause(result) == async.HTTP_Error.Invalid_Header {
			result.phase = .Configuration
		}
	} else if known == .Deadline || known == .Cancellation || known == .TLS {
		// These say more than the step the request was in.
		result.phase = known
	} else if result.phase == .TLS && known == .Configuration {
		result.phase = .Configuration
	}

	result.write_effect = effect
	if result.status == .None {
		result.status = status
	}

	return result
}

// The phase a cause names by itself. Unknown when only the step the request
// was in can tell.
error_phase :: proc(error: Error) -> HTTP_Phase {
	cause: async.Error

	switch reason in error {
	case Request_Error:
		return .Protocol
	case async.Error:
		cause = reason
	case io.Error:
		return .Write
	}

	#partial switch reason in cause {
	case async.General_Error:
		#partial switch reason {
		case .Deadline_Exceeded:
			return .Deadline
		case .Host_Cancelled:
			return .Cancellation
		case .Policy_Refused:
			return .Connect
		case .Invalid_Config:
			return .Configuration
		}
	case async.HTTP_Error:
		return http_phase(reason)
	case async.Coding_Decode_Error:
		return .Decode
	case net.Resolve_Error:
		return .DNS
	case net.Create_Socket_Error:
		return .Connect
	case net.Dial_Error:
		return .Deadline if reason == .Timeout else .Connect
	case net.TCP_Recv_Error:
		return .Deadline if reason == .Timeout else .Read
	case net.TCP_Send_Error:
		return .Deadline if reason == .Timeout else .Write
	case net.Connection_Error:
		if reason == .Cancelled {
			return .Cancellation
		}
	case async.TLS_General_Error:
		#partial switch reason {
		case .Cancelled:
			return .Cancellation
		case .Invalid_Config, .Invalid_Input, .Invalid_State, .Invalid_Trust_Roots:
			return .Configuration
		}
	}

	return .TLS if error_is_tls(cause) else .Unknown
}

http_phase :: proc(error: async.HTTP_Error) -> HTTP_Phase {
	#partial switch error {
	case .Invalid_Config, .Invalid_URL, .Insecure_URL, .Invalid_Method, .Reserved_Header:
		return .Configuration
	case .Body_Oversized:
		return .Body_Limit
	case .Deadline_Failed:
		return .Deadline
	case .Content_Decoding_Failed:
		return .Decode
	case .Invalid_Header,
	     .Invalid_Status,
	     .Conflicting_Framing,
	     .Unsupported_Transfer_Encoding,
	     .Invalid_Content_Length,
	     .Invalid_Chunk,
	     .Invalid_Trailer,
	     .Header_Oversized,
	     .Header_Limit,
	     .Too_Many_Informational:
		return .Protocol
	}

	return .Unknown
}

// TLS itself failed: not the socket under it, and not the peer closing it.
error_is_tls :: proc(error: async.Error) -> bool {
	#partial switch cause in error {
	case async.TLS_Protocol_Error:
		return cause != .Close_Notify
	case async.TLS_IO_Error:
		return cause == .Handshake_Timeout
	case async.TLS_General_Error,
	     async.TLS_Client_Error,
	     async.TLS_Hello_Error,
	     async.TLS_Record_Error,
	     async.TLS_Handshake_Error,
	     async.TLS_Authentication_Error,
	     async.TLS_Cert_Pool_Error,
	     async.TLS_Server_Handshake_Error,
	     async.Certificate_Error,
	     x509.Error:
		return true
	}

	return false
}

error_is_allocation :: proc(error: async.Error) -> bool {
	_, is_allocation := error.(mem.Allocator_Error)

	return is_allocation
}

owned_cause :: proc(error: async.Owned_Chunk_Error) -> async.Error {
	switch cause in error {
	case async.Owned_Error:
		switch cause {
		case .None:
			return nil
		case .Invalid_Input:
			return async.General_Error.Invalid_Config
		case .Limit_Exceeded:
			return .Capacity
		}
	case mem.Allocator_Error:
		return cause
	}

	return nil
}
