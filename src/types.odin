package surf

// The request, header, method and response are async's shared HTTP types, and
// roots, certificates, pools and owned bytes are async's own: a value built
// for surf is the one async, Saba and auth build.

import "core:io"
import "shared:async"

Method :: async.HTTP_Method
Header :: async.HTTP_Header
// Strings and body are borrowed for the duration of the call that takes the
// request.
Request :: async.HTTP_Request

// The failures surf itself decides, above what async reports.
Request_Error :: enum {
	None,
	Redirect_Limit,
	Invalid_Redirect,
	Unsafe_Redirect,
	// A decoded body was asked for in a coding async does not decode.
	Unsupported_Content_Encoding,
}

// Why a request failed. An io.Error is the upload source's.
Error :: union #shared_nil {
	Request_Error,
	async.Error,
	io.Error,
}

// Readies a pool for Clients to share through Config.http3_pool. It sets the
// two limits surf applies itself: the body size and the body's idle time.
//
// Close it with async.h3_pool_destroy once no Client uses it. While a runtime
// that used it still runs, that returns .Task_Busy with nothing closed: try
// again until it returns nil, and only then free the pool.
http3_pool_init :: proc(
	pool: ^async.H3_Pool,
	config := async.H3_Pool_Config{},
	allocator := context.allocator,
) -> async.Error {
	settings := config
	settings.max_response_body_bytes = async.HTTP_MAX_BODY_SIZE
	// The exchange deadline bounds a quiet body. Zero would add 30s.
	settings.body_idle_timeout = async.CLIENT_BODY_IDLE_OFF
	if settings.allocator.procedure == nil {
		settings.allocator = allocator
	}

	return async.h3_pool_init(pool, settings)
}
