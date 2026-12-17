package surf

import "core:io"
import "shared:async"

Method :: async.HTTP_Method
Header :: async.HTTP_Header
Request :: async.HTTP_Request

Request_Error :: enum {
	None,
	Redirect_Limit,
	Invalid_Redirect,
	Unsafe_Redirect,
	Unsupported_Content_Encoding,
}

Error :: union #shared_nil {
	Request_Error,
	async.Error,
	io.Error,
}

http3_pool_init :: proc(
	pool: ^async.H3_Pool,
	config := async.H3_Pool_Config{},
	allocator := context.allocator,
) -> async.Error {
	settings := config
	settings.max_response_body_bytes = async.HTTP_MAX_BODY_SIZE
	settings.body_idle_timeout = async.CLIENT_BODY_IDLE_OFF
	if settings.allocator.procedure == nil {
		settings.allocator = allocator
	}

	return async.h3_pool_init(pool, settings)
}
