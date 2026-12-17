package surf

import "core:io"
import "shared:async"

UPLOAD_BUFFER_SIZE :: 32 * 1024

Upload_Source :: struct {
	stream:         io.Stream,
	content_length: i64,
}


upload_validate :: proc(request: Request, source: Upload_Source) -> HTTP_Error {
	if source.content_length < 0 ||
	   (source.content_length > 0 && source.stream.procedure == nil) ||
	   len(request.body) != 0 {
		return http_failure(async.HTTP_Error.Invalid_Config, .Configuration, .Not_Sent)
	}

	if source.content_length > 0 &&
	   !async.http_request_body_allowed(request.method) {
		return http_failure(async.HTTP_Error.Invalid_Method, .Configuration, .Not_Sent)
	}

	return {}
}
