package surf

import "core:testing"
import "shared:async"

@(test)
response_head_copy_owns_the_fields :: proc(t: ^testing.T) {
	headers := []async.HTTP_Header {
		{name = "Content-Type", value = "text/plain"},
		{name = "X-Trace", value = "abc"},
	}
	response: Response
	error := response_head_copy(&response, 201, headers, context.allocator)
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, response.status, .Created)
	testing.expect_value(t, len(response.headers), 2)
	testing.expect_value(t, response.headers[0].value, "text/plain")
	headers[0].value = "changed"
	testing.expect_value(t, response.headers[0].value, "text/plain")

	trailers := []async.HTTP_Header {
		{name = "X-Done", value = "yes"},
	}
	testing.expect_value(t, response_trailers_copy(&response, {}).kind, .None)
	testing.expect_value(t, response_trailers_copy(&response, trailers).kind, .None)
	testing.expect_value(t, response.trailers[0].name, "X-Done")

	response_destroy(&response)
	testing.expect_value(t, len(response.headers), 0)
	testing.expect_value(t, len(response.trailers), 0)
}

@(test)
response_clone_copies_status_headers_trailers_and_body :: proc(t: ^testing.T) {
	source := Response {
		status = .OK,
		headers = {{name = "Content-Type", value = "text/plain"}},
		trailers = {{name = "X-Done", value = "yes"}},
		body = {1, 2, 3, 4},
	}
	cloned, error := response_clone(&source, context.allocator)
	testing.expect_value(t, error.kind, .None)
	testing.expect_value(t, cloned.status, .OK)
	testing.expect_value(t, cloned.headers[0].value, "text/plain")
	testing.expect_value(t, cloned.trailers[0].value, "yes")
	testing.expect_value(t, len(cloned.body), 4)
	source.body[0] = 9
	source.headers[0].value = "other"
	testing.expect_value(t, cloned.body[0], u8(1))
	testing.expect_value(t, cloned.headers[0].value, "text/plain")

	response_destroy(&cloned)
}
