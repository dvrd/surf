package surf

import "core:io"
import "core:testing"
import "shared:async"

@(test)
upload_validate_requires_a_known_readable_body :: proc(t: ^testing.T) {
	post := Request {
		method = .POST,
		url    = "https://example.com/",
	}
	testing.expect(t, upload_validate(post, {content_length = 0}).cause == nil)

	negative := upload_validate(post, {content_length = -1})
	testing.expect(t, error_cause(negative) == async.HTTP_Error.Invalid_Config)
	testing.expect_value(t, negative.phase, .Configuration)
	testing.expect_value(t, negative.write_effect, .Not_Sent)

	missing := upload_validate(post, {content_length = 4})
	testing.expect(t, error_cause(missing) == async.HTTP_Error.Invalid_Config)

	with_body := post
	with_body.body = []u8{1}
	both := upload_validate(with_body, {content_length = 0})
	testing.expect(t, error_cause(both) == async.HTTP_Error.Invalid_Config)

	source := Upload_Source {
		stream         = {procedure = upload_stream_proc},
		content_length = 4,
	}
	testing.expect(t, upload_validate(post, source).cause == nil)

	get := Request {
		method = .GET,
		url    = post.url,
	}
	method := upload_validate(get, source)
	testing.expect(t, error_cause(method) == async.HTTP_Error.Invalid_Method)
	testing.expect_value(t, method.write_effect, .Not_Sent)

	head := get
	head.method = .HEAD
	testing.expect(t, error_cause(upload_validate(head, source)) == async.HTTP_Error.Invalid_Method)
}

upload_stream_proc :: proc(
	_: rawptr,
	_: io.Stream_Mode,
	_: []byte,
	_: i64,
	_: io.Seek_From,
) -> (
	i64,
	io.Error,
) {
	return 0, .EOF
}
