package surf

import "core:testing"
import "core:time"
import "shared:async"

@(test)
http3_pool_init_sets_the_limits_surf_applies_itself :: proc(t: ^testing.T) {
	testing.expect(t, http3_pool_init(nil) == async.General_Error.Invalid_Config)

	pool: async.H3_Pool
	testing.expect(t, http3_pool_init(&pool, {max_lanes = 1, body_idle_timeout = time.Second}) == nil)
	testing.expect_value(t, pool._config.max_lanes, 1)
	testing.expect_value(t, pool._config.max_response_body_bytes, i64(async.HTTP_MAX_BODY_SIZE))
	testing.expect_value(t, pool._config.body_idle_timeout, async.CLIENT_BODY_IDLE_OFF)
	testing.expect(t, async.h3_pool_destroy(&pool) == nil)
}
