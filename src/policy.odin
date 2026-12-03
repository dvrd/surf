package surf

import "core:net"
import "shared:async"

// Nil policy allows the dial. An empty set or a false result refuses every
// address before connect. The slice is the exact set the dial will walk.
address_policy_check :: proc(
	config: Config,
	host: string,
	addresses: []net.Endpoint,
) -> HTTP_Error {
	if config.address_policy == nil {
		return {}
	}
	if len(addresses) == 0 || !config.address_policy(host, addresses, config.address_policy_data) {
		return {kind = .Address_Rejected, phase = .Connect, write_effect = .Not_Sent}
	}
	return {}
}

// async.address_public_only: one refused address refuses the whole set, and
// so does an empty set.
address_policy_public_only :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
	return async.address_public_only(host, addresses, user)
}
