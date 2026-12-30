package surf

import "core:net"
import "shared:async"

address_policy_check :: proc(
	config: Config,
	host: string,
	addresses: []net.Endpoint,
) -> HTTP_Error {
	if config.address_policy == nil {
		return {}
	}
	if len(addresses) == 0 || !config.address_policy(host, addresses, config.address_policy_data) {
		return http_failure(.Policy_Refused, .Connect, .Not_Sent)
	}
	return {}
}

address_policy_public_only :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
	return async.address_public_only(host, addresses, user)
}
