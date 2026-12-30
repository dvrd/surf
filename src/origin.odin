package surf

import "core:net"
import "core:strings"
import "core:time"
import "shared:async"

Origin :: struct {
	client:    async.Client,
	s:         ^Client_State,
	host_buf:  [256]u8,
	sni_buf:   [256]u8,
	host:      string,
	dial_host: string,
	port:      int,
	secure:    bool,
	decode:    bit_set[async.Coding],
	active:    int,
	idle_at:   async.Deadline,
	closing:   bool,
	done:      bool,
}

origin_get :: proc(
	s: ^Client_State,
	u: async.HTTP_URL,
	decode: bit_set[async.Coding],
) -> (
	origin: ^Origin,
	waiting: bool,
	error: HTTP_Error,
) {
	for o in s.origins {
		is_same_host := strings.equal_fold(o.host, u.host)
		is_same_port := o.port == u.port
		is_same_secure := o.secure == u.secure
		is_same_decode := o.decode == decode

		if !o.closing && is_same_secure && is_same_port && is_same_decode && is_same_host {
			origin = o
			return
		}
	}

	if len(s.origins) >= s.capacities.origins {
		for o in s.origins {
			if !o.closing && o.active == 0 {
				origin_close(s, o)

				break
			}
		}

		waiting = true
		return
	}

	if len(u.host) > len(Origin{}.host_buf) {
		error = http_failure(async.HTTP_Error.Invalid_URL, .Configuration, .Not_Sent)
		return
	}

	o, allocation := new(Origin, s.allocator)
	if allocation != nil {
		return nil, false, http_failure(allocation, .Admission, .Not_Sent)
	}

	o.s = s
	copy(o.host_buf[:], u.host)
	o.host = string(o.host_buf[:len(u.host)])
	o.port, o.secure, o.decode = u.port, u.secure, decode
	o.dial_host = o.host

	if address, found := client_hosts_address(s, o.host, o.port); found {
		literal, e := strings.clone(
			net.address_to_string(address, context.temp_allocator),
			s.allocator,
		)
		if e != nil {
			free(o, s.allocator)
			return nil, false, http_failure(e, .Admission, .Not_Sent)
		}
		o.dial_host = literal
	}

	if o.dial_host == o.host && host_needs_dns(o.host) && len(client_name_servers(s)) == 0 {
		free(o, s.allocator)
		return nil, false, http_failure(net.Resolve_Error.Unable_To_Resolve, .DNS, .Not_Sent)
	}

	if begun := async.client_begin(&o.client, &s.task, origin_config(s, o)); begun != nil {
		origin_free(s, o)
		return nil, false, http_failure(begun, .Configuration, .Not_Sent)
	}

	if _, e := append(&s.origins, o); e != nil {
		async.client_destroy(&o.client)
		origin_free(s, o)
		return nil, false, http_failure(e, .Admission, .Not_Sent)
	}

	return o, false, {}
}

origin_config :: proc(s: ^Client_State, o: ^Origin) -> async.Client_Config {
	limit := i64(async.HTTP_MAX_BODY_SIZE)
	servers := client_name_servers(s)

	setup := s.config.setup_timeout
	if setup == 0 {
		setup = effective_timeout(s.config)
	}

	body_idle := async.CLIENT_BODY_IDLE_OFF
	if s.config.body_idle_timeout > 0 {
		body_idle = s.config.body_idle_timeout
	}

	config := async.Client_Config {
		dial = {host = o.dial_host, port = o.port, nameservers = servers},
		dial_timeout = setup,
		protocols = {.HTTP1, .HTTP2},
		max_connections = s.capacities.connections_per_origin,
		max_queued = s.capacities.requests,
		body_idle_timeout = body_idle,
		max_connection_duration = s.config.max_connection_duration,
		http1 = {
			max_response_body_bytes = limit,
			decode = o.decode,
			max_drain_bytes = async.H1_DRAIN_OFF,
		},
		http2 = {max_response_body_bytes = limit, decode = o.decode},
		allocator = s.allocator,
	}

	if s.config.address_policy != nil {
		config.dial.address_policy = origin_policy
		config.dial.address_policy_user = o
	}

	if o.secure {
		cache := s.config.tls.session_cache
		config.dial.tls = async.Dial_TLS {
			server_name          = origin_sni(o),
			root_cas             = s.config.tls.roots,
			certificates         = s.config.tls.certificates,
			client_session_cache = cache,
			remember_tickets     = cache != nil,
		}

		if origin_h3(s, o) {
			if pool := client_h3_pool(s); pool != nil {
				config.protocols += {.HTTP3}
				config.h3_pool = pool
			}
		}
	}

	return config
}

client_name_servers :: proc(s: ^Client_State) -> []net.Endpoint {
	if !s.resolver_ready {
		return nil
	}

	servers, valid := net.resolver_snapshot_name_servers(&s.resolver)
	assert(valid)

	return servers
}

client_hosts_address :: proc(s: ^Client_State, host: string, port: int) -> (net.Address, bool) {
	if !s.resolver_ready || !host_needs_dns(host) {
		return nil, false
	}

	endpoints: [DNS_HOSTS_ENTRIES]net.Endpoint
	count, found, lookup := net.resolver_snapshot_lookup(&s.resolver, host, endpoints[:], port)

	if !found || lookup != nil || count == 0 {
		return nil, false
	}

	chosen := endpoints[0]

	for endpoint in endpoints[:count] {
		if _, v4 := endpoint.address.(net.IP4_Address); v4 {
			chosen = endpoint
			break
		}
	}

	return chosen.address, true
}

host_needs_dns :: proc(host: string) -> bool {
	if net.parse_address(host) != nil {
		return false
	}

	LOCALHOST :: "localhost"
	name := strings.trim_suffix(host, ".")
	n := len(name)

	if n < len(LOCALHOST) || !strings.equal_fold(name[n - len(LOCALHOST):], LOCALHOST) {
		return true
	}

	return n > len(LOCALHOST) && name[n - len(LOCALHOST) - 1] != '.'
}

origin_h3 :: proc(s: ^Client_State, o: ^Origin) -> bool {
	if o.decode != {} {
		return false
	}

	if s.config.http3 {
		return true
	}

	if s.config.alt_svc != nil {
		port, found := alt_svc_lookup(s.config.alt_svc, o.host, time.now(), o.port)
		return found && port == o.port
	}

	return false
}

client_h3_pool :: proc(s: ^Client_State) -> ^async.H3_Pool {
	if s.h3_pool != nil {
		return s.h3_pool
	}

	if s.config.http3_pool != nil {
		s.h3_pool = s.config.http3_pool
		return s.h3_pool
	}

	pool, allocation := new(async.H3_Pool, s.allocator)
	if allocation != nil {
		return nil
	}

	config := async.H3_Pool_Config {
		qpack     = s.config.http3_qpack,
		ecn       = s.config.http3_ecn,
		allocator = s.allocator,
	}

	if error := http3_pool_init(pool, config); error != nil {
		free(pool, s.allocator)
		return nil
	}

	s.h3_pool, s.own_h3 = pool, true

	return pool
}

origin_policy :: proc(host: string, addresses: []net.Endpoint, user: rawptr) -> bool {
	o := cast(^Origin)user
	config := o.s.config

	return(
		len(addresses) > 0 &&
		config.address_policy(o.host, addresses, config.address_policy_data) \
	)
}

origin_close :: proc(s: ^Client_State, o: ^Origin) {
	if o.closing {
		return
	}

	o.closing = true
	shut := async.client_shutdown(&o.client, async.deadline_after(s.runtime, CLIENT_CLOSE_TIMEOUT))
	assert(shut == nil)
}

origins_resume :: proc(s: ^Client_State, active: int) -> (yield: bool) {
	for i := 0; i < len(s.origins); {
		o := s.origins[i]

		if !o.closing && o.active == 0 {
			if s.closing ||
			   o.idle_at == {} ||
			   async.sleep_until_earlier(s.runtime, o.idle_at) == nil {
				origin_close(s, o)
			}
		}

		switch async.client_resume(&o.client) {
		case .Yield:
			yield = true
		case .Done:
			o.done = true
		case .Waiting:
		}

		if o.done {
			async.client_destroy(&o.client)
			origin_free(s, o)
			ordered_remove(&s.origins, i)
			yield = true
			continue
		}

		i += 1
	}

	return
}

origin_free :: proc(s: ^Client_State, o: ^Origin) {
	if o.dial_host != o.host {
		delete(o.dial_host, s.allocator)
	}

	free(o, s.allocator)
}

origin_sni :: proc(o: ^Origin) -> string {
	return sni_lower(o.sni_buf[:], o.host)
}

sni_lower :: proc(buffer: []u8, host: string) -> string {
	for i in 0 ..< len(host) {
		c := host[i]
		buffer[i] = c + 32 if c >= 'A' && c <= 'Z' else c
	}

	return string(buffer[:len(host)])
}
