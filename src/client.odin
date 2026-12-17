package surf

import "core:mem"
import "core:net"
import "core:sync"
import "core:time"
import "shared:async"

CLIENT_DEFAULT_REQUESTS :: 32
CLIENT_DEFAULT_ORIGINS :: 16
CLIENT_DEFAULT_CONNECTIONS :: async.CLIENT_DEFAULT_CONNECTIONS
CLIENT_DEFAULT_UPLOAD_CHUNKS :: 4
CLIENT_DEFAULT_RESPONSE_CHUNKS :: 8
CLIENT_DEFAULT_WEBSOCKETS :: 8
CLIENT_DEFAULT_IDLE_TIMEOUT :: 30 * time.Second
CLIENT_MAX_REQUESTS :: 4096
CLIENT_MAX_ORIGINS :: 1024
CLIENT_MAX_CONNECTIONS :: 256
CLIENT_MAX_CHUNKS :: 64
CLIENT_MAX_WEBSOCKETS :: 256
DNS_MAX_NAME_SERVERS :: 8
DNS_HOSTS_ENTRIES :: 8

CLIENT_CLOSE_TIMEOUT :: 2 * time.Second
CLIENT_READ_BYTES :: 16 << 10
CLIENT_READ_IN_PLACE :: 4 << 10
CLIENT_BODY_STEP_LIMIT :: 64

#assert(CLIENT_DEFAULT_REQUESTS > 0 && CLIENT_DEFAULT_REQUESTS <= CLIENT_MAX_REQUESTS)
#assert(CLIENT_DEFAULT_ORIGINS > 0 && CLIENT_DEFAULT_ORIGINS <= CLIENT_MAX_ORIGINS)
#assert(CLIENT_DEFAULT_CONNECTIONS > 0 && CLIENT_DEFAULT_CONNECTIONS <= CLIENT_MAX_CONNECTIONS)
#assert(CLIENT_DEFAULT_UPLOAD_CHUNKS > 0 && CLIENT_DEFAULT_UPLOAD_CHUNKS <= CLIENT_MAX_CHUNKS)
#assert(CLIENT_DEFAULT_RESPONSE_CHUNKS > 0 && CLIENT_DEFAULT_RESPONSE_CHUNKS <= CLIENT_MAX_CHUNKS)
#assert(CLIENT_DEFAULT_WEBSOCKETS >= 0 && CLIENT_DEFAULT_WEBSOCKETS <= CLIENT_MAX_WEBSOCKETS)
#assert(CLIENT_MAX_REQUESTS <= 1 << 32 - 1)
#assert(CLIENT_BODY_STEP_LIMIT > 0)

Request_Handle :: struct {
	owner_id:   u64,
	slot:       u32,
	generation: u64,
}

Capacities :: struct {
	requests:               int,
	origins:                int,
	connections_per_origin: int,
	upload_chunks:          int,
	response_chunks:        int,
	websockets:             int,
}

DEFAULT_CAPACITIES :: Capacities {
	requests               = CLIENT_DEFAULT_REQUESTS,
	origins                = CLIENT_DEFAULT_ORIGINS,
	connections_per_origin = CLIENT_DEFAULT_CONNECTIONS,
	upload_chunks          = CLIENT_DEFAULT_UPLOAD_CHUNKS,
	response_chunks        = CLIENT_DEFAULT_RESPONSE_CHUNKS,
	websockets             = CLIENT_DEFAULT_WEBSOCKETS,
}

Client_Config :: struct {
	http:         Config,
	capacities:   Maybe(Capacities),
	idle_timeout: time.Duration,
	notify:       async.Signal,
}

Client_Error_Kind :: enum {
	None,
	Invalid_Config,
	Invalid_State,
	Capacity,
	Closed,
	Invalid_Handle,
	Pending,
	Allocation_Failed,
	Would_Deadlock,
	Request_Error,
	Error,
}

Client_Error :: struct {
	kind:  Client_Error_Kind,
	http:  HTTP_Error,
	cause: async.Error,
}

Request_Stage :: enum {
	Queued,
	Connecting,
	Writing,
	Reading,
	Redirecting,
	Completed,
}

Completion :: struct {
	request: Request_Handle,
	error:   HTTP_Error,
}

Client :: struct {
	_self:  ^Client,
	_state: ^Client_State,
}

Client_State :: struct {
	mu:             sync.Mutex,
	id:             u64,
	config:         Config,
	capacities:     Capacities,
	idle_timeout:   time.Duration,
	runtime:        ^async.Runtime,
	own_runtime:    bool,
	task:           async.Task,
	wake:           async.Signal,
	notify:         async.Signal,
	allocator:      mem.Allocator,
	response_alloc: mem.Allocator,
	slots:          []Slot,
	pending:        [dynamic]u32,
	completions:    [dynamic]u32,
	websockets:     []WebSocket_Slot,
	ws_done:        ^WebSocket_Op,
	ws_done_tail:   ^WebSocket_Op,
	origins:        [dynamic]^Origin,
	resolver:       net.Resolver_Snapshot,
	resolver_ready: bool,
	h3_pool:        ^async.H3_Pool,
	own_h3:         bool,
	read_buffer:    [CLIENT_READ_BYTES]u8,
	step_yield:     bool,
	once:           bool,
	closing:        bool,
	cancelled:      bool,
	finished:       bool,
	finished_sema:  sync.Sema,
	notify_pending: bool,
}

client_id_next: u64

client_init :: proc(
	c: ^Client,
	runtime: ^async.Runtime,
	config: Client_Config,
	allocator := context.allocator,
) -> Client_Error {
	if c == nil || c._self != nil || runtime == nil || allocator.procedure == nil {
		return {kind = .Invalid_Config}
	}

	if error := config_validate(config.http); error.cause != nil {
		return {kind = .Invalid_Config, http = error}
	}

	caps := config.capacities.? or_else DEFAULT_CAPACITIES
	if caps.websockets == 0 {
		caps.websockets = CLIENT_DEFAULT_WEBSOCKETS
	}

	if caps.requests <= 0 ||
	   caps.requests > CLIENT_MAX_REQUESTS ||
	   caps.origins <= 0 ||
	   caps.origins > CLIENT_MAX_ORIGINS ||
	   caps.connections_per_origin <= 0 ||
	   caps.connections_per_origin > CLIENT_MAX_CONNECTIONS ||
	   caps.upload_chunks <= 0 ||
	   caps.upload_chunks > CLIENT_MAX_CHUNKS ||
	   caps.response_chunks <= 0 ||
	   caps.response_chunks > CLIENT_MAX_CHUNKS ||
	   caps.websockets < 0 ||
	   caps.websockets > CLIENT_MAX_WEBSOCKETS ||
	   config.idle_timeout < 0 {
		return {kind = .Invalid_Config}
	}

	s, allocation := new(Client_State, allocator)
	if allocation != nil {
		return {kind = .Allocation_Failed}
	}

	s.id = sync.atomic_add(&client_id_next, 1) + 1
	s.config = config.http
	s.capacities = caps
	s.idle_timeout =
		config.idle_timeout if config.idle_timeout > 0 else CLIENT_DEFAULT_IDLE_TIMEOUT
	s.runtime = runtime
	s.allocator = allocator
	s.response_alloc = allocator
	s.pending.allocator = allocator
	s.completions.allocator = allocator
	s.origins.allocator = allocator

	if error := client_state_alloc(s); error.kind != .None {
		client_state_free(s)
		return error
	}

	if error := client_resolver_prepare(s); error.kind != .None {
		client_state_free(s)
		return error
	}

	if config.notify != {} {
		retained, retain_error := async.signal_retain(config.notify)
		if retain_error != nil {
			client_state_free(s)
			return {kind = .Invalid_Config}
		}
		s.notify = retained
	}

	s.task = {
		data      = s,
		resume    = client_task_resume,
		on_cancel = client_task_cancel,
		on_done   = client_task_done,
	}

	wake, create_error := async.signal_create(runtime, &s.task)
	if create_error != nil {
		client_state_free(s)
		return {kind = .Allocation_Failed}
	}

	s.wake = wake
	c._self, c._state = c, s

	if error := async.spawn(runtime, &s.task); error != nil {
		c._self, c._state = nil, nil
		client_state_free(s)
		return client_runtime_error(error)
	}

	return {}
}

client_start :: proc(
	c: ^Client,
	config: Client_Config,
	allocator := context.allocator,
) -> Client_Error {
	if c == nil || c._self != nil {
		return {kind = .Invalid_Config}
	}

	r, allocation := new(async.Runtime, allocator)
	if allocation != nil {
		return {kind = .Allocation_Failed}
	}

	if error := async.init(r, {workers = 1, task_capacity = 64, io_capacity = 1024});
	   error != nil {
		free(r, allocator)
		return client_runtime_error(error)
	}

	if error := client_init(c, r, config, allocator); error.kind != .None {
		if freed := client_runtime_free(r, allocator); freed != nil {
			return client_runtime_error(freed)
		}

		return error
	}

	c._state.own_runtime = true

	if error := async.start(r); error != nil {
		s := c._state
		c._self, c._state = nil, nil

		if freed := client_runtime_free(r, allocator); freed != nil {
			return client_runtime_error(freed)
		}

		client_state_free(s)

		return client_runtime_error(error)
	}

	return {}
}

client_close :: proc(c: ^Client) -> Client_Error {
	s, error := client_state(c)
	if error.kind != .None {
		return error
	}

	sync.lock(&s.mu)
	s.closing = true
	sync.unlock(&s.mu)
	async.signal_wake(s.wake)

	return {}
}

client_quiescent :: proc(c: ^Client) -> bool {
	s, error := client_state(c)
	if error.kind != .None {
		return false
	}

	return sync.atomic_load_explicit(&s.finished, .Acquire)
}

client_destroy :: proc(c: ^Client) -> Client_Error {
	s, error := client_state(c)
	if error.kind != .None {
		return error
	}

	if s.own_runtime {
		if async.is_current_task(&s.task) {
			return {kind = .Would_Deadlock}
		}

		closed := client_close(c)
		assert(closed.kind == .None)
		sync.sema_wait(&s.finished_sema)
		r := s.runtime
		allocator := s.allocator
		async.shutdown(r)
		joined := async.join(r)

		if freed := client_runtime_free(r, allocator); freed != nil {
			sync.sema_post(&s.finished_sema)
			return client_runtime_error(freed)
		}

		c._self, c._state = nil, nil
		client_state_free(s)

		if joined != nil {
			return client_runtime_error(joined)
		}

		return {}
	}

	if !sync.atomic_load_explicit(&s.finished, .Acquire) {
		return {kind = .Pending}
	}

	c._self, c._state = nil, nil
	client_state_free(s)

	return {}
}

client_state :: proc(c: ^Client) -> (^Client_State, Client_Error) {
	if c == nil || c._self != c || c._state == nil {
		return nil, {kind = .Invalid_State}
	}

	return c._state, {}
}

client_state_alloc :: proc(s: ^Client_State) -> Client_Error {
	slots, error := make([]Slot, s.capacities.requests, s.allocator)
	if error != nil {
		return {kind = .Allocation_Failed}
	}
	s.slots = slots

	websockets, ws_error := make([]WebSocket_Slot, s.capacities.websockets, s.allocator)
	if ws_error != nil {
		return {kind = .Allocation_Failed}
	}
	s.websockets = websockets

	if e := reserve(&s.pending, s.capacities.requests); e != nil {
		return {kind = .Allocation_Failed}
	}

	if e := reserve(&s.completions, s.capacities.requests); e != nil {
		return {kind = .Allocation_Failed}
	}

	if e := reserve(&s.origins, s.capacities.origins); e != nil {
		return {kind = .Allocation_Failed}
	}

	return {}
}

client_resolver_prepare :: proc(s: ^Client_State) -> Client_Error {
	error := net.resolver_snapshot_prepare(
		&s.resolver,
		{
			name_servers = s.config.resolver.name_servers,
			limits = net.DEFAULT_RESOLVER_SNAPSHOT_LIMITS,
		},
		s.allocator,
	)
	if error != nil {
		return {}
	}

	s.resolver_ready = true

	return {}
}

client_runtime_free :: proc(r: ^async.Runtime, allocator: mem.Allocator) -> async.Runtime_Error {
	if error := async.destroy(r); error != nil {
		return error
	}

	free(r, allocator)

	return {}
}

client_pool_close :: proc(s: ^Client_State) -> bool {
	if !s.own_h3 {
		return true
	}

	if error := async.h3_pool_destroy(s.h3_pool); error != nil {
		assert(error == .Task_Busy)
		return false
	}

	free(s.h3_pool, s.allocator)
	s.h3_pool, s.own_h3 = nil, false

	return true
}

client_state_free :: proc(s: ^Client_State) {
	if s == nil {
		return
	}

	for &slot in s.slots {
		slot_clear(s, &slot)
	}

	for o in s.origins {
		origin_free(s, o)
	}

	for &slot in s.websockets {
		websocket_teardown(&slot)
		websocket_free(s, &slot)
	}

	closed := client_pool_close(s)
	assert(closed)

	if s.resolver_ready {
		net.resolver_snapshot_destroy(&s.resolver)
	}

	async.signal_release(&s.wake)
	async.signal_release(&s.notify)
	delete(s.slots, s.allocator)
	delete(s.websockets, s.allocator)
	delete(s.pending)
	delete(s.completions)
	delete(s.origins)
	free(s, s.allocator)
}

client_task_resume :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^Client_State)data

	sync.lock(&s.mu)

	for index in s.pending {
		slot := &s.slots[index]
		if slot.phase == .Pending {
			slot.phase = .Active
		}
	}
	clear(&s.pending)

	result := async.Resume_Result.Waiting
	active := 0

	for &slot in s.slots {
		if slot.phase != .Active {
			continue
		}

		if request_step(s, &slot) {
			result = .Yield
		}

		if slot.phase == .Active {
			active += 1
		}
	}

	if s.once && active == 0 {
		s.closing = true
	}

	ws_yield, ws_live := websockets_resume(s)
	if ws_yield {
		result = .Yield
	}

	if origins_resume(s, active) {
		result = .Yield
	}

	done := s.closing && active == 0 && ws_live == 0 && len(s.pending) == 0 && len(s.origins) == 0
	notify := s.notify_pending
	s.notify_pending = false
	sync.unlock(&s.mu)

	websocket_callbacks(s)

	if notify {
		async.signal_wake(s.notify)
	}

	if !done {
		return result
	}

	return .Done if client_pool_close(s) else .Yield
}

client_task_cancel :: proc(data: rawptr) -> async.Resume_Result {
	s := cast(^Client_State)data

	sync.lock(&s.mu)
	s.closing, s.cancelled = true, true

	for index in s.pending {
		slot := &s.slots[index]
		if slot.phase == .Pending {
			slot.phase = .Active
		}
	}
	clear(&s.pending)

	for &slot in s.slots {
		if slot.phase == .Active {
			request_fail(s, &slot, http_failure(.Host_Cancelled, .Cancellation))
		}
	}

	done := websockets_cancel(s)

	for i := 0; i < len(s.origins); {
		o := s.origins[i]

		if async.client_cancel(&o.client) == .Done {
			async.client_destroy(&o.client)
			origin_free(s, o)
			ordered_remove(&s.origins, i)
			continue
		}

		i += 1
	}
	done = done && len(s.origins) == 0

	notify := s.notify_pending
	s.notify_pending = false
	sync.unlock(&s.mu)

	websocket_callbacks(s)

	if notify {
		async.signal_wake(s.notify)
	}

	return .Done if done && client_pool_close(s) else .Yield
}

client_task_done :: proc(data: rawptr) {
	s := cast(^Client_State)data

	sync.lock(&s.mu)

	for o in s.origins {
		async.client_destroy(&o.client)
	}

	for o in s.origins {
		origin_free(s, o)
	}
	clear(&s.origins)

	for &slot in s.websockets {
		websocket_teardown(&slot)
	}

	once := s.once
	r := s.runtime
	notify := s.notify
	s.notify = {}
	sync.unlock(&s.mu)

	async.signal_detach(s.wake)
	sync.sema_post(&s.finished_sema)
	sync.atomic_store_explicit(&s.finished, true, .Release)

	async.signal_wake(notify)
	async.signal_release(&notify)

	if once {
		async.shutdown(r)
	}
}

client_runtime_error :: proc(error: async.Runtime_Error) -> Client_Error {
	return {kind = .Error, cause = async.error_from_runtime(error)}
}
