package surf

import "core:strings"
import "core:sync"
import "core:time"
import "shared:async"

// Fixed discovery table. A full slot replaces the oldest entry.
ALT_SVC_SLOTS :: 4
ALT_SVC_MAX_AGE :: 7 * 24 * 60 * 60

Alt_Svc :: struct {
	used:        bool,
	host:        [256]u8,
	host_len:    int,
	port:        int,
	origin_port: int,
	expires:     time.Time,
}

// Shared by pointer. The zero value is ready to use. Do not copy it after first use.
Alt_Svc_Cache :: struct {
	mu:    sync.Mutex,
	slots: [ALT_SVC_SLOTS]Alt_Svc,
	next:  int,
}

// Stores the first same-origin h3 alternative for an authenticated HTTPS origin.
// clear removes that origin. A missing ma lasts one day. Zero ma, a foreign host,
// and an unauthenticated origin do not write.
alt_svc_note :: proc(
	cache: ^Alt_Svc_Cache,
	host, value: string,
	authenticated, secure: bool,
	now: time.Time,
	origin_port: int = 443,
) -> bool {
	if cache == nil || !authenticated || !secure || len(host) == 0 || len(host) > 256 {
		return false
	}

	effective_port := origin_port
	if effective_port == 0 {
		effective_port = 443
	}

	port, ma, clear, parsed := alt_svc_h3(value)
	if !clear && (!parsed || ma <= 0) {
		return false
	}

	if ma > ALT_SVC_MAX_AGE {
		ma = ALT_SVC_MAX_AGE
	}

	sync.lock(&cache.mu)
	defer sync.unlock(&cache.mu)

	if clear {
		for i in 0 ..< ALT_SVC_SLOTS {
			if cache.slots[i].used &&
			   cache.slots[i].origin_port == effective_port &&
			   string(cache.slots[i].host[:cache.slots[i].host_len]) == host {
				cache.slots[i] = {}
				return true
			}
		}

		return false
	}

	index := cache.next % ALT_SVC_SLOTS
	replaced := false
	for i in 0 ..< ALT_SVC_SLOTS {
		if cache.slots[i].used &&
		   cache.slots[i].origin_port == effective_port &&
		   string(cache.slots[i].host[:cache.slots[i].host_len]) == host {
			index = i
			replaced = true
			break
		}
	}

	slot := &cache.slots[index]
	copy(slot.host[:], host)
	slot.host_len = len(host)
	slot.port = port
	slot.origin_port = effective_port
	slot.expires = time.time_add(now, time.Duration(ma) * time.Second)
	slot.used = true
	if !replaced {
		cache.next += 1
	}

	return true
}

alt_svc_lookup :: proc(
	cache: ^Alt_Svc_Cache,
	host: string,
	now: time.Time,
	origin_port: int = 443,
) -> (
	port: int,
	ok: bool,
) {
	effective_port := origin_port
	if effective_port == 0 {
		effective_port = 443
	}

	if cache == nil {
		return 0, false
	}

	sync.lock(&cache.mu)
	defer sync.unlock(&cache.mu)

	for i in 0 ..< ALT_SVC_SLOTS {
		slot := &cache.slots[i]
		if !slot.used ||
		   slot.origin_port != effective_port ||
		   string(slot.host[:slot.host_len]) != host {
			continue
		}

		if time.diff(now, slot.expires) <= 0 {
			slot^ = {}
			return 0, false
		}

		return slot.port, true
	}

	return 0, false
}

// The first same-origin h3 alternative. clear is the clear directive.
// A missing ma is one day, and ma is capped at ALT_SVC_MAX_AGE.
alt_svc_h3 :: proc(value: string) -> (port, ma: int, clear, ok: bool) {
	alternatives: [4]async.HTTP_Alt_Svc
	count, is_clear, err := async.http_alt_svc_parse(value, alternatives[:])
	if is_clear {
		clear = true
		return
	}

	if err != nil || count == 0 {
		return
	}

	for i in 0 ..< count {
		alternative := alternatives[i]
		if len(alternative.host) != 0 || !strings.equal_fold(alternative.protocol, "h3") {
			continue
		}

		if alternative.port <= 0 || alternative.port > 65535 || alternative.max_age == 0 {
			return
		}

		ma = int(alternative.max_age)
		if ma > ALT_SVC_MAX_AGE {
			ma = ALT_SVC_MAX_AGE
		}

		return alternative.port, ma, false, true
	}

	return
}
