package valkey

import (
	"context"
	"encoding/hex"
	"errors"
	"reflect"
	"strconv"
	"time"

	native "github.com/valkey-io/valkey-go"
)

const (
	// These limits bound this short-lived projection, not the lifetime or size of
	// durable policy. Consumers must still authenticate and authorize its bytes.
	scopedProjectionMaxPayload = 1 << 20
	scopedProjectionMaxTTL     = 20 * time.Second
)

// ErrInvalidProjectionInput identifies an invalid scope, entry, epoch, timeout,
// payload, TTL, context, or uninitialized ScopedEpochProjection. Compare with
// errors.Is, not error text. Digests and epochs must be nonzero; payloads may be empty.
var ErrInvalidProjectionInput = errors.New("authorization scoped epoch projection input is invalid")

// Lua numbers cannot order the entire uint64 domain. Canonical positive decimal
// strings instead order exactly by length and then lexicographically.
const scopedProjectionFloorScript = `local function valid_epoch(value)
    if not string.match(value, '^[1-9][0-9]*$') then return false end
    if #value > 20 then return false end
    if #value == 20 and value > '18446744073709551615' then return false end
    return true
end
if redis.call('STRLEN', KEYS[1]) > 20 then
    return redis.error_reply('invalid scoped epoch floor')
end
local floor = redis.call('GET', KEYS[1])
if floor and not valid_epoch(floor) then
    return redis.error_reply('invalid scoped epoch floor')
end
`

const scopedProjectionAdvanceScript = scopedProjectionFloorScript + `local next = ARGV[1]
if not floor or #floor < #next or (#floor == #next and floor < next) then
    redis.call('SET', KEYS[1], next)
    return next
end
return floor`

const scopedProjectionReadScript = scopedProjectionFloorScript + `if not floor or floor ~= ARGV[1] then
    return false
end
if redis.call('STRLEN', KEYS[2]) > 1048576 then
    return redis.error_reply('invalid scoped epoch payload')
end
return redis.call('GET', KEYS[2])`

const scopedProjectionWriteScript = scopedProjectionFloorScript + `if not floor or floor ~= ARGV[1] then
    return 0
end
redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[3])
return 1`

// ScopedEpochProjection is a bounded opaque cache fenced by a caller-supplied
// epoch. It borrows its client; callers own client closure, backend credentials,
// durability and deployment isolation. It starts no goroutines and is safe for
// concurrent use with a concurrency-safe client. Its zero value is unusable.
//
// The floor is only a cache aid. It never establishes current durable authority,
// authenticates a payload, grants access, or acknowledges a completed cascade.
// Backend eviction, deletion or restoration can lose the floor: every caller
// must obtain its epoch from current durable authority, not from this cache.
type ScopedEpochProjection struct {
	client  native.Client
	scope   [32]byte
	prefix  string
	timeout time.Duration
}

// NewScopedEpochProjection requires an explicit nonzero scope digest binding the
// configured deployment, tenant, organization and projection, and a positive
// operation timeout. There is no default scope. This package does not construct
// or authenticate that binding. Literal and typed-nil clients return ErrNilClient;
// other invalid inputs return ErrInvalidProjectionInput. All keys for one scope
// share a Valkey Cluster hash slot, separately from the legacy invalidator.
func NewScopedEpochProjection(client native.Client, scope [32]byte, timeout time.Duration) (*ScopedEpochProjection, error) {
	if client == nil {
		return nil, ErrNilClient
	}
	clientValue := reflect.ValueOf(client)
	switch clientValue.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if clientValue.IsNil() {
			return nil, ErrNilClient
		}
	}
	if scope == [32]byte{} || timeout <= 0 {
		return nil, ErrInvalidProjectionInput
	}
	return &ScopedEpochProjection{
		client:  client,
		scope:   scope,
		prefix:  "authorization:scoped-epoch:v1:{" + hex.EncodeToString(scope[:]) + "}",
		timeout: timeout,
	}, nil
}

// LifecycleProjectionDigest returns a copy of the immutable scope supplied at
// construction, without consulting Valkey. Consumers can bind lifecycle evidence
// to this exact projection; the digest does not establish durable authority or
// authenticate cached bytes. Nil and zero projections return a zero digest and
// ErrInvalidProjectionInput.
func (projection *ScopedEpochProjection) LifecycleProjectionDigest() ([32]byte, error) {
	if projection == nil || projection.scope == [32]byte{} {
		return [32]byte{}, ErrInvalidProjectionInput
	}
	return projection.scope, nil
}

// Advance atomically raises the cached floor to at least the supplied positive
// durable-authority epoch, returning the confirmed observed floor. Lower and
// duplicate requests never lower it. Ordering is exact through math.MaxUint64.
// Missing floors are initialized; malformed stored floors fail without repair.
// Errors can leave execution unknown, so reconcile with durable authority rather
// than treating an error or returned floor as an authorization decision.
func (projection *ScopedEpochProjection) Advance(ctx context.Context, epoch uint64) (uint64, error) {
	operationCtx, cancel, err := projection.operationContext(ctx, epoch)
	if err != nil {
		return 0, err
	}
	defer cancel()

	result := projection.client.Do(operationCtx, projection.client.B().Eval().
		Script(scopedProjectionAdvanceScript).Numkeys(1).Key(projection.prefix+":floor").
		Arg(strconv.FormatUint(epoch, 10)).Build())
	if err := operationCtx.Err(); err != nil {
		return 0, err
	}
	message, err := result.ToMessage()
	if err != nil {
		return 0, scopedProjectionBackendError{cause: err}
	}
	if !message.IsString() {
		return 0, ErrInvalidResponse
	}
	encoded, err := message.ToString()
	if err != nil {
		return 0, ErrInvalidResponse
	}
	floor, err := strconv.ParseUint(encoded, 10, 64)
	if err != nil || floor < epoch || strconv.FormatUint(floor, 10) != encoded {
		return 0, ErrInvalidResponse
	}
	return floor, nil
}

// Read atomically returns a copy of opaque entry bytes only when an existing
// floor exactly equals the supplied positive durable-authority epoch. Missing or
// different floors and absent entries are misses. Empty stored payloads are hits.
// Reading never renews the TTL. Malformed floors, oversized payloads and invalid
// backend responses fail closed; a hit does not authenticate or authorize bytes.
func (projection *ScopedEpochProjection) Read(ctx context.Context, entry [32]byte, epoch uint64) ([]byte, bool, error) {
	if entry == [32]byte{} {
		return nil, false, ErrInvalidProjectionInput
	}
	operationCtx, cancel, err := projection.operationContext(ctx, epoch)
	if err != nil {
		return nil, false, err
	}
	defer cancel()

	result := projection.client.Do(operationCtx, projection.client.B().Eval().
		Script(scopedProjectionReadScript).Numkeys(2).Key(projection.prefix+":floor", projection.entryKey(entry, epoch)).
		Arg(strconv.FormatUint(epoch, 10)).Build())
	if err := operationCtx.Err(); err != nil {
		return nil, false, err
	}
	message, err := result.ToMessage()
	if native.IsValkeyNil(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, scopedProjectionBackendError{cause: err}
	}
	if !message.IsString() {
		return nil, false, ErrInvalidResponse
	}
	encoded, err := message.ToString()
	if err != nil || len(encoded) > scopedProjectionMaxPayload {
		return nil, false, ErrInvalidResponse
	}
	return []byte(encoded), true, nil
}

// Write atomically stores at most 1 MiB of opaque payload only when an existing
// floor exactly equals the positive supplied durable-authority epoch. TTL must be
// positive whole milliseconds, at most 20 seconds. Missing or different floors
// return false without effects; a stale fill cannot make an old epoch visible.
// Successful writes replace that entry's payload and TTL. Empty payloads are valid.
// Backend errors may leave execution unknown; neither success nor stored bytes
// supply durable authority, payload authentication, or cascade acknowledgement.
func (projection *ScopedEpochProjection) Write(ctx context.Context, entry [32]byte, epoch uint64, payload []byte, ttl time.Duration) (bool, error) {
	if entry == [32]byte{} || len(payload) > scopedProjectionMaxPayload || ttl <= 0 || ttl > scopedProjectionMaxTTL || ttl%time.Millisecond != 0 {
		return false, ErrInvalidProjectionInput
	}
	operationCtx, cancel, err := projection.operationContext(ctx, epoch)
	if err != nil {
		return false, err
	}
	defer cancel()

	result := projection.client.Do(operationCtx, projection.client.B().Eval().
		Script(scopedProjectionWriteScript).Numkeys(2).Key(projection.prefix+":floor", projection.entryKey(entry, epoch)).
		Arg(strconv.FormatUint(epoch, 10), string(payload), strconv.FormatInt(ttl.Milliseconds(), 10)).Build())
	if err := operationCtx.Err(); err != nil {
		return false, err
	}
	written, err := result.ToInt64()
	if err != nil {
		return false, scopedProjectionBackendError{cause: err}
	}
	if written != 0 && written != 1 {
		return false, ErrInvalidResponse
	}
	return written == 1, nil
}

func (projection *ScopedEpochProjection) operationContext(ctx context.Context, epoch uint64) (context.Context, context.CancelFunc, error) {
	if projection == nil || projection.client == nil || projection.prefix == "" || projection.timeout <= 0 || ctx == nil || epoch == 0 {
		return nil, nil, ErrInvalidProjectionInput
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	bounded, cancel := context.WithTimeout(ctx, projection.timeout)
	return bounded, cancel, nil
}

func (projection *ScopedEpochProjection) entryKey(entry [32]byte, epoch uint64) string {
	return projection.prefix + ":entry:" + hex.EncodeToString(entry[:]) + ":" + strconv.FormatUint(epoch, 10)
}

// Preserve error identity for errors.Is without including backend-supplied key,
// script, or payload bytes in the public error string.
type scopedProjectionBackendError struct {
	cause error
}

func (scopedProjectionBackendError) Error() string {
	return "authorization scoped epoch projection backend operation failed"
}

func (err scopedProjectionBackendError) Unwrap() error {
	return err.cause
}
