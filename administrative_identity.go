package authorization

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strconv"
	"time"
)

// CommandID identifies one administrative mutation attempt using 22 canonical
// unpadded base64url characters encoding 16 bytes that are not all zero. It grants no authority.
// Direct conversions bypass construction; consumers revalidate retained values.
type CommandID string

// NewCommandID validates exact original bytes without generating or rewriting an ID.
func NewCommandID(value string) (CommandID, error) {
	if len(value) != 22 {
		return "", ErrInvalidRequest
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != 16 || base64.RawURLEncoding.EncodeToString(raw) != value {
		return "", ErrInvalidRequest
	}
	var nonzero byte
	for _, b := range raw {
		nonzero |= b
	}
	if nonzero == 0 {
		return "", ErrInvalidRequest
	}
	return CommandID(value), nil
}

// IdempotencyKey copies 1..256 exact bytes into immutable, unexported storage.
// Its zero value is invalid. Retain only keyed digests, discard transient raw
// references and keep authority keys secret. Formatting/logging redact; JSON and
// text export reject. Immutable copies support concurrent reads without locks;
// this type promises neither physical erasure nor durable retry coordination.
type IdempotencyKey struct{ raw string }

// NewIdempotencyKey copies input without trimming or character normalization.
func NewIdempotencyKey(raw []byte) (IdempotencyKey, error) {
	if len(raw) < 1 || len(raw) > 256 {
		return IdempotencyKey{}, ErrInvalidRequest
	}
	return IdempotencyKey{raw: string(raw)}, nil
}
func (key IdempotencyKey) valid() bool { return len(key.raw) >= 1 && len(key.raw) <= 256 }

// Digest returns a domain-separated HMAC-SHA256 lookup digest under a 32..64 byte
// authority key. The consumer owns tenant/key scope and rotation. No raw key or
// digest is retained by this call, and a digest is not authorization evidence.
func (key IdempotencyKey) Digest(authority []byte) ([32]byte, error) {
	if !key.valid() || !validAdministrativeDigestKey(authority) {
		return [32]byte{}, ErrInvalidRequest
	}
	binding := administrativeBinding{hash: hmac.New(sha256.New, authority)}
	binding.text("authorization.idempotency.v1")
	binding.text(key.raw)
	return binding.sum(), nil
}

// Format never reveals raw input, regardless of fmt verb or flags.
func (IdempotencyKey) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("authorization.IdempotencyKey(redacted)"))
}

// LogValue exposes only a fixed redaction marker.
func (IdempotencyKey) LogValue() slog.Value {
	return slog.StringValue("authorization.IdempotencyKey(redacted)")
}

// MarshalJSON refuses implicit raw-key export, including the zero value.
func (IdempotencyKey) MarshalJSON() ([]byte, error) { return nil, ErrInvalidRequest }

// MarshalText refuses implicit raw-key export, including the zero value.
func (IdempotencyKey) MarshalText() ([]byte, error) { return nil, ErrInvalidRequest }

// BindingDigest binds complete actor/target facts and groups, ordered roles and
// statements, expected version and exact opaque key under a 32..64 byte authority
// key. Attribute keys are sorted; kinds and length-framed values remain distinct.
// Nil/empty containers have identical empty semantics. This is a private retry
// binding, not a portable signature format, scope assertion or mutation receipt.
// Consumers must admit fact/group cardinality and bytes before construction and
// keep request maps/slices stable during this bounded caller-owned operation.
func (request AdminUserRoleSetRequest) BindingDigest(authority []byte) ([32]byte, error) {
	if request.Validate() != nil || !validAdministrativeDigestKey(authority) {
		return [32]byte{}, ErrInvalidRequest
	}
	binding := administrativeBinding{hash: hmac.New(sha256.New, authority)}
	binding.text("authorization.admin.user-role-set.v1")
	if binding.subject(request.Actor) != nil || binding.subject(request.Target) != nil {
		return [32]byte{}, ErrInvalidRequest
	}
	binding.number(uint64(len(request.RoleIDs)))
	for _, role := range request.RoleIDs {
		binding.text(string(role))
	}
	binding.number(uint64(len(request.PermissionIDs)))
	for _, statement := range request.PermissionIDs {
		binding.text(string(statement))
	}
	binding.number(request.ExpectedVersion)
	binding.text(request.IdempotencyKey.raw)
	return binding.sum(), nil
}

func validAdministrativeDigestKey(key []byte) bool { return len(key) >= 32 && len(key) <= 64 }

// Only the standard-library HMAC owner is supplied here; Write cannot fail.
type administrativeBinding struct{ hash hash.Hash }

func (binding administrativeBinding) number(value uint64) {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], value)
	_, _ = binding.hash.Write(raw[:])
}
func (binding administrativeBinding) text(value string) {
	binding.number(uint64(len(value)))
	_, _ = binding.hash.Write([]byte(value))
}
func (binding administrativeBinding) sum() (out [32]byte) {
	copy(out[:], binding.hash.Sum(nil))
	return out
}
func (binding administrativeBinding) subject(subject Subject) error {
	binding.text(string(subject.Kind))
	binding.text(string(subject.ID))
	binding.number(uint64(len(subject.Groups)))
	for _, group := range subject.Groups {
		binding.text(string(group))
	}
	keys := slices.Sorted(maps.Keys(subject.Attributes))
	binding.number(uint64(len(keys)))
	for _, key := range keys {
		binding.text(string(key))
		if err := binding.value(subject.Attributes[key]); err != nil {
			return err
		}
	}
	return nil
}
func (binding administrativeBinding) value(value Value) error {
	binding.number(uint64(value.kind))
	switch value.kind {
	case ValueMissing, ValueNull:
	case ValueString:
		binding.text(value.stringVal)
	case ValueBool:
		if value.boolVal {
			binding.number(1)
		} else {
			binding.number(0)
		}
	case ValueInt:
		binding.text(strconv.FormatInt(value.intVal, 10))
	case ValueFloat:
		binding.number(math.Float64bits(value.floatVal))
	case ValueTime:
		binding.text(value.timeVal.UTC().Format(time.RFC3339Nano))
	case ValueIP:
		binding.text(value.ipVal.String())
	case ValueStringSet:
		binding.number(uint64(len(value.setVal)))
		for _, element := range value.setVal {
			binding.text(element)
		}
	default:
		return ErrInvalidRequest
	}
	return nil
}
