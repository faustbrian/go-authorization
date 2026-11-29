package valkey

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	native "github.com/valkey-io/valkey-go"
	valkeymock "github.com/valkey-io/valkey-go/mock"
	"go.uber.org/mock/gomock"
)

func TestScopedEpochProjectionLifecycleProjectionDigest(t *testing.T) {
	client := valkeymock.NewClient(gomock.NewController(t))
	for _, scope := range [][32]byte{{1, 2, 3}, {4, 5, 6}} {
		want := scope
		projection, err := NewScopedEpochProjection(client, scope, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		scope[0]++
		digest, err := projection.LifecycleProjectionDigest()
		if err != nil || digest != want {
			t.Fatal("projection digest does not equal its original configured scope")
		}
		digest[0]++
		if again, err := projection.LifecycleProjectionDigest(); err != nil || again != want {
			t.Fatal("returned digest mutation changed the projection scope")
		}
	}
	var zero ScopedEpochProjection
	for _, projection := range []*ScopedEpochProjection{nil, &zero} {
		if digest, err := projection.LifecycleProjectionDigest(); digest != [32]byte{} || !errors.Is(err, ErrInvalidProjectionInput) {
			t.Fatal("nil or zero projection digest must return zero and invalid-input error")
		}
	}
}

func TestScopedEpochProjectionRejectsInvalidConstruction(t *testing.T) {
	client := valkeymock.NewClient(gomock.NewController(t))
	scope := [32]byte{1}
	var typedNil *valkeymock.Client
	for _, test := range []struct {
		name    string
		client  native.Client
		scope   [32]byte
		timeout time.Duration
	}{
		{"nil client", nil, scope, time.Second},
		{"typed nil client", typedNil, scope, time.Second},
		{"zero scope", client, [32]byte{}, time.Second},
		{"zero timeout", client, scope, 0},
		{"negative timeout", client, scope, -time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			if projection, err := NewScopedEpochProjection(test.client, test.scope, test.timeout); err == nil || projection != nil {
				t.Fatalf("invalid constructor = (%v, %v), want nil and error", projection, err)
			}
		})
	}
}

func TestScopedEpochProjectionRejectsInvalidOperationsBeforeIO(t *testing.T) {
	client := valkeymock.NewClient(gomock.NewController(t))
	projection, err := NewScopedEpochProjection(client, [32]byte{1}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	entry := [32]byte{2}
	if _, err := projection.Advance(ctx, 0); err == nil {
		t.Fatal("Advance accepted epoch zero")
	}
	if _, _, err := projection.Read(ctx, entry, 0); err == nil {
		t.Fatal("Read accepted epoch zero")
	}
	if _, _, err := projection.Read(ctx, [32]byte{}, 1); err == nil {
		t.Fatal("Read accepted zero entry")
	}
	for _, ttl := range []time.Duration{0, -time.Millisecond, time.Microsecond, time.Millisecond + time.Nanosecond, 20*time.Second + time.Millisecond} {
		if _, err := projection.Write(ctx, entry, 1, []byte("opaque"), ttl); err == nil {
			t.Errorf("Write accepted TTL %v", ttl)
		}
	}
	if _, err := projection.Write(ctx, entry, 0, nil, time.Second); err == nil {
		t.Fatal("Write accepted epoch zero")
	}
	if _, err := projection.Write(ctx, [32]byte{}, 1, nil, time.Second); err == nil {
		t.Fatal("Write accepted zero entry")
	}
	if _, err := projection.Write(ctx, entry, 1, make([]byte, (1<<20)+1), time.Second); err == nil {
		t.Fatal("Write accepted oversized payload")
	}
	var absentContext context.Context
	if _, err := projection.Advance(absentContext, 1); err == nil {
		t.Fatal("Advance accepted nil context")
	}
	if _, _, err := projection.Read(absentContext, entry, 1); err == nil {
		t.Fatal("Read accepted nil context")
	}
	if _, err := projection.Write(absentContext, entry, 1, nil, time.Second); err == nil {
		t.Fatal("Write accepted nil context")
	}
	var zero ScopedEpochProjection
	if _, err := zero.Advance(ctx, 1); err == nil {
		t.Fatal("zero projection accepted Advance")
	}
	if _, _, err := zero.Read(ctx, entry, 1); err == nil {
		t.Fatal("zero projection accepted Read")
	}
	if _, err := zero.Write(ctx, entry, 1, nil, time.Second); err == nil {
		t.Fatal("zero projection accepted Write")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := projection.Advance(canceled, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("Advance canceled = %v", err)
	}
	if _, _, err := projection.Read(canceled, entry, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("Read canceled = %v", err)
	}
	if _, err := projection.Write(canceled, entry, 1, nil, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("Write canceled = %v", err)
	}
}

func TestScopedEpochProjectionBoundsContextAndSanitizesBackendErrors(t *testing.T) {
	client := valkeymock.NewClient(gomock.NewController(t))
	projection, err := NewScopedEpochProjection(client, [32]byte{1}, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	backend := errors.New("secret-key-and-payload")
	client.EXPECT().Do(gomock.Any(), gomock.Any()).DoAndReturn(func(ctx context.Context, _ native.Completed) native.ValkeyResult {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 100*time.Millisecond {
			t.Error("backend context does not have configured bound")
		}
		return valkeymock.ErrorResult(backend)
	}).Times(3)
	_, advanceErr := projection.Advance(context.Background(), 1)
	_, _, readErr := projection.Read(context.Background(), [32]byte{2}, 1)
	_, writeErr := projection.Write(context.Background(), [32]byte{2}, 1, []byte("secret-key-and-payload"), time.Second)
	for _, err := range []error{advanceErr, readErr, writeErr} {
		if !errors.Is(err, backend) || strings.Contains(err.Error(), "secret-key-and-payload") {
			t.Errorf("backend error lost identity or exposed content: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	wantDeadline, _ := ctx.Deadline()
	client.EXPECT().Do(gomock.Any(), gomock.Any()).DoAndReturn(func(ctx context.Context, _ native.Completed) native.ValkeyResult {
		deadline, ok := ctx.Deadline()
		if !ok || !deadline.Equal(wantDeadline) {
			t.Error("operation extended caller deadline")
		}
		return valkeymock.Result(valkeymock.ValkeyBlobString("1"))
	})
	if _, err := projection.Advance(ctx, 1); err != nil {
		t.Fatal(err)
	}
}

func TestScopedEpochProjectionValidatesBackendResponses(t *testing.T) {
	client := valkeymock.NewClient(gomock.NewController(t))
	projection, err := NewScopedEpochProjection(client, [32]byte{1}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"0", "01", "-1", "+1", "18446744073709551616", "1", "secret-payload"} {
		client.EXPECT().Do(gomock.Any(), gomock.Any()).Return(valkeymock.Result(valkeymock.ValkeyBlobString(value)))
		if _, err := projection.Advance(context.Background(), 2); err == nil || strings.Contains(err.Error(), "secret-payload") {
			t.Errorf("Advance accepted or exposed malformed/nonconfirming response")
		}
	}
	client.EXPECT().Do(gomock.Any(), gomock.Any()).Return(valkeymock.Result(valkeymock.ValkeyInt64(1)))
	if _, err := projection.Advance(context.Background(), 1); err == nil {
		t.Fatal("Advance accepted integer instead of exact decimal string")
	}
	client.EXPECT().Do(gomock.Any(), gomock.Any()).Return(valkeymock.Result(valkeymock.ValkeyInt64(2)))
	if _, err := projection.Write(context.Background(), [32]byte{2}, 1, nil, time.Second); err == nil {
		t.Fatal("Write accepted invalid acknowledgement")
	}
	client.EXPECT().Do(gomock.Any(), gomock.Any()).Return(valkeymock.Result(valkeymock.ValkeyInt64(1)))
	if _, _, err := projection.Read(context.Background(), [32]byte{2}, 1); err == nil {
		t.Fatal("Read accepted non-string payload")
	}
	client.EXPECT().Do(gomock.Any(), gomock.Any()).Return(valkeymock.Result(valkeymock.ValkeyBlobString(strings.Repeat("x", (1<<20)+1))))
	if payload, hit, err := projection.Read(context.Background(), [32]byte{2}, 1); err == nil || hit || payload != nil {
		t.Fatal("Read accepted oversized payload")
	}
	client.EXPECT().Do(gomock.Any(), gomock.Any()).Return(valkeymock.Result(valkeymock.ValkeyNil()))
	if payload, hit, err := projection.Read(context.Background(), [32]byte{2}, 1); err != nil || hit || payload != nil {
		t.Fatalf("Read missing = (%v, %v, %v)", payload, hit, err)
	}
	client.EXPECT().Do(gomock.Any(), gomock.Any()).Return(valkeymock.Result(valkeymock.ValkeyBlobString("")))
	if payload, hit, err := projection.Read(context.Background(), [32]byte{2}, 1); err != nil || !hit || !bytes.Equal(payload, []byte{}) {
		t.Fatalf("Read empty value = (%v, %v, %v)", payload, hit, err)
	}
}
