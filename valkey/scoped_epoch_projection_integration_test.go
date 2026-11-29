package valkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"strconv"
	"testing"
	"time"

	native "github.com/valkey-io/valkey-go"
)

func scopedProjectionFixture(t *testing.T) (*ScopedEpochProjection, native.Client, string) {
	t.Helper()
	address := os.Getenv("VALKEY_ADDRESS")
	if address == "" {
		t.Skip("VALKEY_ADDRESS is not configured")
	}
	client, err := native.NewClient(native.ClientOption{InitAddress: []string{address}, PipelineMultiplex: -1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	var scope [32]byte
	if _, err := rand.Read(scope[:]); err != nil {
		t.Fatal(err)
	}
	projection, err := NewScopedEpochProjection(client, scope, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "authorization:scoped-epoch:v1:{" + hex.EncodeToString(scope[:]) + "}"
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := client.Do(ctx, client.B().Del().Key(prefix+":floor").Build()).Error(); err != nil {
			t.Error("cleanup projection floor failed")
		}
	})
	return projection, client, prefix
}

func TestScopedEpochProjectionIntegrationFencesStaleFillsAndIsolatesScopes(t *testing.T) {
	projection, _, _ := scopedProjectionFixture(t)
	other, _, _ := scopedProjectionFixture(t)
	ctx := context.Background()
	entry := [32]byte{2}
	assertMiss := func(p *ScopedEpochProjection, epoch uint64) {
		t.Helper()
		if payload, hit, err := p.Read(ctx, entry, epoch); err != nil || hit || payload != nil {
			t.Fatalf("Read epoch %d = (%v, %v, %v), want miss", epoch, payload, hit, err)
		}
	}
	assertMiss(projection, 1)
	if written, err := projection.Write(ctx, entry, 1, []byte("cold"), time.Second); err != nil || written {
		t.Fatalf("cold Write = (%v, %v)", written, err)
	}
	if floor, err := projection.Advance(ctx, 1); err != nil || floor != 1 {
		t.Fatalf("Advance = (%d, %v)", floor, err)
	}
	if written, err := projection.Write(ctx, entry, 1, []byte("opaque\x00payload"), time.Second); err != nil || !written {
		t.Fatalf("Write = (%v, %v)", written, err)
	}
	if payload, hit, err := projection.Read(ctx, entry, 1); err != nil || !hit || !bytes.Equal(payload, []byte("opaque\x00payload")) {
		t.Fatalf("Read = (%v, %v, %v)", payload, hit, err)
	}
	if payload, hit, err := projection.Read(ctx, [32]byte{3}, 1); err != nil || hit || payload != nil {
		t.Fatalf("distinct entry Read = (%v, %v, %v)", payload, hit, err)
	}
	assertMiss(other, 1)
	assertMiss(projection, 2)
	if floor, err := projection.Advance(ctx, 2); err != nil || floor != 2 {
		t.Fatalf("Advance successor = (%d, %v)", floor, err)
	}
	if written, err := projection.Write(ctx, entry, 1, []byte("late stale fill"), time.Second); err != nil || written {
		t.Fatalf("stale Write = (%v, %v)", written, err)
	}
	assertMiss(projection, 1)
	assertMiss(projection, 2)
	if floor, err := projection.Advance(ctx, 1); err != nil || floor != 2 {
		t.Fatalf("stale Advance = (%d, %v)", floor, err)
	}
	if floor, err := projection.Advance(ctx, 2); err != nil || floor != 2 {
		t.Fatalf("idempotent Advance = (%d, %v)", floor, err)
	}
	if written, err := projection.Write(ctx, entry, 2, nil, time.Second); err != nil || !written {
		t.Fatalf("empty Write = (%v, %v)", written, err)
	}
	if payload, hit, err := projection.Read(ctx, entry, 2); err != nil || !hit || len(payload) != 0 {
		t.Fatalf("empty Read = (%v, %v, %v)", payload, hit, err)
	}
	assertMiss(other, 2)
	if _, err := other.Advance(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if written, err := other.Write(ctx, entry, 1, []byte("other scope"), time.Second); err != nil || !written {
		t.Fatalf("other scope Write = (%v, %v)", written, err)
	}
	if payload, hit, err := other.Read(ctx, entry, 1); err != nil || !hit || string(payload) != "other scope" {
		t.Fatalf("other scope Read = (%v, %v, %v)", payload, hit, err)
	}
}

func TestScopedEpochProjectionIntegrationExactFullUint64Floor(t *testing.T) {
	projection, _, _ := scopedProjectionFixture(t)
	ctx := context.Background()
	entry := [32]byte{2}
	for _, epoch := range []uint64{1, 9, 10, 1 << 53, 1<<53 + 1, 1<<63 - 1, 1 << 63, ^uint64(0)} {
		if floor, err := projection.Advance(ctx, epoch); err != nil || floor != epoch {
			t.Fatalf("Advance(%d) = (%d, %v)", epoch, floor, err)
		}
		if written, err := projection.Write(ctx, entry, epoch, []byte(strconv.FormatUint(epoch, 10)), time.Second); err != nil || !written {
			t.Fatalf("Write(%d) = (%v, %v)", epoch, written, err)
		}
		if payload, hit, err := projection.Read(ctx, entry, epoch); err != nil || !hit || string(payload) != strconv.FormatUint(epoch, 10) {
			t.Fatalf("Read(%d) = (%v, %v, %v)", epoch, payload, hit, err)
		}
	}
	if floor, err := projection.Advance(ctx, ^uint64(0)-1); err != nil || floor != ^uint64(0) {
		t.Fatalf("lower adjacent maximum = (%d, %v)", floor, err)
	}
	if written, err := projection.Write(ctx, entry, ^uint64(0)-1, nil, time.Second); err != nil || written {
		t.Fatalf("lower adjacent maximum Write = (%v, %v)", written, err)
	}
}

func TestScopedEpochProjectionIntegrationEvictedFloorCannotAdmitEntries(t *testing.T) {
	projection, client, prefix := scopedProjectionFixture(t)
	ctx := context.Background()
	entry := [32]byte{2}
	if _, err := projection.Advance(ctx, 7); err != nil {
		t.Fatal(err)
	}
	if written, err := projection.Write(ctx, entry, 7, []byte("retained entry"), time.Second); err != nil || !written {
		t.Fatalf("Write = (%v, %v)", written, err)
	}
	if err := client.Do(ctx, client.B().Del().Key(prefix+":floor").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if payload, hit, err := projection.Read(ctx, entry, 7); err != nil || hit || payload != nil {
		t.Fatalf("Read after floor eviction = (%v, %v, %v)", payload, hit, err)
	}
	if written, err := projection.Write(ctx, entry, 7, []byte("late fill"), time.Second); err != nil || written {
		t.Fatalf("Write after floor eviction = (%v, %v)", written, err)
	}
	if floor, err := projection.Advance(ctx, 8); err != nil || floor != 8 {
		t.Fatalf("Advance from durable successor = (%d, %v)", floor, err)
	}
	if _, hit, err := projection.Read(ctx, entry, 7); err != nil || hit {
		t.Fatalf("old entry after recovery = (%v, %v)", hit, err)
	}
}

func TestScopedEpochProjectionIntegrationRejectsCorruptFloorAndPayload(t *testing.T) {
	projection, client, prefix := scopedProjectionFixture(t)
	ctx := context.Background()
	entry := [32]byte{2}
	for _, malformed := range []string{"", "0", "01", "-1", "+1", "1.0", "18446744073709551616", "payload-secret"} {
		if err := client.Do(ctx, client.B().Set().Key(prefix+":floor").Value(malformed).Build()).Error(); err != nil {
			t.Fatal(err)
		}
		if _, err := projection.Advance(ctx, 2); err == nil {
			t.Fatal("Advance accepted corrupt floor")
		}
		if _, hit, err := projection.Read(ctx, entry, 2); err == nil || hit {
			t.Fatal("Read accepted corrupt floor")
		}
		if written, err := projection.Write(ctx, entry, 2, nil, time.Second); err == nil || written {
			t.Fatal("Write accepted corrupt floor")
		}
		if stored, err := client.Do(ctx, client.B().Get().Key(prefix+":floor").Build()).ToString(); err != nil || stored != malformed {
			t.Fatal("operation replaced corrupt floor")
		}
	}
	if err := client.Do(ctx, client.B().Del().Key(prefix+":floor").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if err := client.Do(ctx, client.B().Lpush().Key(prefix+":floor").Element("wrong-type").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if _, err := projection.Advance(ctx, 2); err == nil {
		t.Fatal("Advance accepted wrong-type floor")
	}
	if _, hit, err := projection.Read(ctx, entry, 2); err == nil || hit {
		t.Fatal("Read accepted wrong-type floor")
	}
	if written, err := projection.Write(ctx, entry, 2, nil, time.Second); err == nil || written {
		t.Fatal("Write accepted wrong-type floor")
	}
	if err := client.Do(ctx, client.B().Set().Key(prefix+":floor").Value("2").Build()).Error(); err != nil {
		t.Fatal(err)
	}
	key := prefix + ":entry:" + hex.EncodeToString(entry[:]) + ":2"
	if err := client.Do(ctx, client.B().Set().Key(key).Value(string(make([]byte, (1<<20)+1))).Px(time.Second).Build()).Error(); err != nil {
		t.Fatal(err)
	}
	if payload, hit, err := projection.Read(ctx, entry, 2); err == nil || hit || payload != nil {
		t.Fatal("Read admitted corrupt oversized payload")
	}
}

func TestScopedEpochProjectionIntegrationPayloadBoundsAndNoReadRenewal(t *testing.T) {
	projection, client, prefix := scopedProjectionFixture(t)
	ctx := context.Background()
	entry := [32]byte{2}
	if _, err := projection.Advance(ctx, 1); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0xff}, 1<<20)
	if written, err := projection.Write(ctx, entry, 1, payload, 20*time.Second); err != nil || !written {
		t.Fatalf("maximum payload/TTL Write = (%v, %v)", written, err)
	}
	if stored, hit, err := projection.Read(ctx, entry, 1); err != nil || !hit || !bytes.Equal(stored, payload) {
		t.Fatal("maximum payload did not round trip")
	}
	if written, err := projection.Write(ctx, entry, 1, []byte("expires"), 150*time.Millisecond); err != nil || !written {
		t.Fatalf("short Write = (%v, %v)", written, err)
	}
	key := prefix + ":entry:" + hex.EncodeToString(entry[:]) + ":1"
	before, err := client.Do(ctx, client.B().Pttl().Key(key).Build()).ToInt64()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	if _, hit, err := projection.Read(ctx, entry, 1); err != nil || !hit {
		t.Fatalf("unexpired Read = (%v, %v)", hit, err)
	}
	after, err := client.Do(ctx, client.B().Pttl().Key(key).Build()).ToInt64()
	if err != nil || after < 0 || after > before-20 {
		t.Fatalf("read renewed TTL: before=%d after=%d err=%v", before, after, err)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for {
		_, hit, err := projection.Read(ctx, entry, 1)
		if err != nil {
			t.Fatal(err)
		}
		if !hit {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("value did not expire under repeated reads")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
