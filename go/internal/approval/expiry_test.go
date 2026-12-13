package approval

import (
	"testing"
	"time"
)

// RGT-510: a parked request carries when it will be auto-denied, so the
// operator sees the time left. Mutation check: not setting ExpiresAt in
// Submit fails this test.
func TestSubmitSetsExpiresAt(t *testing.T) {
	b := NewBroker(WithTimeout(45 * time.Second))
	before := time.Now()
	tk, err := b.Submit(NewRequest("bot", "prod", "k", "p"))
	if err != nil {
		t.Fatal(err)
	}
	list := b.List()
	if len(list) != 1 {
		t.Fatalf("List = %v", list)
	}
	got := list[0].ExpiresAt
	if got.Before(before.Add(45*time.Second)) || got.After(time.Now().Add(45*time.Second)) {
		t.Fatalf("ExpiresAt = %v, want about now+45s", got)
	}
	_ = tk
}
