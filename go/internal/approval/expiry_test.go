package approval

import (
	"errors"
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

// RGT-510 review: a verifier that cannot check (its state is unusable) is
// refused without counting: not toward the request's cap, not toward the
// operator's lockout. Mutation check: routing CodeUnavailable to badCode fails
// the request-denied and lockout assertions.
func TestUnavailableVerifierIsNeverCounted(t *testing.T) {
	var res CodeResult = CodeUnavailable
	b := NewBroker(WithTOTPChecker(func(string) CodeResult { return res }), WithTimeout(time.Minute))
	tk, err := b.Submit(NewRequest("bot", "prod", "k", "p", With2FA(true)))
	if err != nil {
		t.Fatal(err)
	}
	_ = tk
	id := b.List()[0].RequestID
	who := Approver{Name: "ops", Identity: Identity{TokenID: "tok_op", Agent: "ops"}}
	for i := 0; i < 50; i++ {
		err := b.ApproveBy(id, "123456", who)
		if !errors.Is(err, ErrVerifierUnavailable) || !errors.Is(err, ErrApproval) || errors.Is(err, ErrInvalidTOTP) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if len(b.List()) != 1 {
		t.Fatal("the request was denied by unavailable-verifier attempts")
	}
	res = CodeOK
	if err := b.ApproveBy(id, "123456", who); err != nil {
		t.Fatalf("the operator was locked out by an unavailable verifier: %v", err)
	}
}
