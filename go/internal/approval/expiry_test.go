package approval

import (
	"context"
	"errors"
	"sync"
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
// operator's lockout. After a few such results the checker is not called for a
// few seconds (so a broken verifier is not hammered), and a repaired one is
// back after that. Mutation check: routing CodeUnavailable to badCode fails
// the request-denied and lockout assertions; dropping the backoff fails the
// call count.
func TestUnavailableVerifierIsNeverCountedAndNotHammered(t *testing.T) {
	var res CodeResult = CodeUnavailable
	calls := 0
	clk := time.Now()
	b := NewBroker(WithTOTPChecker(func(string) CodeResult { calls++; return res }), WithTimeout(time.Hour),
		WithAttemptClock(func() time.Time { return clk }))
	if _, err := b.Submit(NewRequest("bot", "prod", "k", "p", With2FA(true))); err != nil {
		t.Fatal(err)
	}
	id := b.List()[0].RequestID
	who := Approver{Name: "ops", Identity: Identity{TokenID: "tok_op", Agent: "ops"}}
	for i := 0; i < 50; i++ {
		err := b.ApproveBy(id, "123456", who)
		if !errors.Is(err, ErrVerifierUnavailable) || !errors.Is(err, ErrApproval) || errors.Is(err, ErrInvalidTOTP) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		var ue *UnavailableError
		if i >= maxUnavailablePerWindow && (!errors.As(err, &ue) || ue.RetryAfter <= 0) {
			t.Fatalf("attempt %d: no retry-after once the backoff started: %v", i, err)
		}
	}
	if calls != maxUnavailablePerWindow {
		t.Fatalf("the checker was called %d times for 50 attempts, want %d", calls, maxUnavailablePerWindow)
	}
	if len(b.List()) != 1 {
		t.Fatal("the request was denied by unavailable-verifier attempts")
	}
	// Still broken after the backoff: one more call, then the backoff again.
	clk = clk.Add(defaultUnavailableBackoff + time.Second)
	_ = b.ApproveBy(id, "123456", who)
	_ = b.ApproveBy(id, "123456", who)
	if calls != maxUnavailablePerWindow+1 {
		t.Fatalf("after the backoff: %d calls", calls)
	}
	// Repaired: approved at once after the backoff, and the operator is not locked out.
	res = CodeOK
	clk = clk.Add(defaultUnavailableBackoff + time.Second)
	if err := b.ApproveBy(id, "123456", who); err != nil {
		t.Fatalf("the operator was locked out by an unavailable verifier: %v", err)
	}
}

// A verifier that blocks (a state-file lock held elsewhere) must not stall the
// rest of the broker: List, Submit and Deny keep working, and a request still
// times out. Mutation check: calling the checker under the broker lock hangs
// List and fails this test.
func TestSlowVerifierDoesNotBlockTheBroker(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	b := NewBroker(WithTOTPChecker(func(string) CodeResult {
		close(entered)
		<-release
		return CodeOK
	}), WithTimeout(time.Hour))
	if _, err := b.Submit(NewRequest("bot", "prod", "k", "p", With2FA(true))); err != nil {
		t.Fatal(err)
	}
	id := b.List()[0].RequestID
	approved := make(chan error, 1)
	go func() {
		approved <- b.ApproveBy(id, "123456", Approver{Name: "ops", Identity: Identity{TokenID: "tok_op", Agent: "ops"}})
	}()
	<-entered
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = b.List()
		tk, err := b.Submit(NewRequest("other", "prod", "k2", "p"))
		if err != nil {
			t.Error(err)
			return
		}
		if err := b.Deny(tk.p.req.RequestID, "no", "ops2"); err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("List/Submit/Deny blocked while the TOTP checker was running")
	}
	close(release)
	if err := <-approved; err != nil {
		t.Fatal(err)
	}
}

// The request is re-validated after the (unlocked) check: a request denied while
// its code was being checked is not approved by the good code.
func TestRequestDeniedDuringTheCheckStaysDenied(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	b := NewBroker(WithTOTPChecker(func(string) CodeResult { close(entered); <-release; return CodeOK }), WithTimeout(time.Hour))
	tk, err := b.Submit(NewRequest("bot", "prod", "k", "p", With2FA(true)))
	if err != nil {
		t.Fatal(err)
	}
	id := b.List()[0].RequestID
	res := make(chan error, 1)
	go func() {
		res <- b.ApproveBy(id, "123456", Approver{Name: "ops", Identity: Identity{TokenID: "tok_op", Agent: "ops"}})
	}()
	<-entered
	if err := b.Deny(id, "no", "ops2"); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-res; !errors.Is(err, ErrAlreadyDecided) {
		t.Fatalf("approve after a deny that happened during the check = %v", err)
	}
	if d := tk.Wait(context.Background()); d.Allowed {
		t.Fatalf("the request was approved: %+v", d)
	}
}

// Parallel guesses are still counted one at a time: with a cap of 3 bad codes
// per request, 20 concurrent wrong guesses reach the verifier at most 3 times.
func TestParallelGuessesAreStillCapped(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	b := NewBroker(WithTOTPChecker(func(string) CodeResult {
		mu.Lock()
		calls++
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		return CodeInvalid
	}), WithTimeout(time.Hour), WithAttemptLimits(3, 100, time.Minute))
	if _, err := b.Submit(NewRequest("bot", "prod", "k", "p", With2FA(true))); err != nil {
		t.Fatal(err)
	}
	id := b.List()[0].RequestID
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = b.ApproveBy(id, "000000", Approver{Name: "ops", Identity: Identity{TokenID: "tok_op", Agent: "ops"}})
		}()
	}
	wg.Wait()
	if calls > 3 {
		t.Fatalf("%d parallel guesses reached the verifier, the cap is 3", calls)
	}
}
