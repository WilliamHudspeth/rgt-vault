package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// check plays all steps the way a presenter does (approving through the same code path as the page) and
// verifies the facts the page claims. With approve=false the person denies everything: no step may get stuck
// or fail, and nothing may be sent anywhere.
func (d *demo) check(ctx context.Context, approve bool) error {
	for n := 1; n <= lastStep; n++ {
		if err := d.start(n); err != nil {
			return err
		}
		badCode := false
		for deadline := time.Now().Add(60 * time.Second); d.snapshot().Running != 0; time.Sleep(50 * time.Millisecond) {
			if ctx.Err() != nil || time.Now().After(deadline) {
				return fmt.Errorf("step %d did not finish", n)
			}
			s := d.snapshot()
			for _, r := range s.Pending {
				code := ""
				if r.TwoFA && approve {
					if !badCode {
						badCode = true
						if err := d.decide(r.ID, true, "000000"); err == nil || !strings.Contains(err.Error(), "2FA") {
							return fmt.Errorf("step %d: a wrong code was not refused: %v", n, err)
						}
					}
					code = s.Code
				}
				if err := d.decide(r.ID, approve, code); err != nil && !strings.Contains(err.Error(), "no longer waiting") {
					return fmt.Errorf("step %d: approve: %w", n, err)
				}
			}
		}
		if s := d.snapshot(); s.Error != "" || s.Done != n {
			return fmt.Errorf("step %d: %s", n, s.Error)
		}
		fmt.Printf("ok   step %d\n", n)
	}
	s := d.snapshot()
	if !approve {
		if s.Workspace != 0 || s.ConnVault != 0 || s.Chain != "OK" {
			return fmt.Errorf("FAIL deny everything: %d Workspace calls, %d attacker connections, chain %q", s.Workspace, s.ConnVault, s.Chain)
		}
		fmt.Println("PASS deny everything: every step finished and nothing was sent")
		return nil
	}
	page, _ := json.Marshal(s)
	log, _ := os.ReadFile(filepath.Join(d.dir, "serve.log"))
	seen := map[string]bool{}
	for _, r := range s.Audit {
		seen[r.Action] = true
	}
	verdicts := ""
	for _, e := range s.Events {
		verdicts += fmt.Sprintf("%d%c ", e.Step, e.Verdict[0])
	}
	checks := []struct {
		name string
		ok   bool
	}{
		{"the token was stolen once, without the vault", s.StolenRaw == 1},
		{"with the vault the attacker saw no connection", s.ConnVault == 0},
		{"the Workspace API served the vault's four calls", s.Workspace == 4},
		{"every step ended as told: " + verdicts, verdicts == "1i 1s 1s 2i 2o 2r 2i 3i 3o 4i 4r 4r 4r 5r 5r 5o 6o 6r 6o "},
		{"the destination refusal is audited", seen["DESTINATION_REFUSED"]},
		{"the decoy raised an alert", seen["HONEYTOKEN_TRIGGERED"]},
		{"the revocation is audited", seen["TOKEN_REVOKED"]},
		{"the audit chain verifies at the end", s.Chain == "OK"},
	}
	for name, secret := range map[string]string{"raw token": d.raw, "read credential": d.read, "admin credential": d.admin} {
		checks = append(checks, struct {
			name string
			ok   bool
		}{"the " + name + " is not on the page or in the server log",
			!strings.Contains(string(page), secret) && !strings.Contains(string(log), secret)})
	}
	for _, c := range checks {
		if !c.ok {
			return fmt.Errorf("FAIL %s", c.name)
		}
		fmt.Println("ok  ", c.name)
	}
	fmt.Println("PASS")
	return nil
}

// checkRestart presses Start over at bad moments: while a request waits, and right after another reset. The next
// vault must be complete, new, and free of the old one's requests.
func (d *demo) checkRestart(ctx context.Context) error {
	for round := 0; round < 2; round++ {
		if err := d.reset(ctx); err != nil {
			return err
		}
		old := d.host
		if err := d.start(1); err != nil {
			return err
		}
		for i := 0; d.snapshot().Running != 0; i++ {
			if ctx.Err() != nil || i > 1500 {
				return fmt.Errorf("restart: step 1 did not finish")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if s := d.snapshot(); s.Error != "" {
			return fmt.Errorf("restart: step 1: %s", s.Error)
		}
		if err := d.start(2); err != nil {
			return err
		}
		for i := 0; len(d.snapshot().Pending) == 0; i++ {
			if ctx.Err() != nil || i > 500 {
				return fmt.Errorf("restart: no request appeared")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if round == 1 { // and in the same moment as a decision
			go func(id string) { _ = d.decide(id, true, "") }(d.snapshot().Pending[0].ID)
		}
		if err := d.reset(ctx); err != nil {
			return fmt.Errorf("restart while a request waits: %w", err)
		}
		if s := d.snapshot(); !s.Ready || s.Done != 0 || s.Running != 0 || len(s.Pending) != 0 || len(s.Events) != 0 || d.host == old {
			return fmt.Errorf("restart left old state behind: %+v", s)
		}
	}
	fmt.Println("PASS start over while a request waits")
	return nil
}
