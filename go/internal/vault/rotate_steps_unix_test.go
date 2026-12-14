//go:build unix

package vault

// RGT-562: kill -9 at every labelled step of RotateMaster, RotateDEK and
// Open's recovery, for the file and the keyring provider, with a stale handle
// (opened before everything) rotating afterwards. 13 steps x 2 providers x
// holder master/DEK (TPM: plus the kill points inside its install, each followed by six concurrent opens). After each: the vault re-opens WITHOUT the
// operator's restore-previous step (the window between the provider's switch
// and the write of the new keychain is closed by wrapping first), loses no
// secret, and both rotations still work.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/providers"
)

const envStepPhase = "RGT_STEP_PHASE"

// stepKind returns k, with the provider built so that the process kills itself
// at the step of the provider's own rotation that phase names: "prevonly"
// (inside the switch, before the old secret is gone) and "afterswitch" (right
// after the provider holds the new secret); any other phase leaves k alone.
func stepKind(dir string, k provKind, phase string) provKind {
	if phase != "prevonly" && phase != "afterswitch" && !strings.HasPrefix(phase, "install") &&
		!strings.HasPrefix(phase, "backup") && !strings.HasPrefix(phase, "backed") {
		return k
	}
	switch k.name {
	case "tpm":
		// The three blobs are renamed one by one: die before the first rename
		// ("prevonly": the install is recorded, nothing replaced), after the n-th
		// ("installN"), or after all of them, recorded complete ("afterswitch").
		// "backupN" is inside the backup of the N-th blob (before it is linked to its
		// backup name), "backedN" after the backup and before the rename.
		at := map[string]int{"prevonly": 0, "afterswitch": -1, "install1": 1, "install2": 2, "install3": 3,
			"backup1": 100, "backup2": 101, "backed1": 200, "backed2": 201}[phase]
		return tpmKind(func(n int) {
			if n == at {
				selfKill()
			}
		})
	case "file":
		return provKind{"file", func(t testing.TB, d string) MasterProvider {
			p := k.mk(t, d)
			fp := p.(*providers.FileProvider)
			if phase == "prevonly" {
				fp.BeforeKeyReplace = selfKill // .prev written, key not replaced
			} else {
				fp.AfterKeyReplace = selfKill // key replaced, nothing else done
			}
			return p
		}}
	case "dpapi":
		return dpapiKind(func(p *dpapiLike) {
			if phase == "prevonly" {
				p.BeforeRename = selfKill
			} else {
				p.AfterRename = selfKill
			}
		})
	default:
		return provKind{"keyring", func(t testing.TB, d string) MasterProvider {
			p := k.mk(t, d).(*providers.KeyringProvider)
			be := dirKeyring(filepath.Join(dir, "fake-keyring"))
			own := be.OwnSet
			be.OwnSet = func(service, account, value string) error {
				isPrev := strings.HasSuffix(account, ":prev")
				if phase == "afterswitch" && !isPrev { // the active entry switched
					err := own(service, account, value)
					selfKill()
					return err
				}
				err := own(service, account, value)
				if phase == "prevonly" && isPrev {
					selfKill() // :prev written, the active entry not yet switched
				}
				return err
			}
			p.Backend = be
			return p
		}}
	}
}

func TestRotateStepsHelper(t *testing.T) {
	dir := os.Getenv(envRTDir)
	phase := os.Getenv(envStepPhase)
	if dir == "" || phase == "" {
		t.Skip("helper only")
	}
	k := stepKind(dir, rtKind(os.Getenv(envRTKind)), phase)
	op := os.Getenv(envRTOp)
	if phase == "recover" {
		testRecoverBeforeInstall = selfKill
	}
	h, err := openRetry(dir, k, 8*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(3)
	}
	switch phase {
	case "newwritten":
		h.testAfterNewWritten = func() error { selfKill(); return nil }
	case "zswitch":
		// Another rotation (a child, killed at precommit) switches the provider
		// after this one read the old master and before its transaction.
		h.testBeforeRotationTx = func() {
			if killed, e := runStepChild(dir, rtKind(os.Getenv(envRTKind)), "precommit", "master"); !killed {
				fmt.Fprintln(os.Stderr, "interfering rotation not killed:", e)
				os.Exit(5)
			}
		}
		h.testAfterNewWritten = func() error { selfKill(); return nil }
	case "precommit":
		h.testMasterPreCommit = func() error { selfKill(); return nil }
	case "swap":
		h.testBeforeSwap = func() error { selfKill(); return nil }
	case "rename":
		h.testAfterRename = selfKill
	case "rewrite":
		h.testRewriteRow = func(n int) error {
			if n == 2 {
				selfKill()
			}
			return nil
		}
	case "discard":
		h.testAfterDiscard = selfKill
	}
	if op == "open" { // the recovery happened in the open above
		fmt.Fprintln(os.Stderr, "open returned (not killed)")
		os.Exit(4)
	}
	err = runOp(h, op)
	fmt.Fprintln(os.Stderr, "op returned (not killed):", err)
	os.Exit(4)
}

func runStepChild(dir string, k provKind, phase, op string) (killed bool, stderr string) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestRotateStepsHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), rtEnv(dir, k, envStepPhase+"="+phase, envRTOp+"="+op)...)
	var eb bytes.Buffer
	cmd.Stderr = &eb
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return true, eb.String()
		}
	}
	return false, eb.String()
}

func TestRotateKillAtEveryStep(t *testing.T) {
	if os.Getenv(envRTDir) != "" {
		t.Skip()
	}
	type step struct{ pre, preOp, phase, op string }
	steps := []step{
		{"", "", "prevonly", "master"},     // provider: old key kept as .prev, key file not yet replaced
		{"", "", "backup1", "master"},      // TPM: inside the backup of the first blob (before its link)
		{"", "", "backed1", "master"},      // TPM: first blob backed up, not renamed
		{"", "", "backup2", "master"},      // TPM: inside the backup of the second blob
		{"", "", "backed2", "master"},      // TPM: second blob backed up, not renamed
		{"", "", "install1", "master"},     // TPM: first blob renamed
		{"", "", "install2", "master"},     // TPM: second blob renamed
		{"", "", "install3", "master"},     // TPM: all renamed, install not yet recorded complete
		{"", "", "afterswitch", "master"},  // provider holds the new secret (TPM: install recorded complete)
		{"", "", "newwritten", "master"},   // .new wrapped under the NEW master, provider not yet switched
		{"", "", "precommit", "master"},    // provider switched, epoch not committed
		{"", "", "swap", "master"},         // epoch committed, not renamed
		{"", "", "rename", "master"},       // renamed, not yet confirmed
		{"", "", "rewrite", "dek"},         // inside the DEK rewrite transaction
		{"", "", "swap", "dek"},            // DEK: committed, not renamed
		{"", "", "rename", "dek"},          // DEK: renamed
		{"swap", "dek", "recover", "open"}, // Open completing a DEK rotation, before its rename
		{"swap", "master", "recover", "open"},
		{"precommit", "master", "recover", "open"},
		{"rewrite", "dek", "discard", "dek"}, // a rotation that removed a leftover .new
		{"rewrite", "dek", "discard", "master"},
	}
	reps := rtRounds(1)
	for r := 0; r < reps; r++ {
		for _, k := range append(realProviders(), dpapiKind(nil), tpmKind(nil)) {
			for _, st := range steps {
				if (strings.HasPrefix(st.phase, "install") || strings.HasPrefix(st.phase, "backup") ||
					strings.HasPrefix(st.phase, "backed")) && k.name != "tpm" {
					continue // kill points inside the TPM provider's three-blob install
				}
				for _, holderOp := range []string{"master", "dek"} {
					label := fmt.Sprintf("%s %s:%s>%s@%s holder=%s", k.name, st.pre, st.preOp, st.op, st.phase, holderOp)
					dir := t.TempDir()
					seeded := seedVault(t, dir, k, 6)
					holder := mustOpenReal(t, dir, k) // the stale handle, in this process
					if st.pre != "" {
						if killed, e := runStepChild(dir, k, st.pre, st.preOp); !killed {
							t.Fatalf("%s: the pre-step was not killed: %s", label, e)
						}
					}
					if killed, e := runStepChild(dir, k, st.phase, st.op); !killed {
						t.Fatalf("%s: the step was not killed (seam not reached?): %s", label, strings.TrimSpace(e))
					}
					// Several processes open the vault at once while it needs recovery.
					for _, err := range concurrentOpens(t, dir, k, 6) {
						t.Errorf("%s: concurrent open after the kill: %v", label, err)
					}
					herr := runOp(holder, holderOp)
					_ = holder.Close()
					if herr != nil && strings.Contains(herr.Error(), "Rollback attack") {
						t.Errorf("%s: the stale handle's refusal says rollback attack: %v", label, herr)
					}
					verifyRT(t, dir, k, seeded, label)
				}
			}
		}
	}
}

// concurrentOpens opens the vault n times at once and returns the errors.
func concurrentOpens(t *testing.T, dir string, k provKind, n int) []error {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []error
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := openReal(t, dir, k)
			if err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
				return
			}
			_ = v.Close()
		}()
	}
	wg.Wait()
	return errs
}
