package memwipe

import "testing"

func TestWipeZeroesEveryByte(t *testing.T) {
	b := []byte{1, 2, 3, 4, 5}
	Wipe(b)
	for i, c := range b {
		if c != 0 {
			t.Fatalf("byte %d = %d after Wipe, want 0", i, c)
		}
	}
}

func TestWipeOnlyTouchesTheSlice(t *testing.T) {
	b := []byte{1, 2, 3, 4, 5}
	Wipe(b[1:3])
	want := []byte{1, 0, 0, 4, 5}
	for i := range b {
		if b[i] != want[i] {
			t.Fatalf("b = %v, want %v", b, want)
		}
	}
}

func TestWipeNilAndEmpty(t *testing.T) {
	Wipe(nil)
	Wipe([]byte{})
	WipeAll(nil, []byte{})
}

func TestWipeAll(t *testing.T) {
	a, b := []byte{1, 2}, []byte{3}
	WipeAll(a, nil, b)
	if a[0]|a[1]|b[0] != 0 {
		t.Fatalf("WipeAll left data: %v %v", a, b)
	}
}
