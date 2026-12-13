// Package memwipe is the one place secret buffers are zeroed (RGT-515).
//
// It is a leaf package (it imports only the standard library) so that kdf,
// keychain, providers, vault and server can all use it without an import
// cycle.
//
// What it does and does not do. Wipe overwrites the bytes of the slice it is
// given, and nothing else. Go cannot promise more:
//
//   - Copies made earlier (append, string(b), json.Marshal, a bufio or
//     io.Reader buffer) are different buffers that Wipe never sees. Heap
//     objects do not move, but a growing goroutine stack is copied and the
//     old stack stays behind as garbage.
//   - Converting to a string copies and the string is immutable: it cannot be
//     wiped. Keep secrets as []byte for as long as possible.
//   - Libraries keep their own state: crypto/aes expands the key into a
//     schedule inside the cipher value, x/crypto/hkdf keeps its pseudo-random
//     key inside the reader, argon2 fills a big block matrix. None of that is
//     reachable from here. The expanded schedule dies with the cipher value
//     and is erased only when the allocator reuses the memory.
//   - Swap, hibernation images and core dumps are not covered: see the
//     serve hardening (prctl PR_SET_DUMPABLE, LimitCORE, MemorySwapMax).
//
// So Wipe shrinks the window in which a secret sits in memory; it is not a
// guarantee. The research behind it is docs/research/go-memory-hygiene.md.
package memwipe

import "runtime"

// Wipe overwrites every byte of b with zero. It is a no-op for a nil or
// empty slice. runtime.KeepAlive keeps the compiler from treating the stores
// as dead because b is not read afterwards.
func Wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

// WipeAll wipes each of the given slices.
func WipeAll(bufs ...[]byte) {
	for _, b := range bufs {
		Wipe(b)
	}
}
