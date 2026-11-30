// A separate, dependency-free module: the demo helpers (mock upstream, TOTP
// code, free port) use only the standard library and are not part of the
// rgt-vault module, so nothing here can change go/go.mod or go/go.sum.
module rgt-demo-kit

go 1.26
