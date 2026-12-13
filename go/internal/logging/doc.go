// Package logging provides a hardened, stdlib-only structured JSON logger
// built on log/slog for the Go line of rgt-vault (ASVS V7 / RGT-247, RGT-409,
// RGT-415, RGT-428).
//
// Properties enforced on every record:
//   - Single-line JSON output with UTC RFC3339Nano timestamps and stable keys
//     ("time", "level", "msg", plus typed domain field constants).
//   - Key- and value-based credential scrubbing across top-level attributes,
//     slog groups, WithAttrs/WithGroup chains, maps, http.Header, slices,
//     structs, raw byte slices, and error strings (bearer tokens, secret
//     values, master/DEK keys, capability tokens, TOTP codes and URIs,
//     Authorization/Cookie headers, and URL userinfo passwords).
//   - Control-character encoding across messages, keys, and string values
//     (\r, \n, \t, ESC/ANSI sequences, C0/DEL, Unicode C1, line/paragraph
//     separators, and BiDi override characters) so untrusted inputs cannot
//     forge log lines or hijack operator terminals.
//
// Adoption (RGT-512): `rgt-vault serve` builds a logger from this package (text on
// stderr, plus JSON lines in a FileWriter with --log-file), installs it as the
// slog default, and the runtime packages log through For/AsLogf, so every line
// passes the Redactor. SIGHUP reopens the file (FileWriter.Reopen).
package logging
