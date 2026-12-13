package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
)

// terminalIO is the seam of the interactive prompt: tests replace it with a
// fake terminal; production reads the real console.
type terminalIO struct {
	// isTerminal reports whether in is an interactive terminal.
	isTerminal func(in io.Reader) bool
	// readSecret prints prompt to out, reads one line from in WITHOUT echoing
	// it and returns the line without its line ending. When ctx is cancelled
	// (Ctrl-C / SIGTERM: main swallows the signal into the context) it
	// restores the terminal and returns errPromptCancelled.
	readSecret func(ctx context.Context, in io.Reader, out io.Writer, prompt string) (string, error)
	// readLine prints prompt to out and reads one visible line from in; it
	// too returns errPromptCancelled when ctx is cancelled first.
	readLine func(ctx context.Context, in io.Reader, out io.Writer, prompt string) (string, error)
}

// errPromptCancelled is the answer to Ctrl-C or SIGTERM at a prompt: exit code
// 130, and never an approval (the caller changes nothing).
var errPromptCancelled = &exitError{code: 130, msg: "cancelled; nothing was changed"}

// readCancellable runs read in a goroutine and returns errPromptCancelled as
// soon as ctx is done. The goroutine stays blocked in its read, and may take
// one more keystroke from the input, until the process exits: that is safe only
// because every caller returns errPromptCancelled up to main, which exits 130
// at once. A caller that carried on after a cancellation would have to drain or
// close the reader first. read must not leave terminal state behind that only
// its return would undo: the caller restores it itself.
//
// Cancellation wins: an answer that arrives together with the cancellation is
// dropped (a "y" is not an approval once Ctrl-C was pressed).
func readCancellable(ctx context.Context, read func() (string, error)) (string, error) {
	if ctx == nil {
		return read()
	}
	if ctx.Err() != nil {
		return "", errPromptCancelled
	}
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := read()
		ch <- result{line, err}
	}()
	select {
	case r := <-ch:
		if ctx.Err() != nil {
			return "", errPromptCancelled
		}
		return r.line, r.err
	case <-ctx.Done():
		return "", errPromptCancelled
	}
}

var term = terminalIO{isTerminal: stdinIsTerminal, readSecret: readSecretNoEcho, readLine: readLineVisible}

// readLineVisible reads one line a byte at a time, so it never consumes what
// a following no-echo prompt (the TOTP code) is going to read.
func readLineVisible(ctx context.Context, in io.Reader, out io.Writer, prompt string) (string, error) {
	_, _ = io.WriteString(out, prompt)
	return readCancellable(ctx, func() (string, error) { return readLineBytes(in) })
}

func readLineBytes(in io.Reader) (string, error) {
	var sb strings.Builder
	var b [1]byte
	for sb.Len() <= maxSecretLine {
		n, err := in.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return strings.TrimRight(sb.String(), "\r"), nil
			}
			sb.WriteByte(b[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && sb.Len() > 0 {
				return sb.String(), nil
			}
			return "", err
		}
	}
	return "", errors.New("input too long")
}

// maxSecretLine bounds what a prompt accepts (a TOTP code is 6-8 digits).
const maxSecretLine = 128

func stdinIsTerminal(in io.Reader) bool {
	f, ok := in.(*os.File)
	return ok && isTerminal(f)
}

// readSecretNoEcho reads one line from the terminal in with echo switched
// off, and restores the terminal on every path.
func readSecretNoEcho(ctx context.Context, in io.Reader, out io.Writer, prompt string) (string, error) {
	f, ok := in.(*os.File)
	if !ok {
		return "", errors.New("not a terminal")
	}
	restore, err := disableEcho(f)
	if err != nil {
		return "", err
	}
	defer restore()
	_, _ = io.WriteString(out, prompt)
	defer func() { _, _ = io.WriteString(out, "\n") }()
	line, err := readCancellable(ctx, func() (string, error) {
		return bufio.NewReaderSize(f, 512).ReadString('\n')
	})
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) > maxSecretLine {
		return "", errors.New("input too long")
	}
	return line, nil
}
