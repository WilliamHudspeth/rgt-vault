package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/captoken"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/secfile"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/server"
)

// `rgt-vault captoken ...`: the ISSUER side of capability tokens (RGT-519).
//
//	keygen  makes an Ed25519 key pair: the private key (PKCS #8 PEM, 0600)
//	        stays with the harness; the public key (PKIX PEM) goes to every
//	        server as --harness-pubkey-file.
//	mint    signs one capability token: v3 (Ed25519) with --key, or v2
//	        (HMAC) with --hmac-key-file. The token is written to stdout and
//	        nowhere else; a summary without the token goes to stderr.
//
// Nothing here is used by `serve`: the server loads public keys only.

const (
	// defaultMintTTL is the lifetime of a minted token. Capability tokens
	// are single-use and should live minutes, not days.
	defaultMintTTL = 5 * time.Minute
	// maxMintTTL caps --ttl. A token is single-use per server process but
	// valid again after a restart until it expires, so keep it short.
	maxMintTTL = 24 * time.Hour
	// maxParamsJSON bounds --params-json.
	maxParamsJSON = 64 << 10
	// maxHMACKeyFile bounds --hmac-key-file.
	maxHMACKeyFile = 4 << 10
)

func newCapTokenCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "captoken",
		Short: "Issue capability tokens: make an Ed25519 key pair, mint v3 (Ed25519) or v2 (HMAC) tokens",
		Long: "The issuer (harness) side of capability tokens for POST /v1/capabilities/execute.\n\n" +
			"  rgt-vault captoken keygen --out-private harness.key --out-public harness.pub\n" +
			"  rgt-vault serve --harness-pubkey-file harness.pub ...\n" +
			"  rgt-vault captoken mint --key harness.key --agent A --capability secrets.echo\n\n" +
			"The server needs only the public key and cannot mint v3 tokens.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newCapTokenKeygenCmd(), newCapTokenMintCmd())
	return cmd
}

func newCapTokenKeygenCmd() *cobra.Command {
	var outPriv, outPub string
	var resume bool
	cmd := &cobra.Command{
		Use:   "keygen --out-private FILE --out-public FILE",
		Short: "Make an Ed25519 key pair for v3 capability tokens (private key 0600, never overwritten)",
		Long: "Make an Ed25519 key pair: the private key (PKCS #8 PEM, 0600) and the public key (PKIX PEM).\n" +
			"Neither file is ever overwritten. If keygen was killed between the two writes, only the\n" +
			"private key exists; run it again with --resume to write the missing public key from it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCapTokenKeygen(outPriv, outPub, resume, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVar(&resume, "resume", false, "finish an interrupted keygen: write the missing public key from the existing private key")
	cmd.Flags().StringVar(&outPriv, "out-private", "", "private key file to create (PKCS #8 PEM, mode 0600); keep it on the issuer only")
	cmd.Flags().StringVar(&outPub, "out-public", "", "public key file to create (PKIX PEM); give it to serve --harness-pubkey-file")
	_ = cmd.MarkFlagRequired("out-private")
	_ = cmd.MarkFlagRequired("out-public")
	return cmd
}

func runCapTokenKeygen(outPriv, outPub string, resume bool, out io.Writer) error {
	privPath, err := server.ExpandHome(outPriv)
	if err != nil {
		return err
	}
	pubPath, err := server.ExpandHome(outPub)
	if err != nil {
		return err
	}
	if a, b := filepath.Clean(privPath), filepath.Clean(pubPath); a == b {
		return errors.New("--out-private and --out-public must be different files")
	}
	exists := func(p string) (bool, error) {
		_, err := os.Lstat(p)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, os.ErrNotExist):
			return false, nil
		}
		return false, fmt.Errorf("%s: %w", p, err)
	}
	privExists, err := exists(privPath)
	if err != nil {
		return err
	}
	pubExists, err := exists(pubPath)
	if err != nil {
		return err
	}
	// RGT-546: serve and mint load the pair back through checks that refuse a
	// public key in a folder others can write to; check it BEFORE writing
	// anything, so a refusal leaves no file behind and a rerun is not blocked.
	if !privExists || !pubExists {
		if err := secfile.CheckNewEntryDir(filepath.Dir(pubPath)); err != nil {
			return fmt.Errorf("public key folder: serve would refuse a public key here: %w (nothing was created)", err)
		}
	}
	if resume {
		return resumeCapTokenKeygen(privPath, pubPath, privExists, pubExists, out)
	}
	switch {
	case privExists && !pubExists:
		return fmt.Errorf("%s already exists but %s does not: an interrupted keygen leaves only the private key. "+
			"Run it again with --resume to write the public key from it, or remove the private key to start over "+
			"(nothing was changed)", privPath, pubPath)
	case privExists || pubExists:
		p := privPath
		if !privExists {
			p = pubPath
		}
		return fmt.Errorf("%s already exists; not overwriting it (nothing was changed)", p)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generating key: %w", err)
	}
	defer wipeBytes(priv)
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("encoding private key: %w", err)
	}
	defer wipeBytes(privDER)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	defer wipeBytes(privPEM)
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("encoding public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// The private key: exclusive create, 0600 (Windows: owner+SYSTEM DACL),
	// in a directory nobody else can write to.
	if err := secfile.EnsureDir(filepath.Dir(privPath)); err != nil {
		return fmt.Errorf("private key directory: %w", err)
	}
	if err := secfile.CreateSecret(privPath, privPEM); err != nil {
		return fmt.Errorf("writing private key: %w", err)
	}
	if err := createPublicFile(pubPath, pubPEM); err != nil {
		_ = os.Remove(privPath) // we just created it; leave no half pair
		return err
	}

	// Read both back through the loaders serve and mint use, so a pair that
	// one of them would refuse is reported now.
	gotPriv, err := captoken.LoadEd25519PrivateKeyFile(privPath)
	if err != nil {
		return err
	}
	defer wipeBytes(gotPriv)
	gotPub, err := captoken.LoadEd25519PublicKeyFile(pubPath)
	if err != nil {
		return err
	}
	if !gotPub.Equal(gotPriv.Public()) || !gotPub.Equal(pub) {
		return errors.New("the written key pair does not match (nothing should change this; check the files)")
	}
	fmt.Fprintf(out, "Ed25519 key pair created (key id %s).\n", captoken.KeyID(pub))
	fmt.Fprintf(out, "  private key: %s  (0600; keep it on the issuer, never on the server)\n", privPath)
	fmt.Fprintf(out, "  public key:  %s  (serve --harness-pubkey-file %s)\n", pubPath, pubPath)
	return nil
}

// resumeCapTokenKeygen finishes a keygen that was killed between its two
// writes: the private key exists (and loads), the public key does not.
func resumeCapTokenKeygen(privPath, pubPath string, privExists, pubExists bool, out io.Writer) error {
	switch {
	case !privExists:
		return fmt.Errorf("--resume: %s does not exist; there is nothing to resume (run keygen without --resume)", privPath)
	case pubExists:
		return fmt.Errorf("--resume: %s already exists; not overwriting it (nothing was changed)", pubPath)
	}
	priv, err := captoken.LoadEd25519PrivateKeyFile(privPath)
	if err != nil {
		return err
	}
	defer wipeBytes(priv)
	pub := priv.Public().(ed25519.PublicKey)
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("encoding public key: %w", err)
	}
	if err := createPublicFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})); err != nil {
		return err
	}
	gotPub, err := captoken.LoadEd25519PublicKeyFile(pubPath)
	if err != nil {
		return err
	}
	if !gotPub.Equal(pub) {
		return errors.New("the written public key does not match the private key (nothing should change this; check the files)")
	}
	fmt.Fprintf(out, "Public key written from the existing private key (key id %s).\n", captoken.KeyID(pub))
	fmt.Fprintf(out, "  private key: %s\n  public key:  %s  (serve --harness-pubkey-file %s)\n", privPath, pubPath, pubPath)
	return nil
}

// createPublicFile creates path exclusively with mode 0644. A public key
// file must not be writable by group or others: whoever can replace it can
// mint tokens the server accepts.
func createPublicFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("public key directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G302 -- a public key; not writable by others
	if err != nil {
		return fmt.Errorf("writing public key: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("writing public key: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("writing public key: %w", err)
	}
	return f.Close()
}

type mintOptions struct {
	key, hmacKeyFile  string
	agent, capability string
	capabilityVersion int
	ttl               time.Duration
	paramsJSON        string
}

func newCapTokenMintCmd() *cobra.Command {
	var o mintOptions
	cmd := &cobra.Command{
		Use:   "mint (--key FILE | --hmac-key-file FILE) --agent A --capability C",
		Short: "Mint one capability token to stdout: v3 (Ed25519, --key) or v2 (HMAC, --hmac-key-file)",
		Long: "Mint one single-use capability token and print it to stdout (nothing else goes to stdout;\n" +
			"a summary without the token goes to stderr). Send it in the body of\n" +
			"POST /v1/capabilities/execute as \"capability_token\".\n\n" +
			"--key is the Ed25519 private key from `captoken keygen` (PKCS #8 PEM or a 32-byte seed;\n" +
			"refused unless the file is 0600 or stricter and owned by you or root). --hmac-key-file is the\n" +
			"shared v2 key given to serve --harness-key-file. --params-json is a JSON object file (\"-\" =\n" +
			"stdin) of context bindings the request's parameters must match.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runCapTokenMint(o, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	fs := cmd.Flags()
	fs.StringVar(&o.key, "key", "", "Ed25519 private key file: mint a v3 token")
	fs.StringVar(&o.hmacKeyFile, "hmac-key-file", "", "shared HMAC key file (serve --harness-key-file): mint a v2 token")
	fs.StringVar(&o.agent, "agent", "", "agent id the token is bound to (the caller's agent)")
	fs.StringVar(&o.capability, "capability", "", "capability the token authorizes, e.g. secrets.echo")
	fs.IntVar(&o.capabilityVersion, "capability-version", 1, "capability version")
	fs.DurationVar(&o.ttl, "ttl", defaultMintTTL, "token lifetime in whole seconds (at most 24h)")
	fs.StringVar(&o.paramsJSON, "params-json", "", "file with a JSON object of context bindings (\"-\" = stdin)")
	_ = cmd.MarkFlagRequired("agent")
	_ = cmd.MarkFlagRequired("capability")
	cmd.MarkFlagsMutuallyExclusive("key", "hmac-key-file")
	cmd.MarkFlagsOneRequired("key", "hmac-key-file")
	return cmd
}

func runCapTokenMint(o mintOptions, stdin io.Reader, stdout, stderr io.Writer) error {
	if o.ttl < time.Second || o.ttl > maxMintTTL || o.ttl%time.Second != 0 {
		return fmt.Errorf("--ttl must be whole seconds between 1s and %s", maxMintTTL)
	}
	bindings, err := readBindings(o.paramsJSON, stdin)
	if err != nil {
		return err
	}
	signer, verifier, version, err := mintKeys(o)
	if err != nil {
		return err
	}
	tok, err := signer.Sign(o.agent, o.capability, o.capabilityVersion, bindings, int(o.ttl/time.Second))
	if err != nil {
		return err
	}
	// Self-check with the matching verifier; also yields the safe token id.
	claims, err := verifier.Verify(tok)
	if err != nil {
		return fmt.Errorf("minted token does not verify: %w", err)
	}
	if _, err := fmt.Fprintln(stdout, tok); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "minted v%d capability token id %s for agent %q, capability %q v%d, expires %s\n",
		version, claims.TokenID, claims.AgentID, claims.Capability, claims.CapabilityVersion,
		time.Unix(claims.ExpiresAt, 0).UTC().Format(time.RFC3339))
	return nil
}

type tokenSigner interface {
	Sign(agentID, capability string, capabilityVersion int, contextBindings map[string]any, ttlSeconds int) (string, error)
}

// mintKeys loads the issuer key named by o and returns a signer and the
// verifier that checks its tokens.
func mintKeys(o mintOptions) (tokenSigner, captoken.TokenVerifier, int, error) {
	if o.key != "" {
		p, err := server.ExpandHome(o.key)
		if err != nil {
			return nil, nil, 0, err
		}
		priv, err := captoken.LoadEd25519PrivateKeyFile(p)
		if err != nil {
			return nil, nil, 0, err
		}
		defer wipeBytes(priv) // the signer keeps its own copy
		s, err := captoken.NewEd25519Signer(priv, "")
		if err != nil {
			return nil, nil, 0, err
		}
		v, err := captoken.NewEd25519Verifier(map[string]ed25519.PublicKey{s.KeyID(): s.PublicKey()})
		if err != nil {
			return nil, nil, 0, err
		}
		return s, v, captoken.TokenFormatVersionEd25519, nil
	}
	p, err := server.ExpandHome(o.hmacKeyFile)
	if err != nil {
		return nil, nil, 0, err
	}
	raw, err := secfile.OpenSecret(p, secfile.Options{MaxSize: maxHMACKeyFile})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("HMAC key file: %w", err)
	}
	defer wipeBytes(raw)
	key := bytes.TrimSpace(raw)
	if len(key) == 0 {
		return nil, nil, 0, fmt.Errorf("HMAC key file %s is empty", p)
	}
	h, err := captoken.NewHMACTokenVerifier(key) // copies the key
	if err != nil {
		return nil, nil, 0, fmt.Errorf("HMAC key: %w", err)
	}
	return h, h, captoken.TokenFormatVersion, nil
}

// readBindings reads --params-json: a JSON object (numbers kept exact),
// with no duplicate keys at any depth and nothing after it.
func readBindings(path string, stdin io.Reader) (map[string]any, error) {
	if path == "" {
		return nil, nil
	}
	var r io.Reader
	if path == "-" {
		r = stdin
	} else {
		p, err := server.ExpandHome(path)
		if err != nil {
			return nil, err
		}
		f, err := os.Open(p) // #nosec G304 -- operator-supplied path
		if err != nil {
			return nil, fmt.Errorf("--params-json: %w", err)
		}
		defer f.Close()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxParamsJSON+1))
	if err != nil {
		return nil, fmt.Errorf("--params-json: %w", err)
	}
	if len(raw) > maxParamsJSON {
		return nil, fmt.Errorf("--params-json: more than %d bytes", maxParamsJSON)
	}
	if err := checkNoDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("--params-json: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, errors.New("--params-json: must be a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("--params-json: data after the JSON object")
	}
	return m, nil
}

// checkNoDuplicateKeys refuses a JSON document in which any object repeats
// a key: a decoder would silently keep the last one, so the token would
// bind something other than what the file seems to say.
func checkNoDuplicateKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var walk func() error
	walk = func() error {
		t, err := dec.Token()
		if err != nil {
			return errors.New("must be a JSON object")
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return errors.New("must be a JSON object")
				}
				key, _ := k.(string)
				if seen[key] {
					return fmt.Errorf("duplicate key %q", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token() // '}'
			return err
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token() // ']'
			return err
		}
		return nil
	}
	return walk()
}

func wipeBytes(b []byte) { clear(b) }
