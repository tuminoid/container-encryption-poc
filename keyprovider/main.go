// poc-keyprovider is an ocicrypt keyprovider for the POC, standard library
// only. It wraps and unwraps the layer key options in one of two modes:
//
//	poc-keyprovider kms <kms-dir> <log-file>
//	    AES-256-GCM under a 32-byte key <kms-dir>/<key-id>.key, standing in for
//	    a KMS; a missing key file is a KMS outage. Encrypt with
//	    --encryption-key provider:poc:<key-id>.
//	poc-keyprovider pq <key-dir> <log-file>
//	    HPKE (RFC 9180) with the X-Wing hybrid KEM, ML-KEM-768 plus X25519.
//	    Wrapping needs only <key-dir>/<key-id>.pub, unwrapping
//	    <key-dir>/<key-id>.key. Encrypt with --encryption-key provider:pq:<key-id>.
//	poc-keyprovider keygen <key-dir> <key-id>
//	    Writes an X-Wing key pair for the pq mode, unless it exists.
//
// The protocol is JSON on stdin and stdout, field names from ocicrypt
// keywrap/keyprovider/keyprovider.go. Every call appends one line to the log:
// the operation, the key ID and the names of the decryption parameters
// ocicrypt passed in, with a SHA-256 prefix of each private key, never key
// material.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	pemPublic  = "XWING PUBLIC KEY"
	pemPrivate = "XWING PRIVATE KEY"
)

type cryptoConfig struct {
	Parameters map[string][][]byte `json:"Parameters"`
}

type input struct {
	Op            string `json:"op"`
	KeyWrapParams struct {
		Ec       cryptoConfig `json:"ec"`
		OptsData []byte       `json:"optsdata"`
	} `json:"keywrapparams"`
	KeyUnwrapParams struct {
		Dc         cryptoConfig `json:"dc"`
		Annotation []byte       `json:"annotation"`
	} `json:"keyunwrapparams"`
}

// wrapped is the annotation. Nonce is empty in pq mode: the HPKE ciphertext
// carries the encapsulated key.
type wrapped struct {
	KeyID      string `json:"kid"`
	Nonce      []byte `json:"nonce,omitempty"`
	Ciphertext []byte `json:"ciphertext"`
}

// mode wraps and unwraps with the key material in a directory. name is the
// provider name in the ocicrypt keyprovider configuration.
type mode struct {
	name   string
	wrap   func(dir, id string, opts []byte) (wrapped, error)
	unwrap func(dir string, w wrapped) ([]byte, error)
}

var modes = map[string]mode{
	"kms": {"poc", kmsWrap, kmsUnwrap},
	"pq":  {"pq", pqWrap, pqUnwrap},
}

var keyID = regexp.MustCompile(`^[a-z0-9-]+$`)

func main() {
	if len(os.Args) != 4 {
		fail(errors.New("usage: poc-keyprovider kms|pq <key-dir> <log-file> | keygen <key-dir> <key-id>"))
	}
	if os.Args[1] == "keygen" {
		if err := keygen(os.Args[2], os.Args[3]); err != nil {
			fail(err)
		}
		return
	}
	m, ok := modes[os.Args[1]]
	if !ok {
		fail(fmt.Errorf("unknown mode %q", os.Args[1]))
	}
	var in input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fail(fmt.Errorf("protocol input: %w", err))
	}
	out, err := run(m, os.Args[2], os.Args[3], in)
	if err != nil {
		fail(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fail(err)
	}
}

func run(m mode, dir, logFile string, in input) (any, error) {
	switch in.Op {
	case "keywrap":
		ids := in.KeyWrapParams.Ec.Parameters[m.name]
		if len(ids) != 1 {
			return nil, fmt.Errorf("keywrap: exactly one key ID expected, provider:%s:<key-id>", m.name)
		}
		id := string(ids[0])
		logCall(logFile, in.Op, id, nil)
		if !keyID.MatchString(id) {
			return nil, fmt.Errorf("invalid key ID %q", id)
		}
		w, err := m.wrap(dir, id, in.KeyWrapParams.OptsData)
		if err != nil {
			return nil, err
		}
		annotation, err := json.Marshal(w)
		if err != nil {
			return nil, err
		}
		return map[string]any{"keywrapresults": map[string][]byte{"annotation": annotation}}, nil
	case "keyunwrap":
		var w wrapped
		if err := json.Unmarshal(in.KeyUnwrapParams.Annotation, &w); err != nil {
			return nil, fmt.Errorf("keyunwrap: annotation: %w", err)
		}
		logCall(logFile, in.Op, w.KeyID, in.KeyUnwrapParams.Dc.Parameters)
		if !keyID.MatchString(w.KeyID) {
			return nil, fmt.Errorf("invalid key ID %q", w.KeyID)
		}
		opts, err := m.unwrap(dir, w)
		if err != nil {
			return nil, fmt.Errorf("keyunwrap: %w", err)
		}
		return map[string]any{"keyunwrapresults": map[string][]byte{"optsdata": opts}}, nil
	}
	return nil, fmt.Errorf("unknown op %q", in.Op)
}

func kmsWrap(dir, id string, opts []byte) (wrapped, error) {
	aead, err := kmsKey(dir, id)
	if err != nil {
		return wrapped{}, err
	}
	w := wrapped{KeyID: id, Nonce: make([]byte, aead.NonceSize())}
	if _, err := rand.Read(w.Nonce); err != nil {
		return wrapped{}, err
	}
	w.Ciphertext = aead.Seal(nil, w.Nonce, opts, []byte(id))
	return w, nil
}

func kmsUnwrap(dir string, w wrapped) ([]byte, error) {
	aead, err := kmsKey(dir, w.KeyID)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, w.Nonce, w.Ciphertext, []byte(w.KeyID))
}

// kmsKey loads the AES-256 key for a key ID. A missing file stands for an
// unreachable KMS.
func kmsKey(dir, id string) (cipher.AEAD, error) {
	key, err := os.ReadFile(filepath.Join(dir, id+".key"))
	if err != nil {
		return nil, fmt.Errorf("KMS unavailable: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("KMS key %q: want 32 bytes, got %d", id, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// The HPKE suite of the pq mode. The info string binds the wrap to the key ID.
var (
	kem  = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA256()
	aead = hpke.AES256GCM()
)

func info(id string) []byte { return []byte("container-encryption-poc pq " + id) }

func pqWrap(dir, id string, opts []byte) (wrapped, error) {
	raw, err := readPEM(filepath.Join(dir, id+".pub"), pemPublic)
	if err != nil {
		return wrapped{}, err
	}
	pub, err := kem.NewPublicKey(raw)
	if err != nil {
		return wrapped{}, err
	}
	ct, err := hpke.Seal(pub, kdf, aead, info(id), opts)
	if err != nil {
		return wrapped{}, err
	}
	return wrapped{KeyID: id, Ciphertext: ct}, nil
}

func pqUnwrap(dir string, w wrapped) ([]byte, error) {
	raw, err := readPEM(filepath.Join(dir, w.KeyID+".key"), pemPrivate)
	if err != nil {
		return nil, err
	}
	priv, err := kem.NewPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	return hpke.Open(priv, kdf, aead, info(w.KeyID), w.Ciphertext)
}

func keygen(dir, id string) error {
	if !keyID.MatchString(id) {
		return fmt.Errorf("invalid key ID %q", id)
	}
	priv, pubPath := filepath.Join(dir, id+".key"), filepath.Join(dir, id+".pub")
	if _, err := os.Stat(priv); err == nil {
		return nil
	}
	k, err := kem.GenerateKey()
	if err != nil {
		return err
	}
	raw, err := k.Bytes()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: pemPublic, Bytes: k.PublicKey().Bytes()})
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		return err
	}
	return os.WriteFile(priv, pem.EncodeToMemory(&pem.Block{Type: pemPrivate, Bytes: raw}), 0o600)
}

func readPEM(path, typ string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != typ {
		return nil, fmt.Errorf("%s: not a %s PEM block", path, typ)
	}
	return block.Bytes, nil
}

// logCall records what ocicrypt handed to the provider. Private keys are
// identified by a SHA-256 prefix only.
func logCall(logFile, op, id string, params map[string][][]byte) {
	names := make([]string, 0, len(params))
	for name, values := range params {
		entry := fmt.Sprintf("%s=%d", name, len(values))
		if name == "privkeys" {
			for _, v := range values {
				sum := sha256.Sum256(v)
				entry += ":sha256:" + hex.EncodeToString(sum[:8])
			}
		}
		names = append(names, entry)
	}
	sort.Strings(names)
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s kid=%s dc=[%s]\n", op, id, strings.Join(names, " "))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "poc-keyprovider:", err)
	os.Exit(1)
}
