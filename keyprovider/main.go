// poc-keyprovider is an ocicrypt keyprovider for the POC: a command that
// wraps and unwraps the layer key options with AES-256-GCM, using key files in
// a directory that stands in for a KMS. A missing key file is a KMS outage.
//
// usage: poc-keyprovider <kms-dir> <log-file>
//
// The protocol is JSON on stdin and stdout, field names from ocicrypt
// keywrap/keyprovider/keyprovider.go. Encrypt with
// --encryption-key provider:poc:<key-id>; the key is <kms-dir>/<key-id>.key,
// 32 bytes. Every call appends one line to the log: the operation, the key ID
// and the names of the decryption parameters ocicrypt passed in, with a
// SHA-256 prefix of each private key, never key material.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// The provider name in the ocicrypt keyprovider configuration.
const provider = "poc"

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

type wrapped struct {
	KeyID      string `json:"kid"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

var keyID = regexp.MustCompile(`^[a-z0-9-]+$`)

func main() {
	if len(os.Args) != 3 {
		fail(errors.New("usage: poc-keyprovider <kms-dir> <log-file>"))
	}
	var in input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fail(fmt.Errorf("protocol input: %w", err))
	}
	out, err := run(os.Args[1], os.Args[2], in)
	if err != nil {
		fail(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fail(err)
	}
}

func run(kms, logFile string, in input) (any, error) {
	switch in.Op {
	case "keywrap":
		ids := in.KeyWrapParams.Ec.Parameters[provider]
		if len(ids) != 1 {
			return nil, errors.New("keywrap: exactly one key ID expected, provider:poc:<key-id>")
		}
		w := wrapped{KeyID: string(ids[0])}
		logCall(logFile, in.Op, w.KeyID, nil)
		aead, err := kmsKey(kms, w.KeyID)
		if err != nil {
			return nil, err
		}
		w.Nonce = make([]byte, aead.NonceSize())
		if _, err := rand.Read(w.Nonce); err != nil {
			return nil, err
		}
		w.Ciphertext = aead.Seal(nil, w.Nonce, in.KeyWrapParams.OptsData, []byte(w.KeyID))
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
		aead, err := kmsKey(kms, w.KeyID)
		if err != nil {
			return nil, err
		}
		opts, err := aead.Open(nil, w.Nonce, w.Ciphertext, []byte(w.KeyID))
		if err != nil {
			return nil, fmt.Errorf("keyunwrap: %w", err)
		}
		return map[string]any{"keyunwrapresults": map[string][]byte{"optsdata": opts}}, nil
	}
	return nil, fmt.Errorf("unknown op %q", in.Op)
}

// kmsKey loads the AES-256 key for a key ID. A missing file stands for an
// unreachable KMS.
func kmsKey(kms, id string) (cipher.AEAD, error) {
	if !keyID.MatchString(id) {
		return nil, fmt.Errorf("invalid key ID %q", id)
	}
	key, err := os.ReadFile(filepath.Join(kms, id+".key"))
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
