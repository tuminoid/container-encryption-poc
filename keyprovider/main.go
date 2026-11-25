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
//	poc-keyprovider serve <kms-dir> <tls-dir> <address>
//	    The kms mode's unwrap as the ocicrypt gRPC KeyProviderService, over
//	    TLS 1.3 with a required client certificate: <tls-dir> holds server.crt,
//	    server.key and ca.crt, the CA of the client certificates. Logs to
//	    stdout, with the client certificate's common name.
//
// The protocol is JSON on stdin and stdout, field names from ocicrypt
// keywrap/keyprovider/keyprovider.go; in serve mode the same JSON travels as
// the bytes field of the gRPC messages in utils/keyprovider/keyprovider.proto.
// Every call appends one line to the log: the operation, the key ID and the
// names of the decryption parameters ocicrypt passed in, with a SHA-256
// prefix of each private key, never key material.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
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
	if len(os.Args) == 5 && os.Args[1] == "serve" {
		fail(serve(os.Args[2], os.Args[3], os.Args[4]))
	}
	if len(os.Args) != 4 {
		fail(errors.New("usage: poc-keyprovider kms|pq <key-dir> <log-file> | keygen <key-dir> <key-id> | serve <kms-dir> <tls-dir> <address>"))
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
	out, err := run(m, os.Args[2], os.Args[3], "", in)
	if err != nil {
		fail(err)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		fail(err)
	}
}

// run handles one protocol call; client names the caller in the log.
func run(m mode, dir, logFile, client string, in input) (any, error) {
	switch in.Op {
	case "keywrap":
		ids := in.KeyWrapParams.Ec.Parameters[m.name]
		if len(ids) != 1 {
			return nil, fmt.Errorf("keywrap: exactly one key ID expected, provider:%s:<key-id>", m.name)
		}
		id := string(ids[0])
		logCall(logFile, client, in.Op, id, nil)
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
		logCall(logFile, client, in.Op, w.KeyID, in.KeyUnwrapParams.Dc.Parameters)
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

// gRPC methods of the ocicrypt KeyProviderService the service answers, and
// the protocol operation each carries. Nodes only unwrap: WrapKey is not
// served, so a client certificate cannot encrypt under the KMS key.
var grpcOps = map[string]string{
	"/keyprovider.KeyProviderService/UnWrapKey": "keyunwrap",
}

// serve runs the kms mode as a gRPC service. gRPC is HTTP/2 with
// length-prefixed messages and the status in trailers; the request and
// response messages each hold one bytes field, number 1, with the protocol
// JSON. Handshake errors, such as a refused client certificate, are logged.
func serve(dir, tlsDir, addr string) error {
	cert, err := tls.LoadX509KeyPair(filepath.Join(tlsDir, "server.crt"), filepath.Join(tlsDir, "server.key"))
	if err != nil {
		return err
	}
	ca, err := os.ReadFile(filepath.Join(tlsDir, "ca.crt"))
	if err != nil {
		return err
	}
	clients := x509.NewCertPool()
	if !clients.AppendCertsFromPEM(ca) {
		return errors.New("ca.crt: no certificate")
	}
	srv := &http.Server{
		Addr:     addr,
		ErrorLog: log.New(os.Stdout, "", 0),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			ClientCAs:    clients,
			ClientAuth:   tls.RequireAndVerifyClientCert,
			MinVersion:   tls.VersionTLS13,
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			op, ok := grpcOps[r.URL.Path]
			if !ok || r.ProtoMajor != 2 || r.Method != http.MethodPost {
				http.Error(w, "not a KeyProviderService call", http.StatusNotFound)
				return
			}
			out, err := grpcCall(dir, op, r.TLS.PeerCertificates[0].Subject.CommonName, r.Body)
			w.Header().Set("Content-Type", "application/grpc")
			if err != nil {
				// Trailers-only response: the status travels in the headers.
				w.Header().Set("Grpc-Status", "13")
				w.Header().Set("Grpc-Message", strings.ReplaceAll(err.Error(), "%", "%25"))
				return
			}
			w.Header().Set("Trailer", "Grpc-Status")
			_, _ = w.Write(out)
			w.Header().Set("Grpc-Status", "0")
		}),
	}
	log.SetOutput(os.Stdout)
	log.Printf("serving the ocicrypt KeyProviderService on %s", addr)
	return srv.ListenAndServeTLS("", "")
}

// grpcCall decodes one framed request message, runs the protocol operation
// and returns the framed response message.
func grpcCall(dir, op, client string, body io.Reader) ([]byte, error) {
	frame, err := io.ReadAll(io.LimitReader(body, 1<<20))
	if err != nil {
		return nil, err
	}
	if len(frame) < 5 || frame[0] != 0 || int(binary.BigEndian.Uint32(frame[1:5])) != len(frame)-5 {
		return nil, errors.New("expected one uncompressed gRPC message")
	}
	msg := frame[5:]
	if len(msg) == 0 || msg[0] != 0x0a {
		return nil, errors.New("expected field 1, bytes")
	}
	n, l := binary.Uvarint(msg[1:])
	if l <= 0 || n != uint64(len(msg)-1-l) {
		return nil, errors.New("malformed field 1")
	}
	var in input
	if err := json.Unmarshal(msg[1+l:], &in); err != nil {
		return nil, fmt.Errorf("protocol input: %w", err)
	}
	if in.Op != op {
		return nil, fmt.Errorf("operation %q on the %s method", in.Op, op)
	}
	out, err := run(modes["kms"], dir, "/dev/stdout", "client="+client, in)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	resp := binary.AppendUvarint([]byte{0x0a}, uint64(len(data)))
	resp = append(resp, data...)
	return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(resp))), resp...), nil
}

// logCall records what ocicrypt handed to the provider. Private keys are
// identified by a SHA-256 prefix only.
func logCall(logFile, client, op, id string, params map[string][][]byte) {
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
	if client != "" {
		op = client + " " + op
	}
	fmt.Fprintf(f, "%s kid=%s dc=[%s]\n", op, id, strings.Join(names, " "))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "poc-keyprovider:", err)
	os.Exit(1)
}
