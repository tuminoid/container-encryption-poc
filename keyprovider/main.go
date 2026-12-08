// poc-keyprovider is an ocicrypt keyprovider for the POC, standard library
// only. It wraps and unwraps the layer key options in one of two modes:
//
//	poc-keyprovider kms <kms-dir> <log-file>
//	    AES-256-GCM under a 32-byte key <kms-dir>/<key-id>.key, standing in for
//	    a KMS; a missing key file is a KMS outage. Encrypt with
//	    --encryption-key provider:poc:<key-id>.
//	poc-keyprovider rsa <key-dir> <log-file>
//	    A key set: the options sealed once with AES-256-GCM, the AES key
//	    wrapped with RSA-OAEP SHA-256 to every <key-dir>/<key-id>.pub given,
//	    one --encryption-key provider:rsa:<key-id> each. Unwrapping needs the
//	    <key-dir>/<key-id>.key of any one of them.
//	poc-keyprovider delivery-key <dir>
//	    Writes an RSA 3072 delivery key pair, delivery.key and delivery.pub,
//	    unless it exists, and prints delivery.pub.
//	poc-keyprovider deliver <delivery.pub> <key-file>
//	    Prints <key-file> wrapped to the delivery public key, bound to its
//	    key ID, the file name without .key.
//	poc-keyprovider serve kms|rsa <key-dir> <tls-dir> <address> [<delivery-dir>]
//	    The mode's unwrap as the ocicrypt gRPC KeyProviderService, over TLS
//	    1.3 with a required client certificate: <tls-dir> holds server.crt,
//	    server.key and ca.crt, the CA of the client certificates. With a
//	    delivery directory, every <key-id>.key in <key-dir> is a delivered
//	    key, unwrapped with <delivery-dir>/delivery.key when used. Logs to
//	    stdout, with the client certificate's common name.
//
// The protocol is JSON on stdin and stdout, field names from ocicrypt
// keywrap/keyprovider/keyprovider.go; in serve mode the same JSON travels as
// the bytes field of the gRPC messages in utils/keyprovider/keyprovider.proto.
// Every call that parses appends one line to the log: the operation, the
// valid key IDs,
// the names of the decryption parameters ocicrypt passed in, with a SHA-256
// prefix of each private key, never key material, and the error of a failed
// call.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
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
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	pemRSAPublic  = "PUBLIC KEY"
	pemRSAPrivate = "PRIVATE KEY"
	// deliveryID is the key ID of the delivery key in a delivered key.
	deliveryID = "delivery"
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

// recipient is the content key wrapped to one RSA key.
type recipient struct {
	KeyID string `json:"kid"`
	Key   []byte `json:"key"`
}

// wrapped is the annotation, and a delivered key. kms names one key ID; rsa
// and a delivered key seal once and wrap the content key in Keys, per key
// ID.
type wrapped struct {
	KeyID      string      `json:"kid,omitempty"`
	Nonce      []byte      `json:"nonce"`
	Ciphertext []byte      `json:"ciphertext"`
	Keys       []recipient `json:"keys,omitempty"`
}

func (w wrapped) keyIDs() []string {
	if w.KeyID != "" {
		return []string{w.KeyID}
	}
	ids := make([]string, 0, len(w.Keys))
	for _, r := range w.Keys {
		ids = append(ids, r.KeyID)
	}
	return ids
}

// mode wraps with the key material in a directory and unwraps with the
// contents of a <key-id>.key file. name is the provider name in the ocicrypt
// keyprovider configuration; set modes take several key IDs at once.
type mode struct {
	name        string
	set         bool
	unavailable string
	wrap        func(dir string, ids []string, opts []byte) (wrapped, error)
	unwrap      func(key []byte, id string, w wrapped) ([]byte, error)
}

var modes = map[string]mode{
	"kms": {name: "poc", unavailable: "KMS unavailable", wrap: kmsWrap, unwrap: kmsUnwrap},
	"rsa": {name: "rsa", set: true, wrap: rsaWrap, unwrap: rsaUnwrap},
}

// keyStore reads <dir>/<key-id>.key; with a delivery directory the file is a
// delivered key, unwrapped with the delivery key.
type keyStore struct {
	dir, delivery string
}

func (s keyStore) load(id string) ([]byte, error) {
	data, err := readKey(s.dir, id)
	if err != nil || s.delivery == "" {
		return data, err
	}
	der, err := readPEM(filepath.Join(s.delivery, "delivery.key"), pemRSAPrivate)
	if err != nil {
		return nil, errors.New("delivery key unavailable")
	}
	priv, err := rsaPrivate(der)
	if err != nil {
		return nil, err
	}
	var w wrapped
	if err := json.Unmarshal(data, &w); err != nil {
		return nil, fmt.Errorf("delivered key %s: %w", id, err)
	}
	key, err := open(priv, deliveryID, w, []byte(id))
	if err != nil {
		return nil, fmt.Errorf("delivered key %s: %w", id, err)
	}
	return key, nil
}

var keyID = regexp.MustCompile(`^[a-z0-9-]+$`)

// readKey reads <dir>/<id>.key; the error names the key, not the path.
func readKey(dir, id string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(dir, id+".key"))
	return data, noPath("key "+id, err)
}

// noPath returns err without the file path, which the caller replaces by
// what, so errors sent to clients name no server path.
func noPath(what string, err error) error {
	var pe *fs.PathError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("no %s", what)
	case errors.As(err, &pe):
		return fmt.Errorf("%s: %w", what, pe.Err)
	}
	return err
}

const usage = "usage: poc-keyprovider kms|rsa <key-dir> <log-file> |" +
	" delivery-key <dir> | deliver <delivery.pub> <key-file> |" +
	" serve kms|rsa <key-dir> <tls-dir> <address> [<delivery-dir>]"

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fail(errors.New(usage))
	}
	var err error
	switch {
	case args[0] == "serve" && (len(args) == 5 || len(args) == 6):
		m, ok := modes[args[1]]
		if !ok {
			fail(fmt.Errorf("unknown mode %q", args[1]))
		}
		ks := keyStore{dir: args[2]}
		if len(args) == 6 {
			ks.delivery = args[5]
		}
		err = serve(m, ks, args[3], args[4])
	case args[0] == "delivery-key" && len(args) == 2:
		err = deliveryKey(args[1])
	case args[0] == "deliver" && len(args) == 3:
		err = deliver(args[1], args[2])
	case len(args) == 3:
		m, ok := modes[args[0]]
		if !ok {
			fail(fmt.Errorf("unknown mode %q", args[0]))
		}
		var in input
		if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
			fail(fmt.Errorf("protocol input: %w", err))
		}
		var out any
		if out, err = run(m, keyStore{dir: args[1]}, args[2], "", in); err == nil {
			err = json.NewEncoder(os.Stdout).Encode(out)
		}
	default:
		err = errors.New(usage)
	}
	if err != nil {
		fail(err)
	}
}

// run handles one protocol call and logs it; client names the caller in the
// log.
func run(m mode, ks keyStore, logFile, client string, in input) (any, error) {
	ids, out, err := call(m, ks, in)
	logCall(logFile, client, in.Op, ids, in.KeyUnwrapParams.Dc.Parameters, err)
	return out, err
}

// validIDs returns the key IDs that may name a file, and an error for the
// first that may not.
func validIDs(ids []string) ([]string, error) {
	for i, id := range ids {
		if !keyID.MatchString(id) {
			return ids[:i], fmt.Errorf("invalid key ID %q", id)
		}
	}
	return ids, nil
}

// call runs one protocol call; it returns the key IDs to log.
func call(m mode, ks keyStore, in input) ([]string, any, error) {
	switch in.Op {
	case "keywrap":
		raw := in.KeyWrapParams.Ec.Parameters[m.name]
		if len(raw) == 0 || (!m.set && len(raw) != 1) {
			return nil, nil, fmt.Errorf("keywrap: exactly one key ID expected, provider:%s:<key-id>", m.name)
		}
		names := make([]string, len(raw))
		for i, id := range raw {
			names[i] = string(id)
		}
		ids, err := validIDs(names)
		if err != nil {
			return ids, nil, err
		}
		w, err := m.wrap(ks.dir, ids, in.KeyWrapParams.OptsData)
		if err != nil {
			return ids, nil, err
		}
		annotation, err := json.Marshal(w)
		if err != nil {
			return ids, nil, err
		}
		return ids, map[string]any{"keywrapresults": map[string][]byte{"annotation": annotation}}, nil
	case "keyunwrap":
		var w wrapped
		if err := json.Unmarshal(in.KeyUnwrapParams.Annotation, &w); err != nil {
			return nil, nil, fmt.Errorf("keyunwrap: annotation: %w", err)
		}
		ids, err := validIDs(w.keyIDs())
		if err != nil {
			return ids, nil, fmt.Errorf("keyunwrap: %w", err)
		}
		if len(ids) == 0 {
			return nil, nil, errors.New("keyunwrap: no key ID in the annotation")
		}
		// The first key ID whose key this side holds.
		var key []byte
		var id string
		for _, c := range ids {
			k, e := ks.load(c)
			if e == nil {
				id, key, err = c, k, nil
				break
			}
			if err == nil {
				err = e
			}
		}
		if key == nil {
			if len(ids) > 1 {
				err = fmt.Errorf("no key for any of the %d key IDs: %w", len(ids), err)
			}
			if m.unavailable != "" {
				err = fmt.Errorf("%s: %w", m.unavailable, err)
			}
			return ids, nil, fmt.Errorf("keyunwrap: %w", err)
		}
		opts, err := m.unwrap(key, id, w)
		if err != nil {
			return []string{id}, nil, fmt.Errorf("keyunwrap: %w", err)
		}
		return []string{id}, map[string]any{"keyunwrapresults": map[string][]byte{"optsdata": opts}}, nil
	}
	return nil, nil, fmt.Errorf("unknown op %q", in.Op)
}

func kmsWrap(dir string, ids []string, opts []byte) (wrapped, error) {
	id := ids[0]
	key, err := readKey(dir, id)
	if err != nil {
		return wrapped{}, fmt.Errorf("KMS unavailable: %w", err)
	}
	aead, err := gcm(key, id)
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

func kmsUnwrap(key []byte, id string, w wrapped) ([]byte, error) {
	aead, err := gcm(key, id)
	if err != nil {
		return nil, err
	}
	if len(w.Nonce) != aead.NonceSize() {
		return nil, errors.New("malformed annotation: nonce length")
	}
	return aead.Open(nil, w.Nonce, w.Ciphertext, []byte(id))
}

// gcm is AES-256-GCM under a 32-byte key.
func gcm(key []byte, id string) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("key %q: want 32 bytes, got %d", id, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func rsaWrap(dir string, ids []string, opts []byte) (wrapped, error) {
	pubs := make([]*rsa.PublicKey, len(ids))
	for i, id := range ids {
		pub, err := rsaPublic(filepath.Join(dir, id+".pub"))
		if err != nil {
			return wrapped{}, err
		}
		pubs[i] = pub
	}
	return seal(ids, pubs, opts, nil)
}

func rsaUnwrap(key []byte, id string, w wrapped) ([]byte, error) {
	der, err := decodePEM(key, id+".key", pemRSAPrivate)
	if err != nil {
		return nil, err
	}
	priv, err := rsaPrivate(der)
	if err != nil {
		return nil, err
	}
	return open(priv, id, w, nil)
}

// seal encrypts plaintext once under a fresh AES-256 key and wraps that key
// with RSA-OAEP SHA-256 to each public key, labelled with its key ID.
func seal(ids []string, pubs []*rsa.PublicKey, plaintext, ad []byte) (wrapped, error) {
	cek := make([]byte, 32)
	if _, err := rand.Read(cek); err != nil {
		return wrapped{}, err
	}
	aead, err := gcm(cek, "content")
	if err != nil {
		return wrapped{}, err
	}
	w := wrapped{Nonce: make([]byte, aead.NonceSize())}
	if _, err := rand.Read(w.Nonce); err != nil {
		return wrapped{}, err
	}
	w.Ciphertext = aead.Seal(nil, w.Nonce, plaintext, ad)
	for i, id := range ids {
		k, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pubs[i], cek, []byte(id))
		if err != nil {
			return wrapped{}, fmt.Errorf("key %q: %w", id, err)
		}
		w.Keys = append(w.Keys, recipient{KeyID: id, Key: k})
	}
	return w, nil
}

// open unwraps the content key wrapped for id and decrypts.
func open(priv *rsa.PrivateKey, id string, w wrapped, ad []byte) ([]byte, error) {
	for _, r := range w.Keys {
		if r.KeyID != id {
			continue
		}
		cek, err := rsa.DecryptOAEP(sha256.New(), nil, priv, r.Key, []byte(id))
		if err != nil {
			return nil, err
		}
		aead, err := gcm(cek, "content")
		if err != nil {
			return nil, err
		}
		if len(w.Nonce) != aead.NonceSize() {
			return nil, errors.New("malformed annotation: nonce length")
		}
		return aead.Open(nil, w.Nonce, w.Ciphertext, ad)
	}
	return nil, fmt.Errorf("not wrapped for key %q", id)
}

func rsaPublic(path string) (*rsa.PublicKey, error) {
	der, err := readPEM(path, pemRSAPublic)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an RSA public key", path)
	}
	return pub, nil
}

func rsaPrivate(der []byte) (*rsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	priv, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA private key")
	}
	return priv, nil
}

// deliveryKey makes the delivery key pair once and prints its public key.
func deliveryKey(dir string) error {
	priv, pubPath := filepath.Join(dir, "delivery.key"), filepath.Join(dir, "delivery.pub")
	if _, err := os.Stat(priv); err != nil {
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return err
		}
		pub, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: pemRSAPublic, Bytes: pub}), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(priv, pem.EncodeToMemory(&pem.Block{Type: pemRSAPrivate, Bytes: der}), 0o600); err != nil {
			return err
		}
	}
	pub, err := os.ReadFile(pubPath)
	if err == nil {
		_, err = os.Stdout.Write(pub)
	}
	return err
}

// deliver prints a key file wrapped to the delivery public key.
func deliver(pubPath, keyFile string) error {
	id := strings.TrimSuffix(filepath.Base(keyFile), ".key")
	if !keyID.MatchString(id) {
		return fmt.Errorf("invalid key ID %q", id)
	}
	pub, err := rsaPublic(pubPath)
	if err != nil {
		return err
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	w, err := seal([]string{deliveryID}, []*rsa.PublicKey{pub}, key, []byte(id))
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(w)
}

func readPEM(path, typ string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return decodePEM(data, path, typ)
}

func decodePEM(data []byte, name, typ string) ([]byte, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != typ {
		return nil, fmt.Errorf("%s: not a %s PEM block", name, typ)
	}
	return block.Bytes, nil
}

// gRPC methods of the ocicrypt KeyProviderService the service answers, and
// the protocol operation each carries. Nodes only unwrap: WrapKey is not
// served, so a client certificate cannot encrypt under the service's keys.
var grpcOps = map[string]string{
	"/keyprovider.KeyProviderService/UnWrapKey": "keyunwrap",
}

// serve runs a mode as a gRPC service. gRPC is HTTP/2 with length-prefixed
// messages and the status in trailers; the request and response messages
// each hold one bytes field, number 1, with the protocol JSON. Handshake
// errors, such as a refused client certificate, are logged.
func serve(m mode, ks keyStore, tlsDir, addr string) error {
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
		// Also bounds the TLS handshake of a peer that sends nothing.
		ReadHeaderTimeout: 10 * time.Second,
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
			out, err := grpcCall(m, ks, op, r.TLS.PeerCertificates[0].Subject.CommonName, r.Body)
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
	log.Printf("serving the ocicrypt KeyProviderService, provider %s, on %s", m.name, addr)
	return srv.ListenAndServeTLS("", "")
}

// grpcCall decodes one framed request message, runs the protocol operation
// and returns the framed response message.
func grpcCall(m mode, ks keyStore, op, client string, body io.Reader) ([]byte, error) {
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
	out, err := run(m, ks, "/dev/stdout", "client="+client, in)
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
func logCall(logFile, client, op string, ids []string, params map[string][][]byte, callErr error) {
	if op != "keywrap" && op != "keyunwrap" {
		op = "unknown-op"
	}
	names := make([]string, 0, len(params))
	for name, values := range params {
		if !keyID.MatchString(name) {
			name = "invalid"
		}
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
	line := fmt.Sprintf("%s kid=%s dc=[%s]", op, strings.Join(ids, ","), strings.Join(names, " "))
	if callErr != nil {
		line += fmt.Sprintf(" failed: %q", callErr.Error())
	}
	fmt.Fprintln(f, line)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "poc-keyprovider:", err)
	os.Exit(1)
}
