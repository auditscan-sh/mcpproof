// Package evidence handles Ed25519 signing keys, signed receipts, and the
// append-only decision log.
package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	SigningKeyFile    = "signing.key"
	SigningPubFile    = "signing.pub"
	CommitmentKeyFile = "commit.key"
)

// Signer holds the local Ed25519 receipt signing key.
type Signer struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	KeyID   string
}

// KeyID returns the short identifier derived from a public key.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return "k_" + hex.EncodeToString(h[:8])
}

// LoadOrCreateSigner loads the receipt signing key from dir, generating it if
// absent. Files are stored with private-key permissions where the OS supports
// them.
//
// The public key is derived from the loaded private key and checked against
// dir/signing.pub. A missing signing.pub is written; a mismatched or invalid
// signing.pub is an error rather than being silently ignored or overwritten,
// so signing and verification can never disagree about the key.
func LoadOrCreateSigner(dir string) (*Signer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("evidence: create state dir: %w", err)
	}
	privPath := filepath.Join(dir, SigningKeyFile)
	pubPath := filepath.Join(dir, SigningPubFile)
	data, err := os.ReadFile(privPath)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return nil, fmt.Errorf("evidence: generate key: %w", gerr)
		}
		der, merr := x509.MarshalPKCS8PrivateKey(priv)
		if merr != nil {
			return nil, fmt.Errorf("evidence: marshal private key: %w", merr)
		}
		privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		created, werr := writeAtomicExclusive(privPath, privPEM, 0o600)
		if werr != nil {
			return nil, werr
		}
		if created {
			data = privPEM
		} else {
			// Another process installed the private key first; use theirs.
			data, err = os.ReadFile(privPath)
			if err != nil {
				return nil, fmt.Errorf("evidence: read %s after create race: %w", privPath, err)
			}
		}
	} else if err != nil {
		return nil, fmt.Errorf("evidence: read %s: %w", privPath, err)
	}
	s, err := parsePrivateKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("evidence: %s: %w", privPath, err)
	}
	if err := ensureSigningPub(pubPath, s.Public); err != nil {
		return nil, err
	}
	return s, nil
}

// LoadSigner loads an existing receipt signing key without creating files or
// rewriting signing.pub. Used by export/checkpoint commands that must not have
// key-generation side effects.
func LoadSigner(dir string) (*Signer, error) {
	privPath := filepath.Join(dir, SigningKeyFile)
	pubPath := filepath.Join(dir, SigningPubFile)
	data, err := os.ReadFile(privPath)
	if err != nil {
		return nil, fmt.Errorf("evidence: read %s: %w", privPath, err)
	}
	s, err := parsePrivateKeyPEM(data)
	if err != nil {
		return nil, fmt.Errorf("evidence: %s: %w", privPath, err)
	}
	pubData, err := os.ReadFile(pubPath)
	if err != nil {
		return nil, fmt.Errorf("evidence: read %s: %w", pubPath, err)
	}
	onDisk, err := ParsePublicKeyPEM(pubData)
	if err != nil {
		return nil, fmt.Errorf("evidence: %s is not a valid public key matching %s: %w", pubPath, SigningKeyFile, err)
	}
	if subtle.ConstantTimeCompare(onDisk, s.Public) != 1 {
		return nil, fmt.Errorf("evidence: %s does not match the key derived from %s; refusing mismatched key material", pubPath, SigningKeyFile)
	}
	return s, nil
}

// ensureSigningPub makes sure pubPath exists and contains exactly the public
// key derived from the loaded private key.
func ensureSigningPub(pubPath string, pub ed25519.PublicKey) error {
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("evidence: marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	data, err := os.ReadFile(pubPath)
	if errors.Is(err, os.ErrNotExist) {
		if _, werr := writeAtomicExclusive(pubPath, pubPEM, 0o644); werr != nil {
			return werr
		}
		// Read back whatever is now on disk (our write or a concurrent creator's).
		data, err = os.ReadFile(pubPath)
		if err != nil {
			return fmt.Errorf("evidence: read %s: %w", pubPath, err)
		}
	} else if err != nil {
		return fmt.Errorf("evidence: read %s: %w", pubPath, err)
	}
	onDisk, err := ParsePublicKeyPEM(data)
	if err != nil {
		return fmt.Errorf("evidence: %s is not a valid public key matching %s: %w; refusing to use mismatched key material", pubPath, SigningKeyFile, err)
	}
	if subtle.ConstantTimeCompare(onDisk, pub) != 1 {
		return fmt.Errorf("evidence: %s (keyid %s) does not match the key derived from %s (keyid %s); refusing to use mismatched key material",
			pubPath, KeyID(onDisk), SigningKeyFile, KeyID(pub))
	}
	return nil
}

func parsePrivateKeyPEM(data []byte) (*Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS8 key: %w", err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an Ed25519 private key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("cannot derive public key")
	}
	return &Signer{Private: priv, Public: pub, KeyID: KeyID(pub)}, nil
}

// ParsePublicKeyPEM parses an Ed25519 public key in PKIX PEM form.
func ParsePublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("evidence: no PEM block in public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("evidence: parse public key: %w", err)
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("evidence: not an Ed25519 public key")
	}
	return pub, nil
}

// LoadPublicKeyFile reads a public key PEM file.
func LoadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePublicKeyPEM(data)
}

// LoadCommitmentKey reads an existing per-install commitment key from
// dir/commit.key without creating one.
func LoadCommitmentKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, CommitmentKeyFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("evidence: read %s: %w", path, err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("evidence: %s is not a valid 64-hex commitment key", path)
	}
	return key, nil
}

// LoadOrCreateCommitmentKey loads the per-install HMAC commitment key from
// dir/commit.key, generating a random 32-byte key if missing.
func LoadOrCreateCommitmentKey(dir string) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("evidence: create state dir: %w", err)
	}
	path := filepath.Join(dir, CommitmentKeyFile)
	if data, err := os.ReadFile(path); err == nil {
		key, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
		if decErr != nil || len(key) != 32 {
			return nil, fmt.Errorf("evidence: %s is not a valid 64-hex commitment key", path)
		}
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("evidence: read %s: %w", path, err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("evidence: generate commitment key: %w", err)
	}
	created, err := writeAtomicExclusive(path, []byte(hex.EncodeToString(key)+"\n"), 0o600)
	if err != nil {
		return nil, err
	}
	if created {
		return key, nil
	}
	// Another process created the key first; load and use the installed key.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("evidence: read %s after create race: %w", path, err)
	}
	existing, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
	if decErr != nil || len(existing) != 32 {
		return nil, fmt.Errorf("evidence: %s is not a valid 64-hex commitment key", path)
	}
	return existing, nil
}

// writeAtomicExclusive writes data to a uniquely named temp file in path's
// directory and installs it at path only if path does not already exist. It
// returns created=false (and no error) when another writer won the race. The
// temp file is always removed.
func writeAtomicExclusive(path string, data []byte, mode os.FileMode) (bool, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return false, err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return false, err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		os.Remove(name)
		return false, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return false, err
	}
	if err := os.Link(name, path); err != nil {
		os.Remove(name)
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		// Filesystems without hard links: fall back to an exclusive direct create.
		f, oerr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if oerr != nil {
			if errors.Is(oerr, os.ErrExist) {
				return false, nil
			}
			return false, err
		}
		if _, werr := f.Write(data); werr != nil {
			f.Close()
			os.Remove(path)
			return false, werr
		}
		if serr := f.Sync(); serr != nil {
			f.Close()
			os.Remove(path)
			return false, serr
		}
		if cerr := f.Close(); cerr != nil {
			os.Remove(path)
			return false, cerr
		}
		return true, nil
	}
	os.Remove(name)
	return true, nil
}
