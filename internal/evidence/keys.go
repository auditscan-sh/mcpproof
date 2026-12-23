// Package evidence handles Ed25519 signing keys, signed receipts, and the
// append-only decision log.
package evidence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
func LoadOrCreateSigner(dir string) (*Signer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("evidence: create state dir: %w", err)
	}
	privPath := filepath.Join(dir, SigningKeyFile)
	pubPath := filepath.Join(dir, SigningPubFile)
	if data, err := os.ReadFile(privPath); err == nil {
		s, err := parsePrivateKeyPEM(data)
		if err != nil {
			return nil, fmt.Errorf("evidence: %s: %w", privPath, err)
		}
		return s, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("evidence: read %s: %w", privPath, err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("evidence: generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("evidence: marshal private key: %w", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("evidence: marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	if err := writeAtomic(privPath, privPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeAtomic(pubPath, pubPEM, 0o644); err != nil {
		return nil, err
	}
	return &Signer{Private: priv, Public: pub, KeyID: KeyID(pub)}, nil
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
	if err := writeAtomic(path, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}
