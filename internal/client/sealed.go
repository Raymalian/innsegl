// SPDX-License-Identifier: Apache-2.0

package client

// Secrets sealed by the hardware store (ADR-0100).
//
// The machine key cannot be copied off a Mac (RM-357). Two files beside it
// could: the device proof, which alone gets a certificate for the
// installation from the core, and the proxy CA's key. Where there is a
// hardware store the client service keeps both sealed by a key that store
// holds: the file on disk opens only on the machine that sealed it.
//
// seal.se is the store's handle to the sealing key, a key of its own and
// not the machine key: the machine key is replaced at a re-enrolment, and
// what was sealed must still open. A sealed file is one PEM block; a file
// that is not one is a plain secret from before, or from a machine with no
// hardware store, and is read as it always was.
//
// What this does not do: a program running as the same user on the same
// machine can ask the store to open a sealed file, as it can ask it to sign
// with the machine key. The store asks for no user presence, because the
// service runs unattended.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
)

const (
	// sealedPEMType is a sealed file's one PEM block.
	sealedPEMType = "INNSEGL SEALED SECRET"
	// sealKeyPEMType is seal.se's one PEM block: the store's handle.
	sealKeyPEMType = "INNSEGL SECURE ENCLAVE SEALING KEY"
)

// errSealedElsewhere is a sealed file this machine's hardware store cannot
// open: it was sealed on another machine, or by a key the store no longer
// has, or this build has no hardware store.
var errSealedElsewhere = errors.New("sealed by a hardware key store that is not this machine's")

// sealKey seals and opens with a key the hardware store holds.
type sealKey interface {
	seal(plain []byte) ([]byte, error)
	open(sealed []byte) ([]byte, error)
}

// sealedBytes is the sealed content of a file's bytes, and whether the
// file is a sealed one at all.
func sealedBytes(data []byte) ([]byte, bool) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != sealedPEMType {
		return nil, false
	}
	return block.Bytes, true
}

// fileSealed reports whether the file at path is a sealed one.
func fileSealed(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	_, sealed := sealedBytes(data)
	return sealed
}

// sealedOrPlain is plain as a sealed file's bytes where this process can
// seal: there is a hardware store and the process is the user's own (root,
// as `connect` under sudo is, cannot ask the user's store). Otherwise, and
// when the store refuses, it is plain itself: the service seals the file
// when it starts.
func sealedOrPlain(p Paths, plain []byte) []byte {
	if hardwareVault == nil || os.Geteuid() == 0 {
		return plain
	}
	text, err := sealBytes(p, plain)
	if err != nil {
		return plain
	}
	return text
}

// loadSealKey opens the sealing key seal.se names.
func loadSealKey(p Paths) (sealKey, error) {
	text, err := os.ReadFile(p.SealKey)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(text)
	if block == nil || block.Type != sealKeyPEMType {
		return nil, fmt.Errorf("%s holds no %s block", p.SealKey, sealKeyPEMType)
	}
	return hardwareVault.loadSealKey(block.Bytes)
}

// openSecret is the secret in a file's bytes: opened by the hardware store
// when the file is sealed, and the bytes themselves when it is not.
func openSecret(p Paths, data []byte) ([]byte, error) {
	sealed, ok := sealedBytes(data)
	if !ok {
		return data, nil
	}
	if hardwareVault == nil {
		return nil, fmt.Errorf("%w: this innsegl has no hardware key store (not macOS, or built without cgo)", errSealedElsewhere)
	}
	k, err := loadSealKey(p)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errSealedElsewhere, err)
	}
	plain, err := k.open(sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errSealedElsewhere, err)
	}
	return plain, nil
}

// readSecret is the secret the file at path holds, sealed or not.
func readSecret(p Paths, path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return openSecret(p, data)
}

// sealKeyFor is the sealing key, made at first use. A seal.se that cannot
// be opened is replaced only when nothing sealed depends on it: after a
// restore onto another machine and a new enrolment, when the secrets there
// are new and plain.
func sealKeyFor(p Paths, sealedFiles ...string) (sealKey, error) {
	k, err := loadSealKey(p)
	if err == nil {
		return k, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		for _, f := range sealedFiles {
			if data, rerr := os.ReadFile(f); rerr == nil {
				if _, sealed := sealedBytes(data); sealed {
					return nil, fmt.Errorf("the sealing key cannot be opened, and %s is sealed by it: %w", f, err)
				}
			}
		}
	}
	replacing := !errors.Is(err, fs.ErrNotExist)
	_, handle, err := hardwareVault.newSealKey()
	if err != nil {
		return nil, err
	}
	if replacing {
		// Nothing sealed depends on the one there: it gives way.
		text := pem.EncodeToMemory(&pem.Block{Type: sealKeyPEMType, Bytes: handle})
		if err = writeFileAtomic(p.SealKey, text, 0o600); err != nil {
			return nil, fmt.Errorf("writing the sealing key's handle: %w", err)
		}
	} else if _, err = installSealKey(p, handle); err != nil {
		return nil, err
	}
	// Always the key the file names: another process may have written its
	// own first, and what is sealed must open from the file.
	return loadSealKey(p)
}

// installSealKey writes handle as seal.se unless one is already there. It
// reports whether it wrote. Two processes that both found none end with
// one: the link fails for the second, which then uses the first's.
func installSealKey(p Paths, handle []byte) (bool, error) {
	tmp, err := os.CreateTemp(p.Dir, ".seal.se.*")
	if err != nil {
		return false, err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	text := pem.EncodeToMemory(&pem.Block{Type: sealKeyPEMType, Bytes: handle})
	if _, err = tmp.Write(text); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, 0o600)
	}
	if err != nil {
		return false, fmt.Errorf("writing the sealing key's handle: %w", err)
	}
	if err = os.Link(name, p.SealKey); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("writing the sealing key's handle: %w", err)
	}
	return true, nil
}

// sealFile seals the plain secret at path in place. It reports whether the
// file is sealed when it returns. Nothing is written that was not first
// opened again and found equal: a file is never traded for one that does
// not open. No hardware store, or no file, is not an error.
func sealFile(p Paths, path string) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) || hardwareVault == nil {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, sealed := sealedBytes(data); sealed {
		return true, nil
	}
	text, err := sealBytes(p, data)
	if err != nil {
		return false, err
	}
	if err = writeFileAtomic(path, text, 0o600); err != nil {
		return false, err
	}
	return true, nil
}

// sealBytes is plain as a sealed file's bytes.
func sealBytes(p Paths, plain []byte) ([]byte, error) {
	k, err := sealKeyFor(p, p.RecoveryKey, p.ProxyCAKey)
	if err != nil {
		return nil, err
	}
	sealed, err := k.seal(plain)
	if err != nil {
		return nil, err
	}
	back, err := k.open(sealed)
	if err != nil || !bytes.Equal(back, plain) {
		return nil, fmt.Errorf("what the %s sealed does not open again: %w", hardwareVault.name(), err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: sealedPEMType, Bytes: sealed}), nil
}

// keepSealed seals the secret at path and logs why not when it could not:
// the plain file stays in use, and sealing is never why a service does not
// start.
func (s *Server) keepSealed(what, path string) {
	if _, err := sealFile(s.paths, path); err != nil {
		s.log.Printf("%s stays a plain file (%s, 0600): the %s did not seal it: %v", what, path, hardwareVault.name(), err)
	}
}

// loadSealedKey reads an EC private key from a file that may be sealed.
func loadSealedKey(p Paths, path string) (*ecdsa.PrivateKey, error) {
	text, err := readSecret(p, path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(text)
	if block == nil {
		return nil, fmt.Errorf("%s holds no PEM key", path)
	}
	return x509.ParseECPrivateKey(block.Bytes)
}
