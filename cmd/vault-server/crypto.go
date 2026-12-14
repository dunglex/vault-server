package main

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
)

func (s *server) encrypt(plaintext []byte) (string, error) {
	return encryptWithAEAD(s.aead, plaintext)
}

func (s *server) decrypt(encoded string) ([]byte, error) {
	return decryptWithAEAD(s.aead, encoded)
}

func (s *server) encryptSecret(plaintext []byte) (string, error) {
	return encryptWithAEAD(s.secretsAEAD, plaintext)
}

func (s *server) decryptSecret(encoded string) ([]byte, error) {
	return decryptWithAEAD(s.secretsAEAD, encoded)
}

func encryptWithAEAD(aead cipher.AEAD, plaintext []byte) (string, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, plaintext, nil)
	return base64.RawStdEncoding.EncodeToString(sealed), nil
}

func decryptWithAEAD(aead cipher.AEAD, encoded string) ([]byte, error) {
	sealed, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, fmt.Errorf("invalid ciphertext")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	return aead.Open(nil, nonce, ciphertext, nil)
}
