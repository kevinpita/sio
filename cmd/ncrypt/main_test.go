package main

import (
	"testing"

	"github.com/minio/sio"
	"github.com/stretchr/testify/assert"
)

func TestCipherSuites(t *testing.T) {
	// Valor esperado: la salida de -list. AES256 es AES-256 GCM y C20P1305 es
	// ChaCha20 Poly1305. Sin -cipher, sio elige el cifrado.
	tests := []struct {
		name string
		flag string
		want []byte
	}{
		{"default", "", []byte{}},
		{"AES256", "AES256", []byte{sio.AES_GCM}},
		{"C20P1305", "C20P1305", []byte{sio.CHACHA20_POLY1305}},
	}
	original := cipherFlag
	t.Cleanup(func() { cipherFlag = original })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cipherFlag = tt.flag
			assert.Equal(t, tt.want, cipherSuites())
		})
	}
}
