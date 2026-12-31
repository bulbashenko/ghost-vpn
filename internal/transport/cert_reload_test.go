package transport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A renewed certificate must be served without a restart, and a half-written
// renewal must not break the listener.
func TestListenReloadsCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	age := 10 * time.Second
	writeFile := func(path, block string, der []byte) {
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: block, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		age -= time.Second // distinct times even on a coarse filesystem clock
		if err := os.Chtimes(path, time.Time{}, time.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	writeKey := func(c tls.Certificate) {
		der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(keyFile, "PRIVATE KEY", der)
	}

	oldCert, newCert := selfSignedCert(t), selfSignedCert(t)
	writeFile(certFile, "CERTIFICATE", oldCert.Certificate[0])
	writeKey(oldCert)

	ln, err := Listen(&ListenerConfig{ListenAddr: "127.0.0.1:0", CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = conn.(*tls.Conn).Handshake()
				conn.Close()
			}()
		}
	}()
	served := func() []byte {
		conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].Raw
	}

	if !bytes.Equal(served(), oldCert.Certificate[0]) {
		t.Fatal("wrong certificate before renewal")
	}
	writeFile(certFile, "CERTIFICATE", newCert.Certificate[0])
	if !bytes.Equal(served(), oldCert.Certificate[0]) {
		t.Fatal("wrong certificate while the key is not renewed yet")
	}
	writeKey(newCert)
	if !bytes.Equal(served(), newCert.Certificate[0]) {
		t.Fatal("renewed certificate is not served")
	}
}
