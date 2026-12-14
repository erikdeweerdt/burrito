package datastore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
)

func writeSelfSignedCert(t *testing.T, dir string) (string, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("failed to marshal key: %v", err)
	}

	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatalf("failed to write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatalf("failed to write key: %v", err)
	}
	return certPath, keyPath
}

func TestStartTLS_AbsolutePaths(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedCert(t, dir)
	if !filepath.IsAbs(certPath) || !filepath.IsAbs(keyPath) {
		t.Fatalf("expected absolute paths, got %q and %q", certPath, keyPath)
	}

	e := echo.New()
	e.GET("/healthz", handleHealthz)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addrCh := make(chan net.Addr, 1)
	errCh := make(chan error, 1)
	sc := echo.StartConfig{
		Address:          "127.0.0.1:0",
		HideBanner:       true,
		HidePort:         true,
		ListenerAddrFunc: func(addr net.Addr) { addrCh <- addr },
	}
	go func() {
		errCh <- startTLS(ctx, sc, e, certPath, keyPath)
	}()

	var addr net.Addr
	select {
	case addr = <-addrCh:
	case err := <-errCh:
		t.Fatalf("startTLS failed before listening: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for TLS listener")
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("failed to read cert: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("failed to add self-signed cert to pool")
	}

	for _, tc := range []struct {
		name       string
		protoMajor int
	}{
		{name: "HTTP/1.1", protoMajor: 1},
		{name: "HTTP/2", protoMajor: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{
				Transport: &http.Transport{
					TLSClientConfig:   &tls.Config{RootCAs: pool},
					ForceAttemptHTTP2: tc.protoMajor == 2,
				},
			}
			resp, err := client.Get("https://" + addr.String() + "/healthz")
			if err != nil {
				t.Fatalf("GET /healthz failed: %v", err)
			}
			defer func() {
				if err := resp.Body.Close(); err != nil {
					t.Errorf("failed to close response body: %v", err)
				}
			}()
			if resp.ProtoMajor != tc.protoMajor {
				t.Errorf("GET /healthz used HTTP/%d, want HTTP/%d", resp.ProtoMajor, tc.protoMajor)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("failed to read response body: %v", err)
			}
			if resp.StatusCode != http.StatusOK || string(body) != "OK" {
				t.Errorf("GET /healthz = %d %q, want 200 %q", resp.StatusCode, string(body), "OK")
			}
		})
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("startTLS returned error on shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for TLS server shutdown")
	}
}

func TestStartTLS_MissingFile(t *testing.T) {
	certPath, keyPath := writeSelfSignedCert(t, t.TempDir())
	missing := filepath.Join(t.TempDir(), "missing.pem")

	for _, tc := range []struct {
		name     string
		certPath string
		keyPath  string
	}{
		{name: "missing certificate", certPath: missing, keyPath: keyPath},
		{name: "missing key", certPath: certPath, keyPath: missing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := echo.StartConfig{Address: "127.0.0.1:0", HideBanner: true, HidePort: true}
			err := startTLS(context.Background(), sc, echo.New(), tc.certPath, tc.keyPath)
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("startTLS() error = %v, want a file-not-found error", err)
			}
		})
	}
}
