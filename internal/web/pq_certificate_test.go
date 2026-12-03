package web

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/drudge/sable/internal/certificates"
)

// A generated cluster PKI has an ML-DSA certificate beside the classical one.
// The HTTPS listener hands it only to a client that offers
// certificates.PQPeerProtocol, the way a Sable node that trusts the ML-DSA
// CA does. Every other client, a browser included, still gets the ECDSA
// certificate it can verify.
func TestHTTPSServesMLDSACertificateOnlyToPeersThatAsk(t *testing.T) {
	directory := t.TempDir()
	manager := certificates.New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), directory)
	generated, err := manager.GenerateClusterPKI(context.Background(), certificates.ClusterPKIOptions{
		NodeName: "dns-1", Names: []string{"127.0.0.1"}, ValidFor: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := server.ReplaceCertificate(filepath.Join(directory, generated.CertificateFile), filepath.Join(directory, generated.PrivateKeyFile)); err != nil {
		t.Fatal(err)
	}
	if server.pqCertificate.Load() == nil {
		t.Fatal("the ML-DSA companion certificate was not loaded")
	}
	anchor, err := os.ReadFile(filepath.Join(directory, generated.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	both := x509.NewCertPool()
	if !both.AppendCertsFromPEM(anchor) || !certificates.ContainsMLDSA(anchor) {
		t.Fatal("the trust anchor does not hold both CAs")
	}
	block, _ := pem.Decode(anchor)
	classicalOnly := x509.NewCertPool()
	classicalCA, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	classicalOnly.AddCert(classicalCA)

	address := serveTLSForTest(t, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: server.certificateFor})
	for name, test := range map[string]struct {
		roots     *x509.CertPool
		protocols []string
		want      x509.PublicKeyAlgorithm
	}{
		"browser":                        {both, []string{"h2", "http/1.1"}, x509.ECDSA},
		"peer that trusts both":          {both, []string{"h2", "http/1.1", certificates.PQPeerProtocol}, x509.MLDSA},
		"peer pinned before the upgrade": {classicalOnly, []string{"h2", "http/1.1"}, x509.ECDSA},
	} {
		t.Run(name, func(t *testing.T) {
			connection, err := tls.Dial("tcp", address, &tls.Config{RootCAs: test.roots, ServerName: "127.0.0.1", NextProtos: test.protocols})
			if err != nil {
				t.Fatalf("handshake: %v", err)
			}
			defer connection.Close()
			state := connection.ConnectionState()
			if got := state.PeerCertificates[0].PublicKeyAlgorithm; got != test.want {
				t.Fatalf("served %v certificate; want %v", got, test.want)
			}
			if state.CurveID != tls.X25519MLKEM768 {
				t.Fatalf("key exchange = %v; want X25519MLKEM768", state.CurveID)
			}
			if state.NegotiatedProtocol == certificates.PQPeerProtocol {
				t.Fatal("the marker was negotiated as the application protocol")
			}
		})
	}
}

// A deployment without the companion files keeps serving its one
// certificate, even to a peer that asks for ML-DSA.
func TestHTTPSWithoutMLDSACompanionServesClassical(t *testing.T) {
	directory := t.TempDir()
	manager := certificates.New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), directory)
	generated, err := manager.GenerateSelfSigned(context.Background(), certificates.ManualCertificateOptions{Names: []string{"127.0.0.1"}, ValidFor: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if err := server.ReplaceCertificate(filepath.Join(directory, generated.CertificateFile), filepath.Join(directory, generated.PrivateKeyFile)); err != nil {
		t.Fatal(err)
	}
	if server.pqCertificate.Load() != nil {
		t.Fatal("a companion was loaded where none exists")
	}
	address := serveTLSForTest(t, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: server.certificateFor})
	connection, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{certificates.PQPeerProtocol}})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if got := connection.ConnectionState().PeerCertificates[0].PublicKeyAlgorithm; got != x509.ECDSA {
		t.Fatalf("served %v certificate; want ECDSA", got)
	}
}

func serveTLSForTest(t *testing.T, configuration *tls.Config) string {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", configuration)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				_ = connection.(*tls.Conn).Handshake()
				_, _ = io.Copy(io.Discard, connection)
			}()
		}
	}()
	return listener.Addr().String()
}
