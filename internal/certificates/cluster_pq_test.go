package certificates

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// classicalClusterPKI generates a cluster PKI and strips its ML-DSA half, as
// a release before ML-DSA certificates left it.
func classicalClusterPKI(t *testing.T) (*Manager, string, string, string) {
	t.Helper()
	directory := t.TempDir()
	manager := New(&memoryVault{}, slog.New(slog.NewTextHandler(io.Discard, nil)), directory)
	result, err := manager.GenerateClusterPKI(context.Background(), ClusterPKIOptions{
		NodeName: "dns-1", Names: []string{"dns-1.example.test", "192.0.2.10"}, ValidFor: 365 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(directory, result.CAFile)
	certificateFile := filepath.Join(directory, result.CertificateFile)
	keyFile := filepath.Join(directory, result.PrivateKeyFile)
	anchor, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(anchor)
	if err := os.WriteFile(caFile, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	pqCertificate, pqKey := PQCompanionPaths(certificateFile, keyFile)
	for _, file := range []string{pqCertificate, pqKey, filepath.Join(filepath.Dir(caFile), "cluster-ca-mldsa-private-key.pem")} {
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	return manager, caFile, certificateFile, keyFile
}

func TestAddClusterPQUpgradesAClassicalClusterPKI(t *testing.T) {
	manager, caFile, certificateFile, keyFile := classicalClusterPKI(t)
	before, _ := os.ReadFile(caFile)
	classicalBefore, _ := os.ReadFile(certificateFile)
	if err := manager.AddClusterPQ(context.Background(), caFile, certificateFile, keyFile); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(after, before) || !ContainsMLDSA(after) {
		t.Fatal("the trust anchor should keep its classical CA and gain an ML-DSA one")
	}
	if classicalAfter, _ := os.ReadFile(certificateFile); !bytes.Equal(classicalAfter, classicalBefore) {
		t.Fatal("the classical node certificate changed")
	}
	classical, err := readLeaf(certificateFile)
	if err != nil {
		t.Fatal(err)
	}
	pqCertificate, pqKey := PQCompanionPaths(certificateFile, keyFile)
	pair, err := tls.LoadX509KeyPair(pqCertificate, pqKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := pair.Leaf
	if leaf.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("companion key is %v, want ML-DSA", leaf.PublicKeyAlgorithm)
	}
	if !slices.Equal(leaf.DNSNames, classical.DNSNames) || len(leaf.IPAddresses) != len(classical.IPAddresses) ||
		leaf.Subject.CommonName != classical.Subject.CommonName || leaf.NotAfter.After(classical.NotAfter) {
		t.Fatalf("companion certificate names or lifetime differ: %v %v %v", leaf.DNSNames, leaf.IPAddresses, leaf.NotAfter)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(after)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "dns-1.example.test"}); err != nil {
		t.Fatal(err)
	}

	if err := manager.AddClusterPQ(context.Background(), caFile, certificateFile, keyFile); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(caFile); !bytes.Equal(again, after) {
		t.Fatal("a second upgrade changed an anchor that already has an ML-DSA CA")
	}
}

func TestAddClusterPQRefusesCertificatesSableDidNotIssue(t *testing.T) {
	manager, caFile, _, _ := classicalClusterPKI(t)
	directory := t.TempDir()
	other := New(&memoryVault{}, slog.New(slog.NewTextHandler(io.Discard, nil)), directory)
	foreign, err := other.GenerateSelfSigned(context.Background(), ManualCertificateOptions{Names: []string{"dns-1.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	err = manager.AddClusterPQ(context.Background(), caFile, filepath.Join(directory, foreign.CertificateFile), filepath.Join(directory, foreign.PrivateKeyFile))
	if !errors.Is(err, ErrNotGeneratedClusterPKI) {
		t.Fatalf("err = %v, want ErrNotGeneratedClusterPKI", err)
	}
	if err := manager.AddClusterPQ(context.Background(), filepath.Join(directory, foreign.CertificateFile), filepath.Join(directory, foreign.CertificateFile), filepath.Join(directory, foreign.PrivateKeyFile)); !errors.Is(err, ErrNotGeneratedClusterPKI) {
		t.Fatalf("err = %v, want ErrNotGeneratedClusterPKI without a CA key", err)
	}
}
