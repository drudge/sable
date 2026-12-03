package certificates

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PQPeerProtocol is the ALPN value a Sable node offers when it trusts an
// ML-DSA cluster CA for the node it is calling. Only then does that node
// present its ML-DSA certificate; browsers, phones and every other client
// never offer it, so they keep getting the classical certificate they can
// verify. The server never selects it as the application protocol.
const PQPeerProtocol = "sable-pq-peer"

// PQCompanionPaths names the ML-DSA certificate and key that sit beside a
// classical certificate and key: node-certificate.pem pairs with
// node-certificate-mldsa.pem. A deployment without them serves the classical
// certificate alone, as before.
func PQCompanionPaths(certificateFile, privateKeyFile string) (string, string) {
	return companionPath(certificateFile), companionPath(privateKeyFile)
}

func companionPath(path string) string {
	extension := filepath.Ext(path)
	return strings.TrimSuffix(path, extension) + "-mldsa" + extension
}

// ContainsMLDSA reports whether PEM data holds an ML-DSA certificate.
func ContainsMLDSA(contents []byte) bool {
	for rest := contents; len(rest) > 0; {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return false
		}
		rest = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		if certificate, err := x509.ParseCertificate(block.Bytes); err == nil && certificate.PublicKeyAlgorithm == x509.MLDSA {
			return true
		}
	}
	return false
}

// clusterPQ is the ML-DSA half of a cluster PKI: a CA, added to the trust
// anchor beside the classical one, and a node certificate from it with the
// same names and lifetime as the classical node certificate.
type clusterPQ struct {
	caFile, caKeyFile, certificateFile, keyFile string
	nodeName                                    string
	dnsNames                                    []string
	ipAddresses                                 []net.IP
	now                                         time.Time
	validFor                                    time.Duration
}

// write makes the ML-DSA CA and node certificate, writes them beside the
// classical files, and appends the CA to the trust anchor file.
func (pq clusterPQ) write() error {
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return fmt.Errorf("generate ML-DSA cluster CA key: %w", err)
	}
	caSerial, err := randomSerial()
	if err != nil {
		return err
	}
	caTemplate := &x509.Certificate{
		SerialNumber: caSerial, Subject: pkix.Name{CommonName: "Sable Cluster CA (ML-DSA)", Organization: []string{"Sable DNS"}},
		NotBefore: pq.now.Add(-5 * time.Minute), NotAfter: pq.now.Add(maximumGeneratedCertificateLife),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		return fmt.Errorf("create ML-DSA cluster CA: %w", err)
	}
	caCertificate, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("parse ML-DSA cluster CA: %w", err)
	}
	nodeKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return fmt.Errorf("generate ML-DSA cluster node key: %w", err)
	}
	nodeSerial, err := randomSerial()
	if err != nil {
		return err
	}
	nodeTemplate := &x509.Certificate{
		SerialNumber: nodeSerial, Subject: pkix.Name{CommonName: pq.nodeName, Organization: []string{"Sable DNS Cluster Node"}},
		NotBefore: pq.now.Add(-5 * time.Minute), NotAfter: pq.now.Add(pq.validFor),
		DNSNames: pq.dnsNames, IPAddresses: pq.ipAddresses,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	nodeDER, err := x509.CreateCertificate(rand.Reader, nodeTemplate, caCertificate, nodeKey.Public(), caKey)
	if err != nil {
		return fmt.Errorf("create ML-DSA cluster node certificate: %w", err)
	}
	return pq.commit(caKey, caDER, nodeKey, nodeDER)
}

func (pq clusterPQ) commit(caKey *mldsa.PrivateKey, caDER []byte, nodeKey *mldsa.PrivateKey, nodeDER []byte) error {
	caKeyPEM, err := encodePrivateKey(caKey)
	if err != nil {
		return err
	}
	nodeKeyPEM, err := encodePrivateKey(nodeKey)
	if err != nil {
		return err
	}
	if err := writeAtomic(pq.caKeyFile, caKeyPEM, 0o600); err != nil {
		return fmt.Errorf("write ML-DSA cluster CA private key: %w", err)
	}
	// The node certificate goes first and the trust anchor last. Peers ask
	// for the ML-DSA certificate only once the anchor carries its CA, so an
	// upgrade cut short leaves nothing that a peer would reach for, and the
	// next attempt starts again from a classical anchor.
	if err := commitKeyPair(pq.certificateFile, pq.keyFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nodeDER}), nodeKeyPEM); err != nil {
		return err
	}
	anchor, err := os.ReadFile(pq.caFile)
	if err != nil {
		return fmt.Errorf("read cluster CA certificate: %w", err)
	}
	if !bytes.HasSuffix(anchor, []byte("\n")) {
		anchor = append(anchor, '\n')
	}
	anchor = append(anchor, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	if err := writeAtomic(pq.caFile, anchor, 0o600); err != nil {
		return fmt.Errorf("write cluster CA certificate: %w", err)
	}
	return nil
}

// ErrNotGeneratedClusterPKI means a node's HTTPS certificate doesn't come
// from a cluster CA that Sable generated and holds the key for, so Sable
// can't add ML-DSA certificates beside it.
var ErrNotGeneratedClusterPKI = errors.New("the HTTPS certificate is not from a Sable-generated cluster CA")

// AddClusterPQ adds the ML-DSA half to a cluster PKI that GenerateClusterPKI
// made before it made one itself: an ML-DSA CA appended to caFile, and an
// ML-DSA node certificate beside certificateFile with the same names and
// expiry. The classical CA and certificate stay as they are, so browsers and
// older peers see no change. It does nothing when caFile already has an
// ML-DSA CA.
func (manager *Manager) AddClusterPQ(_ context.Context, caFile, certificateFile, privateKeyFile string) error {
	directory := filepath.Dir(caFile)
	if _, err := os.Stat(filepath.Join(directory, "cluster-ca-private-key.pem")); err != nil {
		return ErrNotGeneratedClusterPKI
	}
	anchor, err := os.ReadFile(caFile)
	if err != nil {
		return fmt.Errorf("read cluster CA certificate: %w", err)
	}
	if ContainsMLDSA(anchor) {
		return nil
	}
	leaf, err := readLeaf(certificateFile)
	if err != nil {
		return err
	}
	if !signedByAnchor(leaf, anchor) {
		return ErrNotGeneratedClusterPKI
	}
	now := manager.now().UTC()
	if !leaf.NotAfter.After(now) {
		return errors.New("the cluster node certificate has expired; generate a new one first")
	}
	pqCertificateFile, pqKeyFile := PQCompanionPaths(certificateFile, privateKeyFile)
	pq := clusterPQ{
		caFile: caFile, caKeyFile: filepath.Join(directory, "cluster-ca-mldsa-private-key.pem"),
		certificateFile: pqCertificateFile, keyFile: pqKeyFile,
		nodeName: leaf.Subject.CommonName, dnsNames: leaf.DNSNames, ipAddresses: leaf.IPAddresses,
		now: now, validFor: leaf.NotAfter.Sub(now),
	}
	if err := pq.write(); err != nil {
		return err
	}
	manager.logger.Info("ML-DSA certificates added to the private cluster PKI", "node", leaf.Subject.CommonName, "node_expires", leaf.NotAfter)
	return nil
}

func readLeaf(certificateFile string) (*x509.Certificate, error) {
	contents, err := os.ReadFile(certificateFile)
	if err != nil {
		return nil, fmt.Errorf("read cluster node certificate: %w", err)
	}
	block, _ := pem.Decode(contents)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("cluster node certificate is not PEM encoded")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse cluster node certificate: %w", err)
	}
	return leaf, nil
}

func signedByAnchor(leaf *x509.Certificate, anchor []byte) bool {
	for rest := anchor; len(rest) > 0; {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return false
		}
		rest = remaining
		ca, err := x509.ParseCertificate(block.Bytes)
		if err == nil && ca.IsCA && leaf.CheckSignatureFrom(ca) == nil {
			return true
		}
	}
	return false
}
