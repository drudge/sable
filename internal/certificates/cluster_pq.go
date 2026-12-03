package certificates

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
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
	return commitKeyPair(pq.certificateFile, pq.keyFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nodeDER}), nodeKeyPEM)
}
