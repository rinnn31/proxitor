package mitm

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	caCertFilename = "proxitor_ca.crt"
	caKeyFilename  = "proxitor_ca.key"
)

type certCacheEntry struct {
	host      string
	cert      *tls.Certificate
	expiresAt time.Time
}

// CAManager holds the local Root CA and generates LRU-cached ECDSA P-256 leaf
// certificates on the fly for Selective TLS MITM.
type CAManager struct {
	rootCert    *x509.Certificate
	rootKey     *ecdsa.PrivateKey
	rootCertPEM []byte
	rootKeyPEM  []byte
	certPath    string
	fingerprint string

	maxCache int
	mu       sync.Mutex
	lru      *list.List
	cache    map[string]*list.Element
}

// NewCAManager loads an existing Root CA from PEM strings or caDir, or generates
// a brand-new Root CA and persists it to caDir (when non-empty).
func NewCAManager(caDir, certPEM, keyPEM string, maxCache int) (*CAManager, error) {
	if maxCache <= 0 {
		maxCache = 256
	}

	var rawCert, rawKey []byte
	var certPath string

	if strings.TrimSpace(certPEM) != "" && strings.TrimSpace(keyPEM) != "" {
		rawCert = []byte(certPEM)
		rawKey = []byte(keyPEM)
	} else if strings.TrimSpace(caDir) != "" {
		certPath = filepath.Join(caDir, caCertFilename)
		keyPath := filepath.Join(caDir, caKeyFilename)
		cBytes, cerr := os.ReadFile(certPath)
		kBytes, kerr := os.ReadFile(keyPath)
		if cerr == nil && kerr == nil {
			rawCert = cBytes
			rawKey = kBytes
		} else {
			var err error
			rawCert, rawKey, err = generateRootCA()
			if err != nil {
				return nil, err
			}
			if err := os.MkdirAll(caDir, 0o700); err != nil {
				return nil, fmt.Errorf("create ca dir %q: %w", caDir, err)
			}
			if err := os.WriteFile(certPath, rawCert, 0o644); err != nil {
				return nil, fmt.Errorf("write ca cert: %w", err)
			}
			if err := os.WriteFile(keyPath, rawKey, 0o600); err != nil {
				return nil, fmt.Errorf("write ca key: %w", err)
			}
		}
	} else {
		var err error
		rawCert, rawKey, err = generateRootCA()
		if err != nil {
			return nil, err
		}
	}

	rootCert, rootKey, err := parseRootCA(rawCert, rawKey)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(rootCert.Raw)

	return &CAManager{
		rootCert:    rootCert,
		rootKey:     rootKey,
		rootCertPEM: rawCert,
		rootKeyPEM:  rawKey,
		certPath:    certPath,
		fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		maxCache:    maxCache,
		lru:         list.New(),
		cache:       make(map[string]*list.Element, maxCache),
	}, nil
}

// CertPEM returns the Root CA certificate in PEM format (for exporting/installing on Android).
func (m *CAManager) CertPEM() []byte {
	out := make([]byte, len(m.rootCertPEM))
	copy(out, m.rootCertPEM)
	return out
}

// CertPath returns the on-disk path of the Root CA certificate (empty if in-memory only).
func (m *CAManager) CertPath() string { return m.certPath }

// Fingerprint returns the uppercase SHA-256 fingerprint of the Root CA certificate.
func (m *CAManager) Fingerprint() string { return m.fingerprint }

// GetLeafCert returns a cached or newly signed ECDSA P-256 leaf TLS certificate for host.
func (m *CAManager) GetLeafCert(host string) (*tls.Certificate, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" {
		h = "proxitor.local"
	}
	if stripped, _, err := net.SplitHostPort(h); err == nil {
		h = stripped
	}

	now := time.Now()
	m.mu.Lock()
	if elem, ok := m.cache[h]; ok {
		ent := elem.Value.(*certCacheEntry)
		if now.Before(ent.expiresAt) {
			m.lru.MoveToFront(elem)
			m.mu.Unlock()
			return ent.cert, nil
		}
		m.lru.Remove(elem)
		delete(m.cache, h)
	}
	m.mu.Unlock()

	cert, expiresAt, err := m.signLeaf(h)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if elem, ok := m.cache[h]; ok {
		ent := elem.Value.(*certCacheEntry)
		ent.cert = cert
		ent.expiresAt = expiresAt
		m.lru.MoveToFront(elem)
		return cert, nil
	}
	if m.lru.Len() >= m.maxCache {
		oldest := m.lru.Back()
		if oldest != nil {
			old := oldest.Value.(*certCacheEntry)
			delete(m.cache, old.host)
			m.lru.Remove(oldest)
		}
	}
	elem := m.lru.PushFront(&certCacheEntry{host: h, cert: cert, expiresAt: expiresAt})
	m.cache[h] = elem
	return cert, nil
}

func (m *CAManager) signLeaf(host string) (*tls.Certificate, time.Time, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate leaf key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("generate serial: %w", err)
	}

	now := time.Now()
	// Android/Chrome reject leaf certs with validity > 397 days; use 365 days safely.
	notAfter := now.Add(365 * 24 * time.Hour)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"Proxitor MITM"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.rootCert, &leafKey.PublicKey, m.rootKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("sign leaf cert for %q: %w", host, err)
	}
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, err
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, m.rootCert.Raw},
		PrivateKey:  leafKey,
		Leaf:        parsedLeaf,
	}
	return tlsCert, notAfter.Add(-24 * time.Hour), nil
}

func generateRootCA() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate root ca key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Proxitor Root CA",
			Organization: []string{"Proxitor"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create root ca cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func parseRootCA(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, nil, fmt.Errorf("invalid root ca cert pem")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse root ca cert: %w", err)
	}

	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, fmt.Errorf("invalid root ca key pem")
	}
	var key *ecdsa.PrivateKey
	if k, err := x509.ParseECPrivateKey(kb.Bytes); err == nil {
		key = k
	} else if pkcs8, err2 := x509.ParsePKCS8PrivateKey(kb.Bytes); err2 == nil {
		ec, ok := pkcs8.(*ecdsa.PrivateKey)
		if !ok {
			return nil, nil, fmt.Errorf("root ca key is not ECDSA")
		}
		key = ec
	} else {
		return nil, nil, fmt.Errorf("parse root ca key: %w", err)
	}
	return cert, key, nil
}
