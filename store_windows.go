//go:build windows

package wincertstore

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	certStoreProvSystemW       = 10
	certStoreOpenExistingFlag  = 0x00004000
	certStoreReadOnlyFlag      = 0x00008000
	certSystemStoreCurrentUser = 0x00010000
	certSystemStoreLocalMach   = 0x00020000
)

var (
	crypt32 = windows.NewLazySystemDLL("crypt32.dll")
)

func loadFromWindowsStore(selector CertificateSelector) (tls.Certificate, error) {
	store, err := openSystemStore(selector.Location, selector.Store)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer closeCertStore(store)

	var found *tls.Certificate
	var current *windows.CertContext
	defer func() {
		if current != nil {
			freeCertContext(current)
		}
	}()

	for {
		next := enumCertificates(store, current)
		current = nil // CertEnumCertificatesInStore frees the previous context.
		if next == nil {
			break
		}
		current = next

		der := copyCertDER(current)
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("parsing certificate in %s/%s: %w", selector.Location, selector.Store, err)
		}
		if !selector.matches(leaf, der) {
			continue
		}
		if found != nil {
			return tls.Certificate{}, fmt.Errorf("selector matched multiple certificates in %s/%s; use thumbprint to select exactly one", selector.Location, selector.Store)
		}

		signer, err := acquireWindowsSigner(current, leaf.PublicKey)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("acquiring private key for %s: %w", leaf.Subject.String(), err)
		}

		chainDER, err := certificateChainDER(current, der)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("building certificate chain for %s: %w", leaf.Subject.String(), err)
		}

		cert, err := certificateFromDER(chainDER, signer)
		if err != nil {
			return tls.Certificate{}, err
		}
		found = &cert
	}

	if found == nil {
		return tls.Certificate{}, fmt.Errorf("no certificate matched selector in %s/%s", selector.Location, selector.Store)
	}
	return *found, nil
}

func openSystemStore(location, storeName string) (windows.Handle, error) {
	storeNamePtr, err := windows.UTF16PtrFromString(storeName)
	if err != nil {
		return 0, err
	}

	flags := uint32(certStoreOpenExistingFlag | certStoreReadOnlyFlag)
	switch location {
	case "current_user":
		flags |= certSystemStoreCurrentUser
	case "local_machine":
		flags |= certSystemStoreLocalMach
	default:
		return 0, fmt.Errorf("unsupported store location %q", location)
	}

	handle, err := windows.CertOpenStore(
		uintptr(certStoreProvSystemW),
		0,
		0,
		flags,
		uintptr(unsafe.Pointer(storeNamePtr)),
	)
	if err != nil {
		return 0, fmt.Errorf("opening Windows certificate store %s/%s: %w", location, storeName, err)
	}
	return handle, nil
}

func closeCertStore(store windows.Handle) {
	_ = windows.CertCloseStore(store, 0)
}

func enumCertificates(store windows.Handle, previous *windows.CertContext) *windows.CertContext {
	next, err := windows.CertEnumCertificatesInStore(store, previous)
	if err != nil {
		return nil
	}
	return next
}

func freeCertContext(ctx *windows.CertContext) {
	_ = windows.CertFreeCertificateContext(ctx)
}

func copyCertDER(ctx *windows.CertContext) []byte {
	der := unsafe.Slice(ctx.EncodedCert, int(ctx.Length))
	return append([]byte(nil), der...)
}

func certificateChainDER(ctx *windows.CertContext, leafDER []byte) ([][]byte, error) {
	chainDER := [][]byte{leafDER}

	var chainCtx *windows.CertChainContext
	para := windows.CertChainPara{Size: uint32(unsafe.Sizeof(windows.CertChainPara{}))}
	err := windows.CertGetCertificateChain(
		0,
		ctx,
		nil,
		ctx.Store,
		&para,
		0,
		0,
		&chainCtx,
	)
	if err != nil {
		return nil, err
	}
	defer windows.CertFreeCertificateChain(chainCtx)

	chains := unsafe.Slice(chainCtx.Chains, int(chainCtx.ChainCount))
	if len(chains) == 0 || chains[0] == nil {
		return chainDER, nil
	}

	elements := unsafe.Slice(chains[0].Elements, int(chains[0].NumElements))
	for i, element := range elements {
		if i == 0 || element == nil || element.CertContext == nil {
			continue
		}

		der := copyCertDER(element.CertContext)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		if isSelfSigned(cert) {
			continue
		}
		chainDER = append(chainDER, der)
	}

	return chainDER, nil
}

func isSelfSigned(cert *x509.Certificate) bool {
	if !cert.IsCA {
		return false
	}
	if cert.Subject.String() != cert.Issuer.String() {
		return false
	}
	return cert.CheckSignatureFrom(cert) == nil
}
