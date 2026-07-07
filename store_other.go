//go:build !windows

package wincertstore

import (
	"crypto/tls"
	"fmt"
)

func loadFromWindowsStore(selector CertificateSelector) (tls.Certificate, error) {
	return tls.Certificate{}, fmt.Errorf("Windows Certificate Store is only available on Windows (requested %s/%s)", selector.Location, selector.Store)
}
