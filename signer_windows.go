//go:build windows

package wincertstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	certNcryptKeySpec = 0xffffffff

	cryptAcquireSilentFlag      = 0x00000040
	cryptAcquirePreferNcryptKey = 0x00020000

	ncryptPadPKCS1Flag = 0x00000002
	ncryptPadPSSFlag   = 0x00000008

	hpHashVal = 0x0002

	calgMD5    = 0x00008003
	calgSHA1   = 0x00008004
	calgSHA256 = 0x0000800c
	calgSHA384 = 0x0000800d
	calgSHA512 = 0x0000800e
)

var (
	ncrypt   = windows.NewLazySystemDLL("ncrypt.dll")
	advapi32 = windows.NewLazySystemDLL("advapi32.dll")

	procNCryptSignHash   = ncrypt.NewProc("NCryptSignHash")
	procNCryptFreeObject = ncrypt.NewProc("NCryptFreeObject")

	procCryptCreateHash   = advapi32.NewProc("CryptCreateHash")
	procCryptSetHashParam = advapi32.NewProc("CryptSetHashParam")
	procCryptSignHash     = advapi32.NewProc("CryptSignHashW")
	procCryptDestroyHash  = advapi32.NewProc("CryptDestroyHash")
	procCryptReleaseCtx   = advapi32.NewProc("CryptReleaseContext")
)

type windowsSigner struct {
	publicKey  crypto.PublicKey
	handle     uintptr
	keySpec    uint32
	callerFree bool
	mu         sync.Mutex
}

type bcryptPKCS1PaddingInfo struct {
	algID *uint16
}

type bcryptPSSPaddingInfo struct {
	algID   *uint16
	saltLen uint32
}

type ecdsaSignature struct {
	R, S *big.Int
}

func acquireWindowsSigner(ctx *windows.CertContext, publicKey crypto.PublicKey) (crypto.Signer, error) {
	var handle windows.Handle
	var keySpec uint32
	var callerFree bool

	// Do not use CRYPT_ACQUIRE_CACHE_FLAG here. Caddy keeps this signer after
	// the certificate context is freed, so the signer must own a key handle
	// whose lifetime is independent of the certificate context.
	err := windows.CryptAcquireCertificatePrivateKey(
		ctx,
		cryptAcquireSilentFlag|cryptAcquirePreferNcryptKey,
		nil,
		&handle,
		&keySpec,
		&callerFree,
	)
	if err != nil {
		return nil, fmt.Errorf("CryptAcquireCertificatePrivateKey: %w", err)
	}
	if handle == 0 {
		return nil, fmt.Errorf("CryptAcquireCertificatePrivateKey returned an empty key handle")
	}

	signer := &windowsSigner{
		publicKey:  publicKey,
		handle:     uintptr(handle),
		keySpec:    keySpec,
		callerFree: callerFree,
	}
	runtime.SetFinalizer(signer, (*windowsSigner).Close)
	return signer, nil
}

func (s *windowsSigner) Public() crypto.PublicKey {
	return s.publicKey
}

func (s *windowsSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	defer runtime.KeepAlive(s)

	if opts == nil {
		return nil, fmt.Errorf("missing signer options")
	}
	if s.keySpec == certNcryptKeySpec {
		return s.signCNG(digest, opts)
	}
	return s.signCAPI(digest, opts)
}

func (s *windowsSigner) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.handle == 0 {
		return
	}
	if s.callerFree {
		if s.keySpec == certNcryptKeySpec {
			procNCryptFreeObject.Call(s.handle)
		} else {
			procCryptReleaseCtx.Call(s.handle, 0)
		}
	}
	s.handle = 0
	runtime.SetFinalizer(s, nil)
}

func (s *windowsSigner) signCNG(digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.mu.Lock()
	handle := s.handle
	s.mu.Unlock()
	if handle == 0 {
		return nil, fmt.Errorf("private key handle is closed")
	}

	switch s.publicKey.(type) {
	case *rsa.PublicKey:
		return s.signCNGRSA(handle, digest, opts)
	case *ecdsa.PublicKey:
		return s.signCNGECDSA(handle, digest)
	default:
		return nil, fmt.Errorf("unsupported CNG public key type %T", s.publicKey)
	}
}

func (s *windowsSigner) signCNGRSA(handle uintptr, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	hashAlg, err := bcryptHashAlgID(opts.HashFunc())
	if err != nil {
		return nil, err
	}

	var padding unsafe.Pointer
	var flags uint32
	if pssOpts, ok := opts.(*rsa.PSSOptions); ok {
		saltLen := pssOpts.SaltLength
		if saltLen == rsa.PSSSaltLengthAuto || saltLen == rsa.PSSSaltLengthEqualsHash {
			saltLen = opts.HashFunc().Size()
		}
		if saltLen < 0 {
			return nil, fmt.Errorf("unsupported RSA-PSS salt length %d", pssOpts.SaltLength)
		}
		info := bcryptPSSPaddingInfo{algID: hashAlg, saltLen: uint32(saltLen)}
		padding = unsafe.Pointer(&info)
		flags = ncryptPadPSSFlag
		return ncryptSignHash(handle, padding, digest, flags)
	}

	info := bcryptPKCS1PaddingInfo{algID: hashAlg}
	padding = unsafe.Pointer(&info)
	flags = ncryptPadPKCS1Flag
	return ncryptSignHash(handle, padding, digest, flags)
}

func (s *windowsSigner) signCNGECDSA(handle uintptr, digest []byte) ([]byte, error) {
	raw, err := ncryptSignHash(handle, nil, digest, 0)
	if err != nil {
		return nil, err
	}
	if len(raw)%2 != 0 {
		return nil, fmt.Errorf("CNG returned malformed ECDSA signature with odd length %d", len(raw))
	}
	half := len(raw) / 2
	return asn1.Marshal(ecdsaSignature{
		R: new(big.Int).SetBytes(raw[:half]),
		S: new(big.Int).SetBytes(raw[half:]),
	})
}

func ncryptSignHash(handle uintptr, padding unsafe.Pointer, digest []byte, flags uint32) ([]byte, error) {
	var digestPtr uintptr
	if len(digest) > 0 {
		digestPtr = uintptr(unsafe.Pointer(&digest[0]))
	}

	var sigLen uint32
	status, _, _ := procNCryptSignHash.Call(
		handle,
		uintptr(padding),
		digestPtr,
		uintptr(len(digest)),
		0,
		0,
		uintptr(unsafe.Pointer(&sigLen)),
		uintptr(flags),
	)
	if status != 0 {
		return nil, fmt.Errorf("NCryptSignHash(size) failed with status 0x%x", status)
	}

	sig := make([]byte, sigLen)
	var sigPtr uintptr
	if len(sig) > 0 {
		sigPtr = uintptr(unsafe.Pointer(&sig[0]))
	}
	status, _, _ = procNCryptSignHash.Call(
		handle,
		uintptr(padding),
		digestPtr,
		uintptr(len(digest)),
		sigPtr,
		uintptr(len(sig)),
		uintptr(unsafe.Pointer(&sigLen)),
		uintptr(flags),
	)
	if status != 0 {
		return nil, fmt.Errorf("NCryptSignHash failed with status 0x%x", status)
	}
	return sig[:sigLen], nil
}

func (s *windowsSigner) signCAPI(digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, ok := opts.(*rsa.PSSOptions); ok {
		return nil, fmt.Errorf("legacy CryptoAPI keys do not support RSA-PSS signatures; reimport the certificate into a CNG key storage provider")
	}
	if _, ok := s.publicKey.(*rsa.PublicKey); !ok {
		return nil, fmt.Errorf("legacy CryptoAPI signing is only supported for RSA keys, got %T", s.publicKey)
	}

	algID, err := capiHashAlgID(opts.HashFunc())
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	handle := s.handle
	keySpec := s.keySpec
	s.mu.Unlock()
	if handle == 0 {
		return nil, fmt.Errorf("private key handle is closed")
	}

	var hash uintptr
	ok, _, callErr := procCryptCreateHash.Call(
		handle,
		uintptr(algID),
		0,
		0,
		uintptr(unsafe.Pointer(&hash)),
	)
	if ok == 0 {
		return nil, fmt.Errorf("CryptCreateHash: %w", callErr)
	}
	defer procCryptDestroyHash.Call(hash)

	var digestPtr uintptr
	if len(digest) > 0 {
		digestPtr = uintptr(unsafe.Pointer(&digest[0]))
	}
	ok, _, callErr = procCryptSetHashParam.Call(hash, hpHashVal, digestPtr, 0)
	if ok == 0 {
		return nil, fmt.Errorf("CryptSetHashParam(HP_HASHVAL): %w", callErr)
	}

	var sigLen uint32
	ok, _, callErr = procCryptSignHash.Call(
		hash,
		uintptr(keySpec),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&sigLen)),
	)
	if ok == 0 {
		return nil, fmt.Errorf("CryptSignHash(size): %w", callErr)
	}

	sig := make([]byte, sigLen)
	ok, _, callErr = procCryptSignHash.Call(
		hash,
		uintptr(keySpec),
		0,
		0,
		uintptr(unsafe.Pointer(&sig[0])),
		uintptr(unsafe.Pointer(&sigLen)),
	)
	if ok == 0 {
		return nil, fmt.Errorf("CryptSignHash: %w", callErr)
	}

	reverseBytes(sig[:sigLen])
	return sig[:sigLen], nil
}

func bcryptHashAlgID(hash crypto.Hash) (*uint16, error) {
	var name string
	switch hash {
	case crypto.MD5:
		name = "MD5"
	case crypto.SHA1:
		name = "SHA1"
	case crypto.SHA256:
		name = "SHA256"
	case crypto.SHA384:
		name = "SHA384"
	case crypto.SHA512:
		name = "SHA512"
	default:
		return nil, fmt.Errorf("unsupported hash function %v", hash)
	}
	return windows.UTF16PtrFromString(name)
}

func capiHashAlgID(hash crypto.Hash) (uint32, error) {
	switch hash {
	case crypto.MD5:
		return calgMD5, nil
	case crypto.SHA1:
		return calgSHA1, nil
	case crypto.SHA256:
		return calgSHA256, nil
	case crypto.SHA384:
		return calgSHA384, nil
	case crypto.SHA512:
		return calgSHA512, nil
	default:
		return 0, fmt.Errorf("unsupported hash function %v", hash)
	}
}

func reverseBytes(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}
