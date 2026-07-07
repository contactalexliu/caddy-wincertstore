# caddy-wincertstore

Caddy TLS certificate loader for certificates and non-exportable private keys
in the Windows Certificate Store.

The plugin registers:

- Caddy module: `tls.certificates.wincertstore`
- Caddyfile site directive: `wincertstore`

It loads the selected certificate from the Windows store, asks Windows for the
associated private key with `CryptAcquireCertificatePrivateKey`, and gives
Caddy a normal `tls.Certificate` whose private key is a Windows-backed
`crypto.Signer`.

## Build

For local development:

```powershell
xcaddy build --with github.com/contactalexliu/caddy-wincertstore=.
```

## Caddyfile

The most reliable selector is the SHA-1 certificate thumbprint:

```caddyfile
example.internal {
	wincertstore AB CD EF 12 34 56 78 90 AB CD EF 12 34 56 78 90 AB CD EF 12 {
		location local_machine
		store MY
	}

	reverse_proxy 127.0.0.1:5000
}
```

Multiple certificates can share store defaults:

```caddyfile
*.internal.example.com {
	wincertstore {
		location local_machine
		store WebHosting

		cert 11 22 33 44 55 66 77 88 99 00 AA BB CC DD EE FF 00 11 22 33
		cert {
			dns_name api.internal.example.com
			tag api-cert
		}
	}

	reverse_proxy 127.0.0.1:5000
}
```

Supported selector fields:

- `thumbprint`: SHA-1 certificate thumbprint. Spaces, colons, and dashes are ignored.
- `dns_name`: exact DNS SAN match.
- `subject`: exact common name or substring of the full subject string.
- `serial`: certificate serial number. Spaces, colons, and dashes are ignored.
- `store`: Windows store name. Defaults to `MY`.
- `location`: `current_user` or `local_machine`. Defaults to `current_user`.
- `tag`: Caddy certificate selection tags. The Caddyfile directive creates one automatically if omitted.

If more than one certificate matches a selector, loading fails and asks you to
use `thumbprint`.

## JSON

The raw TLS app module shape is:

```json
{
  "apps": {
    "tls": {
      "certificates": {
        "wincertstore": [
          {
            "location": "local_machine",
            "store": "MY",
            "thumbprint": "ABCDEF1234567890ABCDEF1234567890ABCDEF12",
            "tags": ["corp-cert"]
          }
        ]
      }
    }
  }
}
```

When using JSON directly, add a TLS connection policy with
`certificate_selection.any_tag` if you need to force a site to prefer a
specific loaded certificate. The Caddyfile directive does that automatically.

## Windows Notes

- CNG keys are preferred and support RSA PKCS#1, RSA-PSS, and ECDSA signing.
- Legacy CryptoAPI RSA keys are supported for PKCS#1 signing only. They cannot
  do RSA-PSS, so they may fail for clients that require TLS 1.3 RSA-PSS.
- Caddy must run as an account that can read the private key. For a Windows
  service, that usually means either using `location local_machine` or granting
  the service identity access to the private key.
- Certificates in `current_user` are scoped to the user profile running Caddy.
  A service running as `LocalSystem`, `NetworkService`, or a custom service
  account will not see your interactive user's Current User store.
- The loader asks Windows to build the certificate chain and sends the leaf
  plus non-root intermediates. Install missing intermediates in Windows if
  clients cannot build the chain.

## Development

```sh
GOCACHE=/private/tmp/caddy-wincertstore-gocache go test ./...
GOCACHE=/private/tmp/caddy-wincertstore-gocache GOOS=windows GOARCH=amd64 go test -c -o /private/tmp/caddy-wincertstore.test.exe
```

The second command is a Windows compile check; run the plugin on Windows to
exercise the real certificate store and private-key signing path.
