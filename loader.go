package wincertstore

import (
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func init() {
	caddy.RegisterModule(Loader{})
	httpcaddyfile.RegisterDirective("wincertstore", parseCaddyfileDirective)
}

// Loader loads TLS certificates and their private keys from the Windows
// Certificate Store. The private key is used in-place through Windows crypto
// APIs, so non-exportable keys are supported.
type Loader []CertificateSelector

// CertificateSelector identifies one certificate in a Windows certificate
// store.
type CertificateSelector struct {
	// Store is the Windows system store name. Common values are "MY", "Root",
	// "CA", and "WebHosting". Defaults to "MY".
	Store string `json:"store,omitempty"`

	// Location is the Windows system store location. Supported values are
	// "current_user" and "local_machine". Defaults to "current_user".
	Location string `json:"location,omitempty"`

	// Thumbprint is the SHA-1 certificate thumbprint. Spaces and colons are
	// ignored.
	Thumbprint string `json:"thumbprint,omitempty"`

	// Subject matches against the certificate subject string and common name.
	Subject string `json:"subject,omitempty"`

	// DNSName matches a DNS subject alternative name.
	DNSName string `json:"dns_name,omitempty"`

	// Serial matches the certificate serial number. Spaces and colons are
	// ignored.
	Serial string `json:"serial,omitempty"`

	// Tags are Caddy certificate-selection tags associated with this certificate.
	Tags []string `json:"tags,omitempty"`
}

// CaddyModule returns the Caddy module information.
func (Loader) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "tls.certificates.wincertstore",
		New: func() caddy.Module { return new(Loader) },
	}
}

// Provision applies Caddy placeholders to configurable string fields.
func (l Loader) Provision(ctx caddy.Context) error {
	repl, ok := ctx.Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	if !ok {
		repl = caddy.NewReplacer()
	}
	for i, selector := range l {
		selector.Store = repl.ReplaceKnown(selector.Store, "")
		selector.Location = repl.ReplaceKnown(selector.Location, "")
		selector.Thumbprint = repl.ReplaceKnown(selector.Thumbprint, "")
		selector.Subject = repl.ReplaceKnown(selector.Subject, "")
		selector.DNSName = repl.ReplaceKnown(selector.DNSName, "")
		selector.Serial = repl.ReplaceKnown(selector.Serial, "")
		for j, tag := range selector.Tags {
			selector.Tags[j] = repl.ReplaceKnown(tag, "")
		}
		l[i] = selector
	}
	return nil
}

// LoadCertificates loads the selected certificates and attaches a Windows
// crypto-backed private key signer to each one.
func (l Loader) LoadCertificates() ([]caddytls.Certificate, error) {
	certs := make([]caddytls.Certificate, 0, len(l))
	for i, selector := range l {
		if err := selector.normalizeAndValidate(); err != nil {
			return nil, fmt.Errorf("selector %d: %w", i, err)
		}

		loaded, err := loadFromWindowsStore(selector)
		if err != nil {
			return nil, fmt.Errorf("selector %d: %w", i, err)
		}
		certs = append(certs, caddytls.Certificate{
			Certificate: loaded,
			Tags:        selector.Tags,
		})
	}
	return certs, nil
}

// UnmarshalCaddyfile implements caddyfile.Unmarshaler for JSON-adjacent
// module usage.
func (l *Loader) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume module name
	selectors, err := parseLoaderCaddyfile(d)
	if err != nil {
		return err
	}
	*l = append(*l, selectors...)
	return nil
}

func parseCaddyfileDirective(h httpcaddyfile.Helper) ([]httpcaddyfile.ConfigValue, error) {
	h.Next() // consume directive name

	selectors, err := parseLoaderCaddyfile(h.Dispenser)
	if err != nil {
		return nil, err
	}
	if len(selectors) == 0 {
		return nil, h.Err("at least one certificate selector is required")
	}

	for i := range selectors {
		if len(selectors[i].Tags) == 0 {
			selectors[i].Tags = []string{caddyfileTag(h, selectors[i])}
		}
	}

	anyTags := make([]string, 0, len(selectors))
	for _, selector := range selectors {
		anyTags = append(anyTags, selector.Tags...)
	}

	return []httpcaddyfile.ConfigValue{
		{
			Class: "tls.cert_loader",
			Value: Loader(selectors),
		},
		{
			Class: "tls.connection_policy",
			Value: &caddytls.ConnectionPolicy{
				CertSelection: &caddytls.CustomCertSelectionPolicy{
					AnyTag: anyTags,
				},
			},
		},
	}, nil
}

func parseLoaderCaddyfile(d *caddyfile.Dispenser) ([]CertificateSelector, error) {
	var selectors []CertificateSelector

	inlineArgs := d.RemainingArgs()
	if len(inlineArgs) > 1 {
		return nil, d.ArgErr()
	}

	current := CertificateSelector{}
	if len(inlineArgs) == 1 {
		current.Thumbprint = inlineArgs[0]
	}

	for d.NextBlock(0) {
		switch d.Val() {
		case "cert":
			selector, err := parseSelectorBlock(d)
			if err != nil {
				return nil, err
			}
			selectors = append(selectors, selector)

		case "store":
			if !d.AllArgs(&current.Store) {
				return nil, d.ArgErr()
			}

		case "location":
			if !d.AllArgs(&current.Location) {
				return nil, d.ArgErr()
			}

		case "thumbprint":
			value, err := readJoinedArgs(d)
			if err != nil {
				return nil, err
			}
			current.Thumbprint = value

		case "subject":
			if !d.AllArgs(&current.Subject) {
				return nil, d.ArgErr()
			}

		case "dns_name":
			if !d.AllArgs(&current.DNSName) {
				return nil, d.ArgErr()
			}

		case "serial":
			value, err := readJoinedArgs(d)
			if err != nil {
				return nil, err
			}
			current.Serial = value

		case "tag":
			tags := d.RemainingArgs()
			if len(tags) == 0 {
				return nil, d.ArgErr()
			}
			current.Tags = append(current.Tags, tags...)

		default:
			return nil, d.Errf("unrecognized wincertstore subdirective: %s", d.Val())
		}
	}

	if len(selectors) > 0 && !current.hasMatcher() {
		applyDefaults(selectors, current)
	} else if current.hasMatcher() || current.Store != "" || current.Location != "" || len(current.Tags) > 0 {
		selectors = append([]CertificateSelector{current}, selectors...)
	}

	for i := range selectors {
		if err := selectors[i].normalizeAndValidate(); err != nil {
			return nil, d.Errf("certificate selector %d: %v", i, err)
		}
	}

	return selectors, nil
}

func applyDefaults(selectors []CertificateSelector, defaults CertificateSelector) {
	for i := range selectors {
		if selectors[i].Store == "" {
			selectors[i].Store = defaults.Store
		}
		if selectors[i].Location == "" {
			selectors[i].Location = defaults.Location
		}
		if len(defaults.Tags) > 0 {
			selectors[i].Tags = append(append([]string(nil), defaults.Tags...), selectors[i].Tags...)
		}
	}
}

func parseSelectorBlock(d *caddyfile.Dispenser) (CertificateSelector, error) {
	var selector CertificateSelector
	args := d.RemainingArgs()
	if len(args) > 1 {
		return CertificateSelector{}, d.ArgErr()
	}
	if len(args) == 1 {
		selector.Thumbprint = args[0]
	}

	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "store":
			if !d.AllArgs(&selector.Store) {
				return CertificateSelector{}, d.ArgErr()
			}

		case "location":
			if !d.AllArgs(&selector.Location) {
				return CertificateSelector{}, d.ArgErr()
			}

		case "thumbprint":
			value, err := readJoinedArgs(d)
			if err != nil {
				return CertificateSelector{}, err
			}
			selector.Thumbprint = value

		case "subject":
			if !d.AllArgs(&selector.Subject) {
				return CertificateSelector{}, d.ArgErr()
			}

		case "dns_name":
			if !d.AllArgs(&selector.DNSName) {
				return CertificateSelector{}, d.ArgErr()
			}

		case "serial":
			value, err := readJoinedArgs(d)
			if err != nil {
				return CertificateSelector{}, err
			}
			selector.Serial = value

		case "tag":
			tags := d.RemainingArgs()
			if len(tags) == 0 {
				return CertificateSelector{}, d.ArgErr()
			}
			selector.Tags = append(selector.Tags, tags...)

		default:
			return CertificateSelector{}, d.Errf("unrecognized cert subdirective: %s", d.Val())
		}
	}
	return selector, nil
}

func readJoinedArgs(d *caddyfile.Dispenser) (string, error) {
	args := d.RemainingArgs()
	if len(args) == 0 {
		return "", d.ArgErr()
	}
	return strings.Join(args, ""), nil
}

func (s *CertificateSelector) normalizeAndValidate() error {
	if s.Store == "" {
		s.Store = "MY"
	}
	if s.Location == "" {
		s.Location = "current_user"
	}
	s.Location = strings.ToLower(strings.ReplaceAll(s.Location, "-", "_"))
	s.Thumbprint = normalizeHexIdentifier(s.Thumbprint)
	s.Serial = normalizeHexIdentifier(s.Serial)

	if !s.hasMatcher() {
		return fmt.Errorf("one of thumbprint, subject, dns_name, or serial must be set")
	}
	if s.Location != "current_user" && s.Location != "local_machine" {
		return fmt.Errorf("unsupported location %q: use current_user or local_machine", s.Location)
	}
	return nil
}

func (s CertificateSelector) hasMatcher() bool {
	return s.Thumbprint != "" || s.Subject != "" || s.DNSName != "" || s.Serial != ""
}

func (s CertificateSelector) matches(cert *x509.Certificate, der []byte) bool {
	if s.Thumbprint != "" {
		sum := sha1.Sum(der)
		if normalizeHexIdentifier(hex.EncodeToString(sum[:])) != s.Thumbprint {
			return false
		}
	}

	if s.Serial != "" && normalizeHexIdentifier(cert.SerialNumber.Text(16)) != s.Serial {
		return false
	}

	if s.Subject != "" {
		subject := cert.Subject.String()
		if !strings.EqualFold(cert.Subject.CommonName, s.Subject) &&
			!strings.Contains(strings.ToLower(subject), strings.ToLower(s.Subject)) {
			return false
		}
	}

	if s.DNSName != "" {
		var found bool
		for _, name := range cert.DNSNames {
			if strings.EqualFold(name, s.DNSName) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	return true
}

func caddyfileTag(h httpcaddyfile.Helper, selector CertificateSelector) string {
	identity := selector.Thumbprint
	if identity == "" {
		identity = selector.Serial
	}
	if identity == "" {
		identity = selector.DNSName
	}
	if identity == "" {
		identity = selector.Subject
	}
	return fmt.Sprintf("wincertstore_%x", sha1.Sum([]byte(h.File()+":"+identity)))
}

func normalizeHexIdentifier(value string) string {
	value = strings.TrimSpace(value)
	replacer := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "", "\r", "", "\n", "")
	return strings.ToUpper(replacer.Replace(value))
}

func certificateFromDER(chainDER [][]byte, signer any) (tls.Certificate, error) {
	if len(chainDER) == 0 {
		return tls.Certificate{}, fmt.Errorf("certificate chain is empty")
	}
	cert, err := x509.ParseCertificate(chainDER[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: chainDER,
		PrivateKey:  signer,
		Leaf:        cert,
	}, nil
}

var (
	_ caddytls.CertificateLoader = (Loader)(nil)
	_ caddy.Provisioner          = (Loader)(nil)
	_ caddyfile.Unmarshaler      = (*Loader)(nil)
)
