package fetch

import (
	"net/http"
	"strings"

	"golang.org/x/oauth2"
)

// GoogleCloudStorageReadOnlyScope is the OAuth2 scope requested for
// tokens attached by NewGoogleCloudStorageRoundTripper.
const GoogleCloudStorageReadOnlyScope = "https://www.googleapis.com/auth/devstorage.read_only"

const googleCloudStorageHost = "storage.googleapis.com"

type googleCloudStorageRoundTripper struct {
	base        http.RoundTripper
	tokenSource oauth2.TokenSource
}

// NewGoogleCloudStorageRoundTripper creates an http.RoundTripper that
// attaches a bearer token from tokenSource to HTTPS requests for
// storage.googleapis.com. The check is applied to every request,
// including those that follow a redirect, so the token is never sent
// to any other host. Requests that already carry an Authorization
// header are forwarded unchanged.
func NewGoogleCloudStorageRoundTripper(base http.RoundTripper, tokenSource oauth2.TokenSource) http.RoundTripper {
	return &googleCloudStorageRoundTripper{
		base:        base,
		tokenSource: tokenSource,
	}
}

func isGoogleCloudStorageURL(req *http.Request) bool {
	u := req.URL
	if u.Scheme != "https" || !strings.EqualFold(u.Hostname(), googleCloudStorageHost) {
		return false
	}
	port := u.Port()
	return port == "" || port == "443"
}

func (rt *googleCloudStorageRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !isGoogleCloudStorageURL(req) || req.Header.Get("Authorization") != "" {
		return rt.base.RoundTrip(req)
	}
	token, err := rt.tokenSource.Token()
	if err != nil {
		return nil, err
	}
	// RoundTrippers must not modify the provided request.
	newReq := req.Clone(req.Context())
	token.SetAuthHeader(newReq)
	return rt.base.RoundTrip(newReq)
}
