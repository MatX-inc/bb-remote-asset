package fetch_test

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/buildbarn/bb-remote-asset/pkg/fetch"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

// recordingRoundTripper records every request it receives and answers
// each with the response returned by respond.
type recordingRoundTripper struct {
	requests []*http.Request
	respond  func(*http.Request) *http.Response
}

func (rt *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.requests = append(rt.requests, req)
	return rt.respond(req), nil
}

func okResponse(req *http.Request) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}
}

type errorTokenSource struct{}

func (errorTokenSource) Token() (*oauth2.Token, error) {
	return nil, errors.New("no credentials")
}

func newTestGoogleCloudStorageRoundTripper(base http.RoundTripper) http.RoundTripper {
	return fetch.NewGoogleCloudStorageRoundTripper(
		base,
		oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "secret", TokenType: "Bearer"}),
	)
}

func TestGoogleCloudStorageRoundTripperHosts(t *testing.T) {
	for _, tc := range []struct {
		url       string
		wantToken bool
	}{
		{"https://storage.googleapis.com/bucket/object", true},
		{"https://STORAGE.googleapis.com/bucket/object", true},
		{"https://storage.googleapis.com:443/bucket/object", true},
		{"http://storage.googleapis.com/bucket/object", false},
		{"https://storage.googleapis.com:8443/bucket/object", false},
		{"https://storage.googleapis.com.example.com/bucket/object", false},
		{"https://bucket.storage.googleapis.com/object", false},
		{"https://example.com/storage.googleapis.com/object", false},
	} {
		t.Run(tc.url, func(t *testing.T) {
			base := &recordingRoundTripper{respond: okResponse}
			req, err := http.NewRequest(http.MethodGet, tc.url, nil)
			require.NoError(t, err)

			_, err = newTestGoogleCloudStorageRoundTripper(base).RoundTrip(req)
			require.NoError(t, err)

			require.Len(t, base.requests, 1)
			got := base.requests[0].Header.Get("Authorization")
			if tc.wantToken {
				require.Equal(t, "Bearer secret", got)
			} else {
				require.Empty(t, got)
			}
			require.Empty(t, req.Header.Get("Authorization"), "caller's request must not be modified")
		})
	}
}

func TestGoogleCloudStorageRoundTripperKeepsExistingAuthorization(t *testing.T) {
	base := &recordingRoundTripper{respond: okResponse}
	req, err := http.NewRequest(http.MethodGet, "https://storage.googleapis.com/bucket/object", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer forwarded")

	_, err = newTestGoogleCloudStorageRoundTripper(base).RoundTrip(req)
	require.NoError(t, err)

	require.Len(t, base.requests, 1)
	require.Equal(t, "Bearer forwarded", base.requests[0].Header.Get("Authorization"))
}

func TestGoogleCloudStorageRoundTripperTokenError(t *testing.T) {
	base := &recordingRoundTripper{respond: okResponse}
	req, err := http.NewRequest(http.MethodGet, "https://storage.googleapis.com/bucket/object", nil)
	require.NoError(t, err)

	_, err = fetch.NewGoogleCloudStorageRoundTripper(base, errorTokenSource{}).RoundTrip(req)
	require.ErrorContains(t, err, "no credentials")
	require.Empty(t, base.requests, "no request may be sent without the token")
}

func TestGoogleCloudStorageRoundTripperRedirectDropsToken(t *testing.T) {
	base := &recordingRoundTripper{
		respond: func(req *http.Request) *http.Response {
			if req.URL.Host == "storage.googleapis.com" {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{"https://example.com/elsewhere"}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    req,
				}
			}
			return okResponse(req)
		},
	}
	client := &http.Client{Transport: newTestGoogleCloudStorageRoundTripper(base)}

	resp, err := client.Get("https://storage.googleapis.com/bucket/object")
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())

	require.Len(t, base.requests, 2)
	require.Equal(t, "Bearer secret", base.requests[0].Header.Get("Authorization"))
	require.Equal(t, "example.com", base.requests[1].URL.Host)
	require.Empty(t, base.requests[1].Header.Get("Authorization"))
}
