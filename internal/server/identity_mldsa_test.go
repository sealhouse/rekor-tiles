// Copyright 2026 The Sigstore Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/sigstore/fulcio/pkg/config"
	rekor_pb "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/rekor-tiles/v2/internal/algorithmregistry"
	pb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/transparency-dev/formats/proof"
	"google.golang.org/grpc"
)

// setupMockMLDSAOIDC starts an issuer that signs its tokens with ML-DSA-44 and returns
// its config, a token for foo@example.com, and its URL.
func setupMockMLDSAOIDC(t *testing.T) (*config.FulcioConfig, string, string) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.MLDSA44, Key: priv}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "mldsa-key"))
	require.NoError(t, err)

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                srv.URL,
			"jwks_uri":                              srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{string(jose.MLDSA44)},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		jwk := jose.JSONWebKey{Key: priv.PublicKey(), KeyID: "mldsa-key", Algorithm: string(jose.MLDSA44), Use: "sig"}
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	claims := struct {
		jwt.Claims
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}{
		Claims: jwt.Claims{
			Issuer:   srv.URL,
			Subject:  "test-sub",
			Audience: jwt.Audience{"sigstore"},
			Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
			IssuedAt: jwt.NewNumericDate(time.Now()),
		},
		Email:         "foo@example.com",
		EmailVerified: true,
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	require.NoError(t, err)

	cfg, err := config.Read(fmt.Appendf(nil, `{
		"OIDCIssuers": {
			"%s": {
				"IssuerURL": "%s",
				"ClientID":  "sigstore",
				"Type":      "email"
			}
		}
	}`, srv.URL, srv.URL))
	require.NoError(t, err)
	return cfg, tok, srv.URL
}

func TestCreateIdentityEntryMLDSAOIDC(t *testing.T) {
	cfg, tok, issuerURL := setupMockMLDSAOIDC(t)
	algReg, err := algorithmregistry.IdentityAlgorithmRegistry(nil)
	require.NoError(t, err)

	proofHash := sha256.Sum256([]byte("proof"))
	storage := &mockStorage{
		addOrGetFn: func() (*rekor_pb.TransparencyLogEntry, bool, error) {
			return &rekor_pb.TransparencyLogEntry{
				InclusionProof: &rekor_pb.InclusionProof{
					LogIndex:   1,
					Hashes:     [][]byte{proofHash[:]},
					Checkpoint: &rekor_pb.Checkpoint{Envelope: "checkpoint\n"},
				},
			}, false, nil
		},
	}
	server := NewIdentityServer(storage, false, algReg, cfg)

	msgHash := sha256.Sum256([]byte("hello world"))
	ctx := grpc.NewContextWithServerTransportStream(context.Background(), &mockTransportStream{})
	body, err := server.CreateEntry(ctx, &pb.IdentityRequestV001{
		Credential: &pb.IdentityRequestV001_Oidc{Oidc: &pb.OidcCredential{Token: tok}},
		Message:    msgHash[:],
	})
	require.NoError(t, err)

	var p proof.TLogProof
	require.NoError(t, p.Unmarshal(body.Data))
	assert.Equal(t, uint64(1), p.Index)
	assert.Equal(t, fmt.Appendf(nil, "identity:foo@example.com\nissuer:%s\nsubject:test-sub", issuerURL), p.ExtraData)
}
