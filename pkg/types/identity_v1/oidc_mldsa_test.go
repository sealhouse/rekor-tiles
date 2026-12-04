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

package identity_v1

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/sigstore/fulcio/pkg/config"
	"github.com/sigstore/fulcio/pkg/server"
	pb "github.com/sigstore/rekor-tiles/v2/pkg/generated/protobuf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The leaf records the token's claims, not how it was signed, so an ML-DSA-44 token
// gives the same leaf as an RS256 token with the same claims.
func TestToLogEntry_OidcMLDSAValid(t *testing.T) {
	m := newMockOIDC(t)
	defer m.server.Close()

	cfgJSON := fmt.Sprintf(`{
		"OIDCIssuers": {
			"%s": {
				"IssuerURL": "%s",
				"ClientID":  "sigstore",
				"Type":      "email"
			}
		}
	}`, m.server.URL, m.server.URL)
	cfg, err := config.Read([]byte(cfgJSON))
	require.NoError(t, err)
	ctx := config.With(context.Background(), cfg)
	pool := server.NewIssuerPool(cfg)

	msgHash := sha256.Sum256([]byte("test message"))
	entry := func(tok string) ([]byte, []byte) {
		req := &pb.IdentityRequestV001{
			Credential: &pb.IdentityRequestV001_Oidc{Oidc: &pb.OidcCredential{Token: tok}},
			Message:    msgHash[:],
		}
		leaf, extraData, err := ToLogEntry(ctx, req, nil, pool)
		require.NoError(t, err)
		return leaf, extraData
	}

	rsaLeaf, rsaExtra := entry(m.token(t, "test-sub", "foo@example.com"))
	mldsaLeaf, mldsaExtra := entry(m.mldsaToken(t, jose.MLDSA44, "test-sub", "foo@example.com"))
	assert.Equal(t, rsaLeaf, mldsaLeaf)
	assert.Equal(t, rsaExtra, mldsaExtra)
	assert.Equal(t, fmt.Appendf(nil, "identity:foo@example.com\nissuer:%s\nsubject:test-sub", m.server.URL), mldsaExtra)
}
