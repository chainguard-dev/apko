// Copyright 2026 Chainguard, Inc.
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

package client

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestGetRemoteIndexUnparseableURLDoesNotLeak covers a password that
// url.Parse rejects (an unescaped "/"): its error quotes the URL, and its
// cause can quote part of the password.
func TestGetRemoteIndexUnparseableURLDoesNotLeak(t *testing.T) {
	const secret = "SUPERSECRET"
	_, err := New(nil).GetRemoteIndex(context.Background(), "https://apkuser:"+secret+"/x@127.0.0.1:1/os", X86_64Arch)
	require.Error(t, err)
	require.NotContains(t, err.Error(), secret)
}
