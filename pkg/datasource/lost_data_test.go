// Copyright 2026 The Inspektor Gadget authors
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

package datasource

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestReportLostDataAddsToLostDataTotal is not parallel: LostDataTotal is
// process-wide, so it checks the increase caused by its own reports only.
func TestReportLostDataAddsToLostDataTotal(t *testing.T) {
	ds1, err := New(TypeSingle, "lost1")
	require.NoError(t, err)
	ds2, err := New(TypeArray, "lost2")
	require.NoError(t, err)

	before := LostDataTotal()

	ds1.ReportLostData(5)
	require.Equal(t, before+5, LostDataTotal(), "the count must include the lost samples at once")

	ds2.ReportLostData(3)
	ds1.ReportLostData(0)
	require.Equal(t, before+8, LostDataTotal(), "reports from every data source add up, by sample count")
}
