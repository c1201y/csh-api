package api

import (
	"encoding/json"
	"strings"
	"time"
)

// Contribution edits create a PR outside /api/submit; claim any preview/icon/upload OSS keys
// referenced by the submitted JSON so the orphan GC does not delete them while the PR is reviewed.
func (a *App) claimContributionKeys(text string) {
	var data map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(text, "\uFEFF")), &data); err != nil {
		return
	}
	keys := dlCollectOssKeys(data)
	if len(keys) == 0 {
		return
	}
	for attempt := 0; attempt < 3; attempt++ {
		if res := dlRegistryOp(a, map[string]any{"op": "file-claim", "keys": keys}); res != nil && dlBool(res["ok"]) {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	riskAudit(a, "contribute-claim-failed", map[string]any{"keys": keys})
}
