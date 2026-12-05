package domain

// GroupCodexModelsManifestConfig controls which accounts fetch the Codex
// models catalog for an OpenAI, Anthropic, Kimi or Zhipu group. When enabled,
// discovery uses the accounts selected for the group.
type GroupCodexModelsManifestConfig struct {
	Enabled bool `json:"enabled"`
	// AccountIDs is the ordered list of pinned account IDs. Order decides
	// merge precedence for duplicate model slugs.
	AccountIDs []int64 `json:"account_ids,omitempty"`
	// FallbackToScheduler controls the behavior when no pinned account is
	// usable or all upstream fetches fail: use scheduler-based discovery for
	// OpenAI or the local catalog for other supported platforms when true.
	FallbackToScheduler bool `json:"fallback_to_scheduler,omitempty"`
	// KeepHiddenAutoModes keeps Codex automatic modes (codex-auto-*) that the
	// upstream manifest already hides from the picker, byte-for-byte, instead
	// of removing them when the group model list does not select them. Codex
	// then reviews approvals with its dedicated reviewer model, and an
	// otherwise untouched upstream manifest keeps the upstream ETag. It applies
	// to manifests fetched from upstream, with or without pinned accounts.
	KeepHiddenAutoModes bool `json:"keep_hidden_auto_modes,omitempty"`
}
