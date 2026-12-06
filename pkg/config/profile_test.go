package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestStoreMigratesLegacyConfigurationAndDropsSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	legacy := `openai_provider: ollama
openai_model: llama3
openai_api_endpoint: http://127.0.0.1:11434/v1
openai_api_key: legacy-api-key
api_token: legacy-api-token
namespace: payments
analyzers: PodAnalyzer, ServiceAnalyzer
`
	if err := os.WriteFile(path, []byte(legacy), 0600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.SchemaVersion != UserConfigSchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", got.SchemaVersion, UserConfigSchemaVersion)
	}
	if got.DefaultProfile != "default" {
		t.Fatalf("DefaultProfile = %q, want default", got.DefaultProfile)
	}
	if len(got.Profiles) != 1 || got.Profiles[0].Provider != "ollama" {
		t.Fatalf("Profiles = %#v, want migrated ollama profile", got.Profiles)
	}
	if got.Settings.Namespace != "payments" || len(got.Settings.Analyzers) != 2 {
		t.Fatalf("Settings = %#v, want migrated scan settings", got.Settings)
	}

	rewritten, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read migrated config: %v", err)
	}
	text := string(rewritten)
	for _, secret := range []string{"legacy-api-key", "legacy-api-token", "openai_api_key", "api_token"} {
		if strings.Contains(text, secret) {
			t.Fatalf("migrated config contains secret material %q: %s", secret, text)
		}
	}
	if !strings.Contains(text, "schema_version: "+UserConfigSchemaVersion) {
		t.Fatalf("migrated config missing schema version: %s", text)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat migrated config: %v", err)
	}
	if gotMode := info.Mode().Perm(); gotMode != 0600 {
		t.Fatalf("migrated config mode = %o, want 600", gotMode)
	}
}

func TestResolveConfigUsesFlagEnvironmentAndFilePrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	fileConfig := NewUserConfig()
	fileConfig.DefaultProfile = "local"
	fileConfig.Profiles = []ProviderProfile{{
		Name:     "local",
		Provider: "file-provider",
		Model:    "file-model",
		BaseURL:  "http://127.0.0.1:8080/v1",
	}}
	fileConfig.Settings.Namespace = "file-namespace"
	fileConfig.Settings.LabelSelector = "team=file"
	fileConfig.Settings.ScanJitter = "3s"
	fileConfig.Settings.LeaderElection = true
	fileConfig.Settings.LeaderElectionNamespace = "sre"
	fileConfig.Settings.LeaderElectionID = "lease-file"
	fileConfig.Settings.LeaderElectionIdentity = "worker-a"
	if err := store.Save(fileConfig); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	resolved, _, err := ResolveConfig(ResolveOptions{
		Path: path,
		Environment: map[string]string{
			"OPENAI_PROVIDER":           "env-provider",
			"OPENAI_MODEL":              "env-model",
			"NAMESPACE":                 "env-namespace",
			"SRE_LABEL_SELECTOR":        "team=env",
			"OPENAI_ENDPOINT_ALLOWLIST": "https://endpoint.example.test/backend-api/codex",
			"OPENAI_API_KEY":            "env-api-key",
		},
		Flags: map[string]string{
			"openai-provider": "flag-provider",
			"namespace":       "flag-namespace",
		},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() error = %v", err)
	}
	if resolved.OpenAIProvider != "flag-provider" || resolved.Namespace != "flag-namespace" {
		t.Fatalf("flag precedence result = provider %q namespace %q", resolved.OpenAIProvider, resolved.Namespace)
	}
	if resolved.OpenAIModel != "env-model" || resolved.LabelSelector != "team=env" {
		t.Fatalf("environment precedence result = model %q selector %q", resolved.OpenAIModel, resolved.LabelSelector)
	}
	if resolved.OpenAIAPIEndpoint != "http://127.0.0.1:8080/v1" {
		t.Fatalf("file profile API endpoint = %q, want file value", resolved.OpenAIAPIEndpoint)
	}
	if resolved.OpenAIAPIKey != "env-api-key" {
		t.Fatalf("environment API key = %q, want env-api-key", resolved.OpenAIAPIKey)
	}
	if !reflect.DeepEqual(resolved.OpenAIEndpointAllowlist, []string{"https://endpoint.example.test/backend-api/codex"}) {
		t.Fatalf("environment endpoint allowlist = %#v", resolved.OpenAIEndpointAllowlist)
	}
	if resolved.ScanJitter != 3*time.Second || !resolved.LeaderElection || resolved.LeaderElectionNamespace != "sre" || resolved.LeaderElectionID != "lease-file" || resolved.LeaderElectionIdentity != "worker-a" {
		t.Fatalf("resolved scheduler settings = %#v", resolved)
	}
}

func TestResolveConfigReadsEventTriggerSettingsWithFlagPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("schema_version: config/v1\n"), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	resolved, _, err := ResolveConfig(ResolveOptions{
		Path: path,
		Environment: map[string]string{
			"SRE_EVENT_DRIVEN_SCANNING": "false",
			"SRE_EVENT_QUEUE_CAPACITY":  "32",
			"SRE_EVENT_DEBOUNCE":        "750ms",
		},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() environment error = %v", err)
	}
	if resolved.EventDrivenScanning || resolved.EventQueueCapacity != 32 || resolved.EventDebounce != 750*time.Millisecond {
		t.Fatalf("environment event settings = enabled %t capacity %d debounce %s", resolved.EventDrivenScanning, resolved.EventQueueCapacity, resolved.EventDebounce)
	}

	resolved, _, err = ResolveConfig(ResolveOptions{
		Path: path,
		Environment: map[string]string{
			"SRE_EVENT_DRIVEN_SCANNING": "false",
			"SRE_EVENT_QUEUE_CAPACITY":  "32",
			"SRE_EVENT_DEBOUNCE":        "750ms",
		},
		Flags: map[string]string{
			"event-driven-scanning": "true",
			"event-queue-capacity":  "64",
			"event-debounce":        "2s",
		},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() flag error = %v", err)
	}
	if !resolved.EventDrivenScanning || resolved.EventQueueCapacity != 64 || resolved.EventDebounce != 2*time.Second {
		t.Fatalf("flag event settings = enabled %t capacity %d debounce %s", resolved.EventDrivenScanning, resolved.EventQueueCapacity, resolved.EventDebounce)
	}

	resolved, _, err = ResolveConfig(ResolveOptions{Path: path, Environment: map[string]string{}})
	if err != nil {
		t.Fatalf("ResolveConfig() defaults error = %v", err)
	}
	if !resolved.EventDrivenScanning || resolved.EventQueueCapacity <= 0 || resolved.EventDebounce <= 0 {
		t.Fatalf("default event settings = enabled %t capacity %d debounce %s", resolved.EventDrivenScanning, resolved.EventQueueCapacity, resolved.EventDebounce)
	}

	resolved, _, err = ResolveConfig(ResolveOptions{
		Path:        path,
		Environment: map[string]string{"SRE_EVENT_DEBOUNCE": "0"},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() zero-debounce error = %v", err)
	}
	if resolved.EventDebounce != 0 {
		t.Fatalf("explicit zero debounce = %s, want immediate event handling", resolved.EventDebounce)
	}
}

func TestResolveConfigUsesProviderModePrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	userConfig := NewUserConfig()
	userConfig.DefaultProfile = "aws"
	userConfig.Profiles = []ProviderProfile{{
		Name:     "aws",
		Provider: "bedrock",
		Mode:     "aws",
	}}
	userConfig.Settings.OpenAIMode = "local"
	if err := store.Save(userConfig); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	resolved, _, err := ResolveConfig(ResolveOptions{
		Path:        path,
		Environment: map[string]string{"OPENAI_MODE": "remote"},
		Flags:       map[string]string{"openai-mode": "aws"},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() error = %v", err)
	}
	if resolved.OpenAIMode != "aws" {
		t.Fatalf("flag OpenAIMode = %q, want aws", resolved.OpenAIMode)
	}

	resolved, _, err = ResolveConfig(ResolveOptions{
		Path:        path,
		Environment: map[string]string{"OPENAI_MODE": "remote"},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() environment error = %v", err)
	}
	if resolved.OpenAIMode != "remote" {
		t.Fatalf("environment OpenAIMode = %q, want remote", resolved.OpenAIMode)
	}

	resolved, _, err = ResolveConfig(ResolveOptions{Path: path, Environment: map[string]string{}})
	if err != nil {
		t.Fatalf("ResolveConfig() profile error = %v", err)
	}
	if resolved.OpenAIMode != "aws" {
		t.Fatalf("profile OpenAIMode = %q, want aws", resolved.OpenAIMode)
	}
}

func TestResolveConfigUsesTransientProviderHeadersAndProfileTransportSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	userConfig := NewUserConfig()
	userConfig.DefaultProfile = "remote"
	userConfig.Profiles = []ProviderProfile{{
		Name:         "remote",
		Provider:     "custom",
		Model:        "model",
		BaseURL:      "https://provider.example.test/v1",
		Organization: "profile-org",
		ProxyURL:     "https://profile-proxy.example.test",
	}}
	if err := store.Save(userConfig); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	resolved, persisted, err := ResolveConfig(ResolveOptions{
		Path:        path,
		Environment: map[string]string{"OPENAI_CUSTOM_HEADERS": "X-Env:env", "OPENAI_ORGANIZATION": "env-org"},
		Flags:       map[string]string{"openai-headers": "X-Flag:flag", "openai-organization": "flag-org"},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() error = %v", err)
	}
	if !reflect.DeepEqual(resolved.OpenAIHeaders, []string{"X-Flag:flag"}) {
		t.Fatalf("flag OpenAIHeaders = %#v", resolved.OpenAIHeaders)
	}
	if resolved.OpenAIOrganization != "flag-org" || resolved.OpenAIProxyURL != "https://profile-proxy.example.test" {
		t.Fatalf("resolved provider transport settings = organization %q proxy %q", resolved.OpenAIOrganization, resolved.OpenAIProxyURL)
	}
	if len(persisted.Settings.AllowedOrigins) != 0 {
		t.Fatalf("unexpected unrelated persisted settings = %#v", persisted.Settings)
	}

	resolved, _, err = ResolveConfig(ResolveOptions{
		Path:        path,
		Environment: map[string]string{"OPENAI_CUSTOM_HEADERS": "X-Env:env", "OPENAI_ORGANIZATION": "env-org"},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() environment error = %v", err)
	}
	if !reflect.DeepEqual(resolved.OpenAIHeaders, []string{"X-Env:env"}) || resolved.OpenAIOrganization != "env-org" {
		t.Fatalf("environment provider settings = headers %#v organization %q", resolved.OpenAIHeaders, resolved.OpenAIOrganization)
	}

	resolved, _, err = ResolveConfig(ResolveOptions{Path: path, Environment: map[string]string{}})
	if err != nil {
		t.Fatalf("ResolveConfig() profile error = %v", err)
	}
	if resolved.OpenAIOrganization != "profile-org" || resolved.OpenAIProxyURL != "https://profile-proxy.example.test" || len(resolved.OpenAIHeaders) != 0 {
		t.Fatalf("profile provider settings = headers %#v organization %q proxy %q", resolved.OpenAIHeaders, resolved.OpenAIOrganization, resolved.OpenAIProxyURL)
	}
}

func TestResolveConfigAWSEKSUsesFlagEnvironmentAndProfilePrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	userConfig := NewUserConfig()
	userConfig.DefaultProfile = "production"
	userConfig.Profiles = []ProviderProfile{{
		Name:     "production",
		Provider: "openai",
		Model:    "gpt-4o",
	}}
	userConfig.Settings.EnableAWSEKS = false
	userConfig.Settings.AWSRegion = "profile-region"
	userConfig.Settings.EKSClusterName = "profile-cluster"
	if err := store.Save(userConfig); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	environment := map[string]string{
		"SRE_ENABLE_AWS_EKS":   "true",
		"AWS_REGION":           "env-region",
		"SRE_EKS_CLUSTER_NAME": "env-cluster",
	}
	flags := map[string]string{
		"enable-aws-eks":   "false",
		"aws-region":       "flag-region",
		"eks-cluster-name": "flag-cluster",
	}

	resolved, _, err := ResolveConfig(ResolveOptions{Path: path, Environment: environment, Flags: flags})
	if err != nil {
		t.Fatalf("ResolveConfig() with flags error = %v", err)
	}
	if resolved.EnableAWSEKS || resolved.AWSRegion != "flag-region" || resolved.EKSClusterName != "flag-cluster" {
		t.Fatalf("flag AWS/EKS settings = enabled %t region %q cluster %q", resolved.EnableAWSEKS, resolved.AWSRegion, resolved.EKSClusterName)
	}

	resolved, _, err = ResolveConfig(ResolveOptions{Path: path, Environment: environment})
	if err != nil {
		t.Fatalf("ResolveConfig() with environment error = %v", err)
	}
	if !resolved.EnableAWSEKS || resolved.AWSRegion != "env-region" || resolved.EKSClusterName != "env-cluster" {
		t.Fatalf("environment AWS/EKS settings = enabled %t region %q cluster %q", resolved.EnableAWSEKS, resolved.AWSRegion, resolved.EKSClusterName)
	}

	resolved, _, err = ResolveConfig(ResolveOptions{Path: path, Environment: map[string]string{}})
	if err != nil {
		t.Fatalf("ResolveConfig() with profile error = %v", err)
	}
	if resolved.EnableAWSEKS || resolved.AWSRegion != "profile-region" || resolved.EKSClusterName != "profile-cluster" {
		t.Fatalf("profile AWS/EKS settings = enabled %t region %q cluster %q", resolved.EnableAWSEKS, resolved.AWSRegion, resolved.EKSClusterName)
	}
}

func TestResolveConfigAWSEKSProfileSettingsRemainSecretFree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	profileSecret := "profile-api-key-secret"
	userConfig := NewUserConfig()
	userConfig.DefaultProfile = "production"
	userConfig.Profiles = []ProviderProfile{{
		Name:     "production",
		Provider: "openai",
		APIKey:   profileSecret,
	}}
	userConfig.Settings.EnableAWSEKS = true
	userConfig.Settings.AWSRegion = "us-west-2"
	userConfig.Settings.EKSClusterName = "sre-prod"
	if err := store.Save(userConfig); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	openaiSecret := "runtime-openai-secret"
	apiSecret := "runtime-api-secret"
	resolved, persisted, err := ResolveConfig(ResolveOptions{
		Path: path,
		Environment: map[string]string{
			"OPENAI_API_KEY": openaiSecret,
			"SRE_API_TOKEN":  apiSecret,
		},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() error = %v", err)
	}
	if resolved.OpenAIAPIKey != openaiSecret || resolved.APIToken != apiSecret {
		t.Fatalf("runtime credentials = OpenAIAPIKey %q APIToken %q", resolved.OpenAIAPIKey, resolved.APIToken)
	}
	if !resolved.EnableAWSEKS || resolved.AWSRegion != "us-west-2" || resolved.EKSClusterName != "sre-prod" {
		t.Fatalf("runtime AWS/EKS settings = enabled %t region %q cluster %q", resolved.EnableAWSEKS, resolved.AWSRegion, resolved.EKSClusterName)
	}
	if len(persisted.Profiles) != 1 || persisted.Profiles[0].APIKey != "" {
		t.Fatalf("persisted profile retained API key: %#v", persisted.Profiles)
	}

	encoded, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("marshal persisted config: %v", err)
	}
	for _, secret := range []string{profileSecret, openaiSecret, apiSecret} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("persisted runtime config contains secret %q: %s", secret, encoded)
		}
	}
	if !strings.Contains(string(encoded), `"enable_aws_eks":true`) || !strings.Contains(string(encoded), `"aws_region":"us-west-2"`) || !strings.Contains(string(encoded), `"eks_cluster_name":"sre-prod"`) {
		t.Fatalf("persisted runtime config omitted AWS/EKS settings: %s", encoded)
	}
}

func TestResolveConfigPlaybookSettingsUsePrecedenceAndKeepDatabaseRuntimeOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	enabled := false
	fileConfidence := 0.55
	fileSourceBytes := 1024
	fileStepCount := 2
	fileTotalTextBytes := 4096
	userConfig := NewUserConfig()
	userConfig.Settings.PlaybookEnabled = &enabled
	userConfig.Settings.PlaybookLearningMode = "OBSERVE_ONLY"
	userConfig.Settings.PlaybookMinConfidence = &fileConfidence
	userConfig.Settings.PlaybookAllowedActions = []string{"Manual"}
	userConfig.Settings.PlaybookAllowedNamespaces = []string{"file"}
	userConfig.Settings.PlaybookAllowedKinds = []string{"Pod"}
	userConfig.Settings.PlaybookMaxSourceBytes = &fileSourceBytes
	userConfig.Settings.PlaybookMaxStepCount = &fileStepCount
	userConfig.Settings.PlaybookMaxTotalTextBytes = &fileTotalTextBytes
	if err := store.Save(userConfig); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	secretURL := "postgres://user:runtime-secret@db.example.test:5432/sre"
	resolved, persisted, err := ResolveConfig(ResolveOptions{
		Path: path,
		Environment: map[string]string{
			"SRE_DATABASE_URL":                  secretURL,
			"SRE_PLAYBOOK_ENABLED":              "true",
			"SRE_PLAYBOOK_LEARNING_MODE":        "AUTO_DRAFT",
			"SRE_PLAYBOOK_MIN_CONFIDENCE":       "0.7",
			"SRE_PLAYBOOK_ALLOWED_ACTIONS":      "Manual,GitOpsPR",
			"SRE_PLAYBOOK_ALLOWED_NAMESPACES":   "env",
			"SRE_PLAYBOOK_ALLOWED_KINDS":        "Deployment",
			"SRE_PLAYBOOK_MAX_SOURCE_BYTES":     "2048",
			"SRE_PLAYBOOK_MAX_STEP_COUNT":       "4",
			"SRE_PLAYBOOK_MAX_TOTAL_TEXT_BYTES": "8192",
		},
		Flags: map[string]string{
			"playbook-learning-mode":        "DISABLED",
			"playbook-min-confidence":       "0.9",
			"playbook-allowed-actions":      "Manual",
			"playbook-max-step-count":       "1",
			"playbook-max-total-text-bytes": "16384",
		},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() error = %v", err)
	}
	if resolved.DatabaseURL != secretURL || !resolved.PlaybookEnabled {
		t.Fatalf("resolved database/playbook enablement = url %q enabled %t", resolved.DatabaseURL, resolved.PlaybookEnabled)
	}
	if resolved.PlaybookLearningMode != "DISABLED" || resolved.PlaybookMinConfidence != 0.9 || resolved.PlaybookMaxSourceBytes != 2048 || resolved.PlaybookMaxStepCount != 1 || resolved.PlaybookMaxTotalTextBytes != 16384 {
		t.Fatalf("resolved playbook scalars = mode %q confidence %v source bytes %d step count %d total text bytes %d", resolved.PlaybookLearningMode, resolved.PlaybookMinConfidence, resolved.PlaybookMaxSourceBytes, resolved.PlaybookMaxStepCount, resolved.PlaybookMaxTotalTextBytes)
	}
	if !reflect.DeepEqual(resolved.PlaybookAllowedActions, []string{"Manual"}) {
		t.Fatalf("resolved PlaybookAllowedActions = %#v", resolved.PlaybookAllowedActions)
	}
	if !reflect.DeepEqual(resolved.PlaybookAllowedNamespaces, []string{"env"}) || !reflect.DeepEqual(resolved.PlaybookAllowedKinds, []string{"Deployment"}) {
		t.Fatalf("resolved playbook scope = namespaces %#v kinds %#v", resolved.PlaybookAllowedNamespaces, resolved.PlaybookAllowedKinds)
	}

	encoded, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("marshal persisted config: %v", err)
	}
	if strings.Contains(string(encoded), "runtime-secret") || strings.Contains(string(encoded), "database_url") {
		t.Fatalf("persisted runtime config contains database material: %s", encoded)
	}
}

func TestResolveConfigRejectsExplicitNonpositivePlaybookLimits(t *testing.T) {
	tests := []struct {
		name           string
		flagKey        string
		environmentKey string
	}{
		{name: "source bytes", flagKey: "playbook-max-source-bytes", environmentKey: "SRE_PLAYBOOK_MAX_SOURCE_BYTES"},
		{name: "step count", flagKey: "playbook-max-step-count", environmentKey: "SRE_PLAYBOOK_MAX_STEP_COUNT"},
		{name: "total text bytes", flagKey: "playbook-max-total-text-bytes", environmentKey: "SRE_PLAYBOOK_MAX_TOTAL_TEXT_BYTES"},
	}

	for _, test := range tests {
		t.Run(test.name+" from flag", func(t *testing.T) {
			_, _, err := ResolveConfig(ResolveOptions{
				Path:        filepath.Join(t.TempDir(), "config.yaml"),
				Environment: map[string]string{},
				Flags:       map[string]string{test.flagKey: "-1"},
			})
			if err == nil {
				t.Fatal("ResolveConfig() accepted an explicit negative flag value")
			}
		})

		t.Run(test.name+" from environment", func(t *testing.T) {
			_, _, err := ResolveConfig(ResolveOptions{
				Path:        filepath.Join(t.TempDir(), "config.yaml"),
				Environment: map[string]string{test.environmentKey: "0"},
			})
			if err == nil {
				t.Fatal("ResolveConfig() accepted an explicit zero environment value")
			}
		})
	}
}

func TestResolveConfigRejectsExplicitZeroPlaybookLimitFromProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(`schema_version: config/v1
settings:
  playbook_max_step_count: 0
`), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	if _, _, err := ResolveConfig(ResolveOptions{Path: path, Environment: map[string]string{}}); err == nil {
		t.Fatal("ResolveConfig() accepted an explicit zero profile limit")
	}
}

func TestStorePersistsPlaybookPolicyAndRejectsUnsafeBounds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	enabled := true
	confidence := 0.67
	maxSourceBytes := 4096
	maxStepCount := 5
	maxTotalTextBytes := 32768
	cfg := NewUserConfig()
	cfg.Settings.PlaybookEnabled = &enabled
	cfg.Settings.PlaybookLearningMode = "auto_draft"
	cfg.Settings.PlaybookMinConfidence = &confidence
	cfg.Settings.PlaybookAllowedActions = []string{"GitOpsPR", "Manual", "manual"}
	cfg.Settings.PlaybookAllowedNamespaces = []string{"payments", "platform"}
	cfg.Settings.PlaybookAllowedKinds = []string{"Deployment", "StatefulSet"}
	cfg.Settings.PlaybookMaxSourceBytes = &maxSourceBytes
	cfg.Settings.PlaybookMaxStepCount = &maxStepCount
	cfg.Settings.PlaybookMaxTotalTextBytes = &maxTotalTextBytes
	if err := SaveUserConfig(path, cfg); err != nil {
		t.Fatalf("SaveUserConfig() error = %v", err)
	}

	loaded, err := LoadUserConfig(path)
	if err != nil {
		t.Fatalf("LoadUserConfig() error = %v", err)
	}
	if loaded.Settings.PlaybookEnabled == nil || !*loaded.Settings.PlaybookEnabled {
		t.Fatalf("loaded PlaybookEnabled = %#v, want true pointer", loaded.Settings.PlaybookEnabled)
	}
	if loaded.Settings.PlaybookLearningMode != "AUTO_DRAFT" || loaded.Settings.PlaybookMinConfidence == nil || *loaded.Settings.PlaybookMinConfidence != 0.67 ||
		loaded.Settings.PlaybookMaxSourceBytes == nil || *loaded.Settings.PlaybookMaxSourceBytes != 4096 ||
		loaded.Settings.PlaybookMaxStepCount == nil || *loaded.Settings.PlaybookMaxStepCount != 5 ||
		loaded.Settings.PlaybookMaxTotalTextBytes == nil || *loaded.Settings.PlaybookMaxTotalTextBytes != 32768 {
		t.Fatalf("loaded playbook scalars = %#v", loaded.Settings)
	}
	if !reflect.DeepEqual(loaded.Settings.PlaybookAllowedActions, []string{"GitOpsPR", "Manual"}) {
		t.Fatalf("loaded PlaybookAllowedActions = %#v", loaded.Settings.PlaybookAllowedActions)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	text := string(data)
	for _, unsafe := range []string{"database_url", "SRE_DATABASE_URL", "postgres://"} {
		if strings.Contains(text, unsafe) {
			t.Fatalf("saved config contains runtime database material %q: %s", unsafe, text)
		}
	}
	if !strings.Contains(text, "playbook_learning_mode: AUTO_DRAFT") || !strings.Contains(text, "playbook_allowed_actions:") {
		t.Fatalf("saved config omitted playbook policy: %s", text)
	}

	cfg.Settings.PlaybookAllowedNamespaces = make([]string, MaxPlaybookPolicyListItems+1)
	for index := range cfg.Settings.PlaybookAllowedNamespaces {
		cfg.Settings.PlaybookAllowedNamespaces[index] = "namespace-" + strconv.Itoa(index)
	}
	if err := SaveUserConfig(filepath.Join(t.TempDir(), "too-many.yaml"), cfg); err == nil || !strings.Contains(err.Error(), "playbook allowed namespaces") {
		t.Fatalf("SaveUserConfig() error = %v, want list bound", err)
	}

	cfg.Settings.PlaybookAllowedNamespaces = []string{"payments", "platform"}
	cfg.Settings.PlaybookAllowedActions = []string{strings.Repeat("a", MaxPlaybookPolicyTextBytes+1)}
	if err := SaveUserConfig(filepath.Join(t.TempDir(), "too-long.yaml"), cfg); err == nil || !strings.Contains(err.Error(), "playbook allowed actions") {
		t.Fatalf("SaveUserConfig() error = %v, want text bound", err)
	}
}

func TestResolveConfigPreservesExplicitZeroPlaybookConfidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := `schema_version: config/v1
settings:
  playbook_min_confidence: 0
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	resolved, persisted, err := ResolveConfig(ResolveOptions{Path: path, Environment: map[string]string{}})
	if err != nil {
		t.Fatalf("ResolveConfig() error = %v", err)
	}
	if resolved.PlaybookMinConfidence != 0 {
		t.Fatalf("resolved PlaybookMinConfidence = %v, want explicit zero", resolved.PlaybookMinConfidence)
	}
	if persisted.Settings.PlaybookMinConfidence == nil || *persisted.Settings.PlaybookMinConfidence != 0 {
		t.Fatalf("persisted PlaybookMinConfidence = %v, want explicit zero", persisted.Settings.PlaybookMinConfidence)
	}
}

func TestLoadUserConfigRejectsNonFinitePlaybookConfidence(t *testing.T) {
	for _, value := range []string{".nan", ".inf"} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		data := `schema_version: config/v1
settings:
  playbook_learning_mode: AUTO_DRAFT
  playbook_min_confidence: ` + value + `
`
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		if _, err := LoadUserConfig(path); err == nil || !strings.Contains(err.Error(), "confidence") {
			t.Fatalf("LoadUserConfig() with playbook_min_confidence %s error = %v, want confidence bounds", value, err)
		}
	}
}

func TestResolveConfigRejectsPlaybookEnablementWithoutDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	enabled := true
	cfg := NewUserConfig()
	cfg.Settings.PlaybookEnabled = &enabled
	if err := SaveUserConfig(path, cfg); err != nil {
		t.Fatalf("SaveUserConfig() error = %v", err)
	}

	if _, _, err := ResolveConfig(ResolveOptions{Path: path, Environment: map[string]string{}}); err == nil || !strings.Contains(err.Error(), "database URL") {
		t.Fatalf("ResolveConfig() error = %v, want missing database URL", err)
	}
}

func TestResolveConfigUsesPersistedProviderWhenNoOverrideExists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	cfg := NewUserConfig()
	cfg.DefaultProfile = "local"
	cfg.Profiles = []ProviderProfile{{
		Name:     "local",
		Provider: "ollama",
		Model:    "llama3",
		BaseURL:  "http://127.0.0.1:11434/v1",
	}}
	cfg.Settings.PublicURL = "https://sre.example.test"
	if err := store.Save(cfg); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	resolved, _, err := ResolveConfig(ResolveOptions{Path: path, Environment: map[string]string{}})
	if err != nil {
		t.Fatalf("ResolveConfig() error = %v", err)
	}
	if resolved.OpenAIProvider != "ollama" || resolved.OpenAIModel != "llama3" || resolved.OpenAIAPIEndpoint != "http://127.0.0.1:11434/v1" {
		t.Fatalf("resolved provider = %#v", resolved)
	}
	if resolved.PublicURL != "https://sre.example.test" {
		t.Fatalf("resolved public URL = %q, want persisted setting", resolved.PublicURL)
	}
}

func TestStoreProviderAndFilterCRUDAndDefaults(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	if _, err := store.Load(); err != nil {
		t.Fatalf("initial Load() error = %v", err)
	}
	if err := store.CreateProfile(ProviderProfile{Name: "local", Provider: "ollama", BaseURL: "http://localhost:11434/v1"}); err != nil {
		t.Fatalf("CreateProfile() error = %v", err)
	}
	if err := store.SetDefaultProfile("local"); err != nil {
		t.Fatalf("SetDefaultProfile() error = %v", err)
	}
	if err := store.CreateFilter(AnalyzerFilter{Name: "workloads", Analyzers: []string{"PodAnalyzer", "DeploymentAnalyzer"}}); err != nil {
		t.Fatalf("CreateFilter() error = %v", err)
	}
	if err := store.SetDefaultFilter("workloads"); err != nil {
		t.Fatalf("SetDefaultFilter() error = %v", err)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("Load() after CRUD error = %v", err)
	}
	if got.DefaultProfile != "local" || got.DefaultFilter != "workloads" {
		t.Fatalf("defaults = profile %q filter %q", got.DefaultProfile, got.DefaultFilter)
	}
	if len(got.Profiles) != 1 || len(got.Filters) != 1 {
		t.Fatalf("CRUD collections = %d profiles, %d filters", len(got.Profiles), len(got.Filters))
	}
	if err := store.DeleteProfile("local"); err != nil {
		t.Fatalf("DeleteProfile() error = %v", err)
	}
	if err := store.DeleteFilter("workloads"); err != nil {
		t.Fatalf("DeleteFilter() error = %v", err)
	}
	got, err = store.Load()
	if err != nil {
		t.Fatalf("final Load() error = %v", err)
	}
	if got.DefaultProfile != "" || got.DefaultFilter != "" || len(got.Profiles) != 0 || len(got.Filters) != 0 {
		t.Fatalf("deleted state = %#v", got)
	}
}

func TestResolveConfigReasoningEffortFlagOverEnvironmentOverSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	store, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	userConfig := NewUserConfig()
	userConfig.Settings.OpenAIReasoningEffort = " Low "
	if err := store.Save(userConfig); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	for name, test := range map[string]struct {
		environment map[string]string
		flags       map[string]string
		want        string
	}{
		"settings file": {environment: map[string]string{}, want: "low"},
		"environment":   {environment: map[string]string{"OPENAI_REASONING_EFFORT": " MAX "}, want: "max"},
		"flag": {
			environment: map[string]string{"OPENAI_REASONING_EFFORT": "max"},
			flags:       map[string]string{"openai-reasoning-effort": "XHigh"},
			want:        "xhigh",
		},
	} {
		resolved, _, err := ResolveConfig(ResolveOptions{Path: path, Environment: test.environment, Flags: test.flags})
		if err != nil {
			t.Fatalf("ResolveConfig(%s) error = %v", name, err)
		}
		if resolved.OpenAIReasoningEffort != test.want {
			t.Errorf("%s OpenAIReasoningEffort = %q, want %q", name, resolved.OpenAIReasoningEffort, test.want)
		}
	}

	if resolved, _, err := ResolveConfig(ResolveOptions{Path: filepath.Join(t.TempDir(), "absent.yaml"), Environment: map[string]string{}}); err != nil || resolved.OpenAIReasoningEffort != "" {
		t.Fatalf("unset OpenAIReasoningEffort = %q (error %v), want none set", resolved.OpenAIReasoningEffort, err)
	}
}

func TestResolveConfigIgnoresRetiredPrefixSettingsAndEnvironment(t *testing.T) {
	retiredLower := "l" + "lm_"
	retiredUpper := "L" + "LM_"
	retiredFlag := "l" + "lm-"
	path := filepath.Join(t.TempDir(), "config.yaml")
	data := "schema_version: config/v1\nsettings:\n  " +
		retiredLower + "provider: ollama\n  " +
		retiredLower + "mode: local\n  " +
		retiredLower + "wire_api: responses\n  " +
		retiredLower + "reasoning_effort: high\n  " +
		retiredLower + "model: llama3\n  " +
		retiredLower + "base_url: http://127.0.0.1:11434/v1\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	resolved, _, err := ResolveConfig(ResolveOptions{
		Path: path,
		Environment: map[string]string{
			retiredUpper + "PROVIDER":           "codex",
			retiredUpper + "MODE":               "remote",
			retiredUpper + "WIRE_API":           "responses",
			retiredUpper + "REASONING_EFFORT":   "max",
			retiredUpper + "MODEL":              "gpt-6-luna",
			retiredUpper + "BASE_URL":           "https://retired.example.test/v1",
			retiredUpper + "ENDPOINT_ALLOWLIST": "https://retired.example.test/v1",
			retiredUpper + "ORGANIZATION":       "retired-org",
			retiredUpper + "PROXY_URL":          "https://proxy.retired.example.test",
			retiredUpper + "API_KEY":            "retired-secret",
			"SRE_" + retiredUpper + "API_KEY":   "retired-sre-secret",
			retiredUpper + "CUSTOM_HEADERS":     "X-Retired:1",
		},
		Flags: map[string]string{
			retiredFlag + "provider": "bedrock",
			retiredFlag + "mode":     "aws",
			retiredFlag + "headers":  "X-Retired-Flag:1",
		},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() error = %v", err)
	}
	if resolved.OpenAIProvider != "" || resolved.OpenAIMode != "" || resolved.OpenAIWireAPI != "" ||
		resolved.OpenAIReasoningEffort != "" || resolved.OpenAIModel != "" || resolved.OpenAIAPIEndpoint != "" ||
		len(resolved.OpenAIEndpointAllowlist) != 0 || resolved.OpenAIOrganization != "" ||
		resolved.OpenAIProxyURL != "" || resolved.OpenAIAPIKey != "" || len(resolved.OpenAIHeaders) != 0 {
		t.Fatalf("ResolveConfig() unexpectedly read retired prefix inputs: %#v", resolved)
	}
}

func TestResolveConfigBarkAndAgentSolverPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.yaml")
	resolvedDefaults, _, err := ResolveConfig(ResolveOptions{Path: path, Environment: map[string]string{}})
	if err != nil {
		t.Fatalf("ResolveConfig() defaults error = %v", err)
	}
	if !resolvedDefaults.AgentSolverAutoInvestigate ||
		resolvedDefaults.AgentSolverAutoMinOccurrences != DefaultAgentSolverAutoMinOccurrences ||
		resolvedDefaults.AgentSolverAutoMinAge != DefaultAgentSolverAutoMinAge ||
		resolvedDefaults.AgentSolverAutoMaxConcurrent != DefaultAgentSolverAutoMaxConcurrent ||
		resolvedDefaults.AgentSolverAutoCooldown != DefaultAgentSolverAutoCooldown ||
		resolvedDefaults.AgentSolverRuntimeFallback != DefaultAgentSolverRuntimeFallback ||
		!resolvedDefaults.AgentSolverProxyEnabled ||
		resolvedDefaults.AgentSolverGitOpsBaseBranch != DefaultAgentSolverGitOpsBaseBranch ||
		resolvedDefaults.AgentSolverGitOpsBranchPrefix != DefaultAgentSolverGitOpsBranchPrefix ||
		resolvedDefaults.AgentSolverVerifyTimeout != DefaultAgentSolverVerifyTimeout ||
		resolvedDefaults.BarkGroup != DefaultBarkGroup ||
		resolvedDefaults.BarkSound != DefaultBarkSound {
		t.Fatalf("ResolveConfig() unexpected defaults: %#v", resolvedDefaults)
	}

	resolved, _, err := ResolveConfig(ResolveOptions{
		Path: path,
		Environment: map[string]string{
			"BARK_URL":                              "https://api.day.app",
			"SRE_BARK_URL":                          "http://bark.bark.svc.cluster.local:8080",
			"SRE_BARK_DEVICE_KEYS":                  "env-key-1, env-key-2",
			"SRE_BARK_PROXY_URL":                    "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888",
			"SRE_BARK_GROUP":                        "EnvGroup",
			"SRE_BARK_ENCRYPTION_KEY":               "0123456789abcdef0123456789abcdef",
			"SRE_BARK_ENCRYPTION_IV":                "abcdef0123456789",
			"SRE_AGENT_SOLVER_ENABLED":              "true",
			"SRE_AGENT_SOLVER_HARNESS":              "agy",
			"SRE_AGENT_SOLVER_AUTO_INVESTIGATE":     "false",
			"SRE_AGENT_SOLVER_AUTO_MIN_OCCURRENCES": "5",
			"SRE_AGENT_SOLVER_ALLOWED_EGRESS_HOSTS": "api.openai.com,github.com",
			"SRE_AGENT_SOLVER_GITOPS_TOKEN":         "env-gitops-token",
			"SRE_AGENT_SOLVER_VERIFY_TIMEOUT":       "2m",
		},
		Flags: map[string]string{
			"bark-group":                       "FlagGroup",
			"agent-solver-auto-max-concurrent": "4",
		},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() env+flag error = %v", err)
	}
	if !resolved.AgentSolverEnabled ||
		resolved.AgentSolverHarness != "agy" ||
		resolved.AgentSolverAutoInvestigate ||
		resolved.AgentSolverAutoMinOccurrences != 5 ||
		resolved.AgentSolverAutoMaxConcurrent != 4 ||
		!reflect.DeepEqual(resolved.AgentSolverAllowedEgressHosts, []string{"api.openai.com", "github.com"}) ||
		resolved.AgentSolverGitOpsToken != "env-gitops-token" ||
		resolved.AgentSolverVerifyTimeout != 2*time.Minute {
		t.Fatalf("ResolveConfig() unexpected AgentSolver resolution: %#v", resolved)
	}
	if resolved.BarkURL != "http://bark.bark.svc.cluster.local:8080" ||
		!reflect.DeepEqual(resolved.BarkDeviceKeys, []string{"env-key-1", "env-key-2"}) ||
		resolved.BarkProxyURL != "http://vpn-gateway-home.home-egress-gateway.svc.cluster.local:8888" ||
		resolved.BarkGroup != "FlagGroup" ||
		resolved.BarkEncryptionKey != "0123456789abcdef0123456789abcdef" ||
		resolved.BarkEncryptionIV != "abcdef0123456789" {
		t.Fatalf("ResolveConfig() unexpected Bark resolution: %#v", resolved)
	}
}

func TestResolveConfigAutoPRMultiRepoAndObservability(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	reposJSON := `[{"key":"myk3s","url":"https://github.com/org/myk3s.git","default":true},{"key":"quantvibe","url":"https://github.com/quant-vibe/quantvibe.git"}]`
	resolved, _, err := ResolveConfig(ResolveOptions{
		Path: path,
		Environment: map[string]string{
			"SRE_AGENT_SOLVER_ENABLED":                "true",
			"SRE_AGENT_SOLVER_REPOS_JSON":             reposJSON,
			"SRE_AGENT_SOLVER_DENY_PATHS":             "data/.vault/**,.github/workflows/**",
			"SRE_AGENT_SOLVER_AUTO_PR_ENABLED":        "true",
			"SRE_AGENT_SOLVER_AUTO_PR_DRAFT":          "true",
			"SRE_AGENT_SOLVER_AUTO_PR_MIN_CONFIDENCE": "0.8",
			"SRE_AGENT_SOLVER_AUTO_PR_MAX_OPEN":       "7",
			"SRE_AGENT_SOLVER_AUTO_PR_CLOSE_RESOLVED": "true",
			"SRE_AGENT_SOLVER_AUTO_PR_AUTO_MERGE":     "false",
			"SRE_AGENT_SOLVER_PROMETHEUS_URL":         "http://monitoring-prometheus.monitoring.svc.cluster.local:9090",
			"SRE_ALERTMANAGER_URL":                    "http://monitoring-alertmanager.monitoring.svc.cluster.local:9093",
			"SRE_ALERTMANAGER_WEBHOOK_SECRET":         "am-secret-val",
			"SRE_GITHUB_APP_ID":                       "12345",
			"SRE_GITHUB_APP_INSTALLATION_ID":          "67890",
		},
	})
	if err != nil {
		t.Fatalf("ResolveConfig() error = %v", err)
	}
	if !resolved.AgentSolverAutoPREnabled || !resolved.AgentSolverAutoPRDraft || !resolved.AgentSolverAutoPRCloseResolved || resolved.AgentSolverAutoPRAutoMerge {
		t.Fatalf("unexpected auto-PR booleans: %+v", resolved)
	}
	if resolved.AgentSolverAutoPRMinConfidence != 0.8 || resolved.AgentSolverAutoPRMaxOpen != 7 {
		t.Fatalf("unexpected auto-PR thresholds: minConf=%v maxOpen=%d", resolved.AgentSolverAutoPRMinConfidence, resolved.AgentSolverAutoPRMaxOpen)
	}
	if resolved.AgentSolverReposJSON != reposJSON {
		t.Fatalf("AgentSolverReposJSON = %q, want %q", resolved.AgentSolverReposJSON, reposJSON)
	}
	if !reflect.DeepEqual(resolved.AgentSolverDenyPaths, []string{"data/.vault/**", ".github/workflows/**"}) {
		t.Fatalf("AgentSolverDenyPaths = %#v", resolved.AgentSolverDenyPaths)
	}
	if resolved.AgentSolverPrometheusURL != "http://monitoring-prometheus.monitoring.svc.cluster.local:9090" {
		t.Fatalf("AgentSolverPrometheusURL = %q", resolved.AgentSolverPrometheusURL)
	}
	if resolved.AgentSolverAlertmanagerURL != "http://monitoring-alertmanager.monitoring.svc.cluster.local:9093" {
		t.Fatalf("AgentSolverAlertmanagerURL fallback = %q", resolved.AgentSolverAlertmanagerURL)
	}
	if resolved.AlertmanagerWebhookSecret != "am-secret-val" || resolved.GitHubAppID != "12345" || resolved.GitHubAppInstallationID != "67890" {
		t.Fatalf("unexpected webhook/github app values")
	}
}
