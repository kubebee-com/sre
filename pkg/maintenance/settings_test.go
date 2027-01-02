package maintenance

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDefaultSettingsValidAndNormalized(t *testing.T) {
	def := DefaultSettings()
	got, err := NormalizeAndValidate(def)
	if err != nil {
		t.Fatalf("DefaultSettings() failed validation: %v", err)
	}
	if !EqualSettings(def, got) {
		t.Fatalf("DefaultSettings() not already normalized: got %+v want %+v", got, def)
	}
	schema := Schema("")
	if schema.ConfigPath != DefaultConfigPath || schema.YAMLRootPath != "cluster.auto_maintenance" {
		t.Fatalf("unexpected schema metadata: %+v", schema)
	}
	if len(schema.Fields.SafetyGates.Gates) != 5 {
		t.Fatalf("expected 5 safety gates in schema, got %d", len(schema.Fields.SafetyGates.Gates))
	}
}

func TestNormalizeAndValidateCanonicalizesAndChecksEdgeCases(t *testing.T) {
	in := DefaultSettings()
	in.OSUpdates.RebootDays = []string{" FR ", "su", "We"}
	in.OSUpdates.StartTime = "23:00"
	in.OSUpdates.EndTime = "01:30" // overnight 2h30m window
	in.OSUpdates.TimeZone = "UTC"
	in.OSUpdates.LockReleaseDelay = "0s"
	in.K3sUpgrade.Channel = " MINOR "
	in.K3sUpgrade.Day = " SA "
	in.K3sUpgrade.Window = "23:30-01:00"
	in.K3sUpgrade.Concurrency = 3
	in.K3sUpgrade.ApprovalMode = "AUTO_MERGE_PATCH_CVE"

	got, err := NormalizeAndValidate(in)
	if err != nil {
		t.Fatalf("NormalizeAndValidate(valid overnight) error = %v", err)
	}
	if strings.Join(got.OSUpdates.RebootDays, ",") != "su,we,fr" {
		t.Fatalf("expected canonical sorted reboot_days su,we,fr, got %v", got.OSUpdates.RebootDays)
	}
	if got.K3sUpgrade.Channel != ChannelMinor || got.K3sUpgrade.Day != "sa" || got.K3sUpgrade.ApprovalMode != ApprovalModePatchCVE {
		t.Fatalf("expected lowercased k3s fields, got %+v", got.K3sUpgrade)
	}

	// Empty reboot_days is allowed when auto_reboot_enabled is false.
	disabledReboot := DefaultSettings()
	disabledReboot.OSUpdates.AutoRebootEnabled = false
	disabledReboot.OSUpdates.RebootDays = nil
	if _, err := NormalizeAndValidate(disabledReboot); err != nil {
		t.Fatalf("expected empty reboot_days allowed when auto_reboot_enabled=false, got %v", err)
	}
}

func TestNormalizeAndValidateRejectsInvalidFields(t *testing.T) {
	cases := []struct {
		name      string
		mutate    func(*Settings)
		wantField string
	}{
		{
			name:      "empty reboot days when auto reboot enabled",
			mutate:    func(s *Settings) { s.OSUpdates.RebootDays = nil },
			wantField: "os_updates.reboot_days",
		},
		{
			name:      "invalid weekday token",
			mutate:    func(s *Settings) { s.OSUpdates.RebootDays = []string{"sunday"} },
			wantField: "os_updates.reboot_days",
		},
		{
			name:      "duplicate weekday",
			mutate:    func(s *Settings) { s.OSUpdates.RebootDays = []string{"su", "SU"} },
			wantField: "os_updates.reboot_days",
		},
		{
			name:      "non-padded start_time",
			mutate:    func(s *Settings) { s.OSUpdates.StartTime = "2:00" },
			wantField: "os_updates.start_time",
		},
		{
			name:      "out of range end_time",
			mutate:    func(s *Settings) { s.OSUpdates.EndTime = "24:00" },
			wantField: "os_updates.end_time",
		},
		{
			name:      "zero-length reboot window",
			mutate:    func(s *Settings) { s.OSUpdates.StartTime = "03:00"; s.OSUpdates.EndTime = "03:00" },
			wantField: "os_updates.end_time",
		},
		{
			name:      "reboot window shorter than 30m",
			mutate:    func(s *Settings) { s.OSUpdates.StartTime = "03:00"; s.OSUpdates.EndTime = "03:20" },
			wantField: "os_updates.end_time",
		},
		{
			name:      "reject Local timezone",
			mutate:    func(s *Settings) { s.OSUpdates.TimeZone = "Local" },
			wantField: "os_updates.time_zone",
		},
		{
			name:      "reject unknown IANA timezone",
			mutate:    func(s *Settings) { s.OSUpdates.TimeZone = "Mars/Olympus" },
			wantField: "os_updates.time_zone",
		},
		{
			name:      "negative lock_release_delay",
			mutate:    func(s *Settings) { s.OSUpdates.LockReleaseDelay = "-10m" },
			wantField: "os_updates.lock_release_delay",
		},
		{
			name:      "excessive lock_release_delay",
			mutate:    func(s *Settings) { s.OSUpdates.LockReleaseDelay = "5h" },
			wantField: "os_updates.lock_release_delay",
		},
		{
			name:      "invalid k3s channel",
			mutate:    func(s *Settings) { s.K3sUpgrade.Channel = "major" },
			wantField: "k3s_upgrade.channel",
		},
		{
			name:      "invalid k3s day",
			mutate:    func(s *Settings) { s.K3sUpgrade.Day = "sun" },
			wantField: "k3s_upgrade.day",
		},
		{
			name:      "malformed k3s window",
			mutate:    func(s *Settings) { s.K3sUpgrade.Window = "03:00" },
			wantField: "k3s_upgrade.window",
		},
		{
			name:      "k3s window too short",
			mutate:    func(s *Settings) { s.K3sUpgrade.Window = "03:00-03:15" },
			wantField: "k3s_upgrade.window",
		},
		{
			name:      "k3s concurrency zero",
			mutate:    func(s *Settings) { s.K3sUpgrade.Concurrency = 0 },
			wantField: "k3s_upgrade.concurrency",
		},
		{
			name:      "k3s concurrency too high",
			mutate:    func(s *Settings) { s.K3sUpgrade.Concurrency = 6 },
			wantField: "k3s_upgrade.concurrency",
		},
		{
			name:      "invalid k3s approval_mode",
			mutate:    func(s *Settings) { s.K3sUpgrade.ApprovalMode = "auto_merge_all" },
			wantField: "k3s_upgrade.approval_mode",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := DefaultSettings()
			tc.mutate(&s)
			_, err := NormalizeAndValidate(s)
			if err == nil {
				t.Fatalf("expected validation error for %s", tc.wantField)
			}
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
			var valErr ValidationErrors
			if !errors.As(err, &valErr) {
				t.Fatalf("expected ValidationErrors type, got %T", err)
			}
			found := false
			for _, fe := range valErr.Errors {
				if fe.Field == tc.wantField {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error on field %q, got %+v", tc.wantField, valErr.Errors)
			}
		})
	}
}

func TestComputeNextWindowsHandlesActiveFutureAndOvernight(t *testing.T) {
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Fatal(err)
	}

	s := DefaultSettings()
	// Saturday 2027-01-02 18:00 PST -> next Sunday 2027-01-03 02:00-05:00 PST
	sat := time.Date(2027, 1, 2, 18, 0, 0, 0, loc)
	w := ComputeNextWindows(s, sat)
	if !w.OSReboot.Enabled || w.OSReboot.ActiveNow || w.OSReboot.Day != "su" {
		t.Fatalf("unexpected upcoming OS reboot window: %+v", w.OSReboot)
	}
	if w.OSReboot.LocalStart != "2027-01-03 02:00 PST" || w.OSReboot.LocalEnd != "2027-01-03 05:00 PST" {
		t.Fatalf("unexpected OS reboot window times: %s -> %s", w.OSReboot.LocalStart, w.OSReboot.LocalEnd)
	}
	if !w.K3sUpgrade.Enabled || w.K3sUpgrade.ActiveNow || w.K3sUpgrade.LocalStart != "2027-01-03 03:00 PST" {
		t.Fatalf("unexpected K3s upgrade window: %+v", w.K3sUpgrade)
	}

	// Inside the Sunday 03:30 PST window -> both active now.
	sunActive := time.Date(2027, 1, 3, 3, 30, 0, 0, loc)
	wActive := ComputeNextWindows(s, sunActive)
	if !wActive.OSReboot.ActiveNow || !wActive.K3sUpgrade.ActiveNow {
		t.Fatalf("expected both windows active at 03:30 PST: os=%+v k3s=%+v", wActive.OSReboot, wActive.K3sUpgrade)
	}

	// Overnight window: Saturday 23:00 -> Sunday 02:00, queried on Sunday 00:30 PST -> active now!
	s.OSUpdates.RebootDays = []string{"sa"}
	s.OSUpdates.StartTime = "23:00"
	s.OSUpdates.EndTime = "02:00"
	sunEarly := time.Date(2027, 1, 3, 0, 30, 0, 0, loc)
	wOvernight := ComputeNextWindows(s, sunEarly)
	if !wOvernight.OSReboot.ActiveNow || wOvernight.OSReboot.Day != "sa" {
		t.Fatalf("expected overnight Saturday window active on Sunday 00:30: %+v", wOvernight.OSReboot)
	}

	// Disabled schedules report Enabled=false and nil timestamps.
	s.OSUpdates.AutoRebootEnabled = false
	s.K3sUpgrade.Enabled = false
	wDisabled := ComputeNextWindows(s, sat)
	if wDisabled.OSReboot.Enabled || wDisabled.OSReboot.StartAt != nil || wDisabled.K3sUpgrade.Enabled || wDisabled.K3sUpgrade.StartAt != nil {
		t.Fatalf("expected disabled windows, got %+v", wDisabled)
	}
}

func TestPatchClusterConfigYAMLPreservesCommentsAndProducesSurgicalDiff(t *testing.T) {
	initial := `# Top-level cluster config comment
cluster:
  # System settings comment
  system:
    timezone: "America/Los_Angeles"
    primary_dns_name: n.kubeb.com

  # K3s version pin
  k3s:
    version: v1.35.6+k3s1
    kubelet:
      config: |
        apiVersion: kubelet.config.k8s.io/v1beta1
        kind: KubeletConfiguration

  # CNPG block at end
  cnpg_restore:
    targets:
      keycloak-db:
        namespace: keycloak
`

	// 1. Parse before auto_maintenance exists -> defaults with system timezone & k3s version.
	meta, err := ParseClusterConfigYAML([]byte(initial))
	if err != nil {
		t.Fatalf("ParseClusterConfigYAML() error = %v", err)
	}
	if meta.HasAutoMaintenance {
		t.Fatal("expected HasAutoMaintenance=false before patching")
	}
	if meta.K3sVersion != "v1.35.6+k3s1" || meta.SystemTimeZone != "America/Los_Angeles" {
		t.Fatalf("unexpected cluster metadata: %+v", meta)
	}

	// 2. Patch in auto_maintenance for the first time.
	desired := DefaultSettings()
	desired.OSUpdates.RebootDays = []string{"we", "su"}
	desired.K3sUpgrade.Channel = ChannelMinor
	desired.K3sUpgrade.Concurrency = 2

	updated, changed, err := PatchClusterConfigYAML([]byte(initial), desired)
	if err != nil {
		t.Fatalf("PatchClusterConfigYAML(insert) error = %v", err)
	}
	if !changed {
		t.Fatal("expected changed=true on initial insertion")
	}
	updatedStr := string(updated)
	for _, preserved := range []string{
		"# Top-level cluster config comment",
		"# System settings comment",
		"# K3s version pin",
		`timezone: "America/Los_Angeles"`,
		"# CNPG block at end",
		"namespace: keycloak",
	} {
		if !strings.Contains(updatedStr, preserved) {
			t.Fatalf("expected comment/line %q to be preserved in patched YAML", preserved)
		}
	}

	diff1 := UnifiedDiff(DefaultConfigPath, initial, updatedStr)
	if !strings.Contains(diff1, "--- a/data/configs/cluster.yml") || !strings.Contains(diff1, "+  auto_maintenance:") {
		t.Fatalf("unexpected unified diff:\n%s", diff1)
	}
	if strings.Contains(diff1, "-  k3s:") || strings.Contains(diff1, "-  system:") {
		t.Fatalf("diff should not touch unrelated sections:\n%s", diff1)
	}

	// 3. Re-patching with semantically identical settings (reordered days) is a no-op.
	sameReordered := desired
	sameReordered.OSUpdates.RebootDays = []string{"su", "we"}
	noopBytes, noopChanged, err := PatchClusterConfigYAML(updated, sameReordered)
	if err != nil {
		t.Fatalf("PatchClusterConfigYAML(noop) error = %v", err)
	}
	if noopChanged || string(noopBytes) != updatedStr {
		t.Fatal("expected semantically identical settings to be a no-op")
	}

	// 4. Updating an existing auto_maintenance block in-place leaves comments & siblings untouched.
	// Insert a sibling after auto_maintenance to verify in-place replacement boundaries.
	withFollowingSibling := updatedStr + "\n  # Trailing sibling comment\n  trailing_section:\n    enabled: true\n"
	modified := desired
	modified.OSUpdates.LockReleaseDelay = "45m"
	modified.SafetyGates.RequireCNPGHealthy = false

	updated2, changed2, err := PatchClusterConfigYAML([]byte(withFollowingSibling), modified)
	if err != nil {
		t.Fatalf("PatchClusterConfigYAML(update) error = %v", err)
	}
	if !changed2 {
		t.Fatal("expected changed=true on update")
	}
	updated2Str := string(updated2)
	if !strings.Contains(updated2Str, "# Trailing sibling comment") || !strings.Contains(updated2Str, "trailing_section:") {
		t.Fatalf("trailing sibling lost after in-place update:\n%s", updated2Str)
	}
	diff2 := UnifiedDiff(DefaultConfigPath, withFollowingSibling, updated2Str)
	if !strings.Contains(diff2, "-      lock_release_delay: 30m") || !strings.Contains(diff2, "+      lock_release_delay: 45m") {
		t.Fatalf("expected surgical lock_release_delay diff, got:\n%s", diff2)
	}
	if !strings.Contains(diff2, "-      require_cnpg_healthy: true") || !strings.Contains(diff2, "+      require_cnpg_healthy: false") {
		t.Fatalf("expected surgical safety_gates diff, got:\n%s", diff2)
	}

	// 5. Reject empty or non-cluster YAML.
	if _, _, err := PatchClusterConfigYAML([]byte("other:\n  key: val\n"), desired); err == nil {
		t.Fatal("expected error for YAML missing cluster root")
	}
}
