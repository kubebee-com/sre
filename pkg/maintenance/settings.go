// Package maintenance implements canonical Auto-Maintenance settings validation,
// comment-preserving GitOps YAML patching, read-only cluster maintenance status
// aggregation, and GitOps pull-request delivery.
package maintenance

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

const (
	DefaultConfigPath    = "data/configs/cluster.yml"
	DefaultBaseBranch    = "main"
	DefaultBranchPrefix  = "sre-fix/"
	DefaultTimeZone      = "America/Los_Angeles"
	MinWindowDuration    = 30 * time.Minute
	MaxLockReleaseDelay  = 4 * time.Hour
	MinK3sConcurrency    = 1
	MaxK3sConcurrency    = 5
	ChannelPatch         = "patch"
	ChannelMinor         = "minor"
	ApprovalModePR       = "pr"
	ApprovalModePatchCVE = "auto_merge_patch_cve"
)

var (
	// ErrValidation indicates one or more settings failed deterministic validation.
	ErrValidation = errors.New("auto-maintenance settings validation failed")
	// ErrGitOpsNotConfigured indicates no GitOps repository backend is configured.
	ErrGitOpsNotConfigured = errors.New("gitops repository is not configured")
	// ErrConflict indicates an upstream GitOps conflict (e.g. stale file SHA).
	ErrConflict = errors.New("gitops state changed; refresh before retrying")
	// ErrUnavailable indicates an upstream service dependency is unavailable.
	ErrUnavailable = errors.New("maintenance dependency unavailable")
)

var canonicalWeekdays = []string{"su", "mo", "tu", "we", "th", "fr", "sa"}

var weekdayOrder = map[string]int{
	"su": 0,
	"mo": 1,
	"tu": 2,
	"we": 3,
	"th": 4,
	"fr": 5,
	"sa": 6,
}

var weekdayTimeDay = map[string]time.Weekday{
	"su": time.Sunday,
	"mo": time.Monday,
	"tu": time.Tuesday,
	"we": time.Wednesday,
	"th": time.Thursday,
	"fr": time.Friday,
	"sa": time.Saturday,
}

// Settings represents the canonical cluster.auto_maintenance configuration.
type Settings struct {
	OSUpdates   OSUpdatesSettings   `json:"os_updates" yaml:"os_updates"`
	K3sUpgrade  K3sUpgradeSettings  `json:"k3s_upgrade" yaml:"k3s_upgrade"`
	SafetyGates SafetyGatesSettings `json:"safety_gates" yaml:"safety_gates"`
}

// OSUpdatesSettings configures unattended OS/CVE updates and Kured auto-reboots.
type OSUpdatesSettings struct {
	UnattendedUpgradesEnabled bool     `json:"unattended_upgrades_enabled" yaml:"unattended_upgrades_enabled"`
	AutoRebootEnabled         bool     `json:"auto_reboot_enabled" yaml:"auto_reboot_enabled"`
	RebootDays                []string `json:"reboot_days" yaml:"reboot_days"`
	StartTime                 string   `json:"start_time" yaml:"start_time"`
	EndTime                   string   `json:"end_time" yaml:"end_time"`
	TimeZone                  string   `json:"time_zone" yaml:"time_zone"`
	LockReleaseDelay          string   `json:"lock_release_delay" yaml:"lock_release_delay"`
}

// K3sUpgradeSettings configures scheduled K3s cluster upgrades via GitOps.
type K3sUpgradeSettings struct {
	Enabled      bool   `json:"enabled" yaml:"enabled"`
	Channel      string `json:"channel" yaml:"channel"`
	Day          string `json:"day" yaml:"day"`
	Window       string `json:"window" yaml:"window"`
	Concurrency  int    `json:"concurrency" yaml:"concurrency"`
	ApprovalMode string `json:"approval_mode" yaml:"approval_mode"`
}

// SafetyGatesSettings defines read-only pre-flight health gates required before
// automatic reboots or K3s upgrades may proceed.
type SafetyGatesSettings struct {
	RequireVaultUnsealed  bool `json:"require_vault_unsealed" yaml:"require_vault_unsealed"`
	RequireLonghornReady  bool `json:"require_longhorn_ready" yaml:"require_longhorn_ready"`
	RequireCNPGHealthy    bool `json:"require_cnpg_healthy" yaml:"require_cnpg_healthy"`
	RequireNodesReady     bool `json:"require_nodes_ready" yaml:"require_nodes_ready"`
	AbortOnCriticalAlerts bool `json:"abort_on_critical_alerts" yaml:"abort_on_critical_alerts"`
}

// FieldError describes a single field-level validation failure.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// ValidationErrors collects deterministic field validation errors.
type ValidationErrors struct {
	Errors []FieldError
}

func (v ValidationErrors) Error() string {
	if len(v.Errors) == 0 {
		return ErrValidation.Error()
	}
	parts := make([]string, 0, len(v.Errors))
	for _, fe := range v.Errors {
		parts = append(parts, fmt.Sprintf("%s: %s", fe.Field, fe.Message))
	}
	return fmt.Sprintf("%s: %s", ErrValidation.Error(), strings.Join(parts, "; "))
}

func (v ValidationErrors) Unwrap() error {
	return ErrValidation
}

// DefaultSettings returns safe, conservative defaults for auto-maintenance.
func DefaultSettings() Settings {
	return Settings{
		OSUpdates: OSUpdatesSettings{
			UnattendedUpgradesEnabled: true,
			AutoRebootEnabled:         true,
			RebootDays:                []string{"su"},
			StartTime:                 "02:00",
			EndTime:                   "05:00",
			TimeZone:                  DefaultTimeZone,
			LockReleaseDelay:          "30m",
		},
		K3sUpgrade: K3sUpgradeSettings{
			Enabled:      true,
			Channel:      ChannelPatch,
			Day:          "su",
			Window:       "03:00-05:00",
			Concurrency:  1,
			ApprovalMode: ApprovalModePR,
		},
		SafetyGates: SafetyGatesSettings{
			RequireVaultUnsealed:  true,
			RequireLonghornReady:  true,
			RequireCNPGHealthy:    true,
			RequireNodesReady:     true,
			AbortOnCriticalAlerts: true,
		},
	}
}

// SchemaMetadata describes the settings contract and field constraints for UI clients.
type SchemaMetadata struct {
	Version      string             `json:"version"`
	ConfigPath   string             `json:"config_path"`
	YAMLRootPath string             `json:"yaml_root_path"`
	Fields       SchemaFieldsDetail `json:"fields"`
}

type SchemaFieldsDetail struct {
	OSUpdates   OSUpdatesSchema   `json:"os_updates"`
	K3sUpgrade  K3sUpgradeSchema  `json:"k3s_upgrade"`
	SafetyGates SafetyGatesSchema `json:"safety_gates"`
}

type EnumConstraint struct {
	AllowedValues []string `json:"allowed_values"`
}

type FormatConstraint struct {
	Format  string `json:"format"`
	Min     string `json:"min,omitempty"`
	Max     string `json:"max,omitempty"`
	Example string `json:"example,omitempty"`
}

type IntRangeConstraint struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

type OSUpdatesSchema struct {
	RebootDays       EnumConstraint   `json:"reboot_days"`
	StartTime        FormatConstraint `json:"start_time"`
	EndTime          FormatConstraint `json:"end_time"`
	TimeZone         FormatConstraint `json:"time_zone"`
	LockReleaseDelay FormatConstraint `json:"lock_release_delay"`
}

type K3sUpgradeSchema struct {
	Channel      EnumConstraint     `json:"channel"`
	Day          EnumConstraint     `json:"day"`
	Window       FormatConstraint   `json:"window"`
	Concurrency  IntRangeConstraint `json:"concurrency"`
	ApprovalMode EnumConstraint     `json:"approval_mode"`
}

type SafetyGatesSchema struct {
	Gates []string `json:"gates"`
}

// Schema returns the canonical validation metadata for UI and API consumers.
func Schema(configPath string) SchemaMetadata {
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultConfigPath
	}
	return SchemaMetadata{
		Version:      "v1",
		ConfigPath:   configPath,
		YAMLRootPath: "cluster.auto_maintenance",
		Fields: SchemaFieldsDetail{
			OSUpdates: OSUpdatesSchema{
				RebootDays:       EnumConstraint{AllowedValues: append([]string(nil), canonicalWeekdays...)},
				StartTime:        FormatConstraint{Format: "HH:MM", Example: "02:00"},
				EndTime:          FormatConstraint{Format: "HH:MM", Example: "05:00"},
				TimeZone:         FormatConstraint{Format: "IANA", Example: DefaultTimeZone},
				LockReleaseDelay: FormatConstraint{Format: "duration", Min: "0s", Max: "4h", Example: "30m"},
			},
			K3sUpgrade: K3sUpgradeSchema{
				Channel:      EnumConstraint{AllowedValues: []string{ChannelPatch, ChannelMinor}},
				Day:          EnumConstraint{AllowedValues: append([]string(nil), canonicalWeekdays...)},
				Window:       FormatConstraint{Format: "HH:MM-HH:MM", Example: "03:00-05:00"},
				Concurrency:  IntRangeConstraint{Min: MinK3sConcurrency, Max: MaxK3sConcurrency},
				ApprovalMode: EnumConstraint{AllowedValues: []string{ApprovalModePR, ApprovalModePatchCVE}},
			},
			SafetyGates: SafetyGatesSchema{
				Gates: []string{
					"require_vault_unsealed",
					"require_longhorn_ready",
					"require_cnpg_healthy",
					"require_nodes_ready",
					"abort_on_critical_alerts",
				},
			},
		},
	}
}

// NormalizeAndValidate returns a canonically normalized copy of s or a
// ValidationErrors describing every invalid field.
func NormalizeAndValidate(in Settings) (Settings, error) {
	out := in
	var errs []FieldError
	addErr := func(field, msg string) {
		errs = append(errs, FieldError{Field: field, Message: msg})
	}

	// OS Updates normalization & validation.
	seenDays := make(map[string]bool, len(in.OSUpdates.RebootDays))
	normDays := make([]string, 0, len(in.OSUpdates.RebootDays))
	for _, rawDay := range in.OSUpdates.RebootDays {
		d := strings.ToLower(strings.TrimSpace(rawDay))
		if _, ok := weekdayOrder[d]; !ok {
			addErr("os_updates.reboot_days", fmt.Sprintf("invalid weekday %q (allowed: su, mo, tu, we, th, fr, sa)", rawDay))
			continue
		}
		if seenDays[d] {
			addErr("os_updates.reboot_days", fmt.Sprintf("duplicate weekday %q", d))
			continue
		}
		seenDays[d] = true
		normDays = append(normDays, d)
	}
	sort.Slice(normDays, func(i, j int) bool {
		return weekdayOrder[normDays[i]] < weekdayOrder[normDays[j]]
	})
	out.OSUpdates.RebootDays = normDays
	if out.OSUpdates.AutoRebootEnabled && len(out.OSUpdates.RebootDays) == 0 {
		addErr("os_updates.reboot_days", "at least one reboot day is required when auto_reboot_enabled is true")
	}

	out.OSUpdates.StartTime = strings.TrimSpace(in.OSUpdates.StartTime)
	out.OSUpdates.EndTime = strings.TrimSpace(in.OSUpdates.EndTime)
	startMin, startOK := parseClockMinutes(out.OSUpdates.StartTime)
	if !startOK {
		addErr("os_updates.start_time", "must be 24-hour HH:MM format (00:00 to 23:59)")
	}
	endMin, endOK := parseClockMinutes(out.OSUpdates.EndTime)
	if !endOK {
		addErr("os_updates.end_time", "must be 24-hour HH:MM format (00:00 to 23:59)")
	}
	if startOK && endOK {
		dur := windowDurationMinutes(startMin, endMin)
		if dur == 0 {
			addErr("os_updates.end_time", "end_time must differ from start_time")
		} else if time.Duration(dur)*time.Minute < MinWindowDuration {
			addErr("os_updates.end_time", fmt.Sprintf("reboot window must be at least %s", MinWindowDuration))
		}
	}

	out.OSUpdates.TimeZone = strings.TrimSpace(in.OSUpdates.TimeZone)
	if out.OSUpdates.TimeZone == "" || strings.EqualFold(out.OSUpdates.TimeZone, "local") {
		addErr("os_updates.time_zone", "must be a valid IANA time zone (e.g. America/Los_Angeles or UTC)")
	} else if _, err := time.LoadLocation(out.OSUpdates.TimeZone); err != nil {
		addErr("os_updates.time_zone", fmt.Sprintf("unknown IANA time zone %q", out.OSUpdates.TimeZone))
	}

	out.OSUpdates.LockReleaseDelay = strings.TrimSpace(in.OSUpdates.LockReleaseDelay)
	if out.OSUpdates.LockReleaseDelay == "" {
		addErr("os_updates.lock_release_delay", "must be a whole-unit duration between 0s and 4h (e.g. 10m, 30m, 1h)")
	} else {
		d, err := time.ParseDuration(out.OSUpdates.LockReleaseDelay)
		if err != nil {
			addErr("os_updates.lock_release_delay", fmt.Sprintf("invalid duration %q", out.OSUpdates.LockReleaseDelay))
		} else if d < 0 || d > MaxLockReleaseDelay {
			addErr("os_updates.lock_release_delay", fmt.Sprintf("must be between 0s and %s", MaxLockReleaseDelay))
		} else if d%time.Second != 0 {
			addErr("os_updates.lock_release_delay", "must be a whole number of seconds, minutes, or hours (e.g. 10m, 30m, 1h)")
		} else {
			out.OSUpdates.LockReleaseDelay = formatCanonicalDuration(d, out.OSUpdates.LockReleaseDelay)
		}
	}

	// K3s Upgrade normalization & validation.
	out.K3sUpgrade.Channel = strings.ToLower(strings.TrimSpace(in.K3sUpgrade.Channel))
	if out.K3sUpgrade.Channel != ChannelPatch && out.K3sUpgrade.Channel != ChannelMinor {
		addErr("k3s_upgrade.channel", "must be \"patch\" or \"minor\"")
	}

	out.K3sUpgrade.Day = strings.ToLower(strings.TrimSpace(in.K3sUpgrade.Day))
	if _, ok := weekdayOrder[out.K3sUpgrade.Day]; !ok {
		addErr("k3s_upgrade.day", fmt.Sprintf("invalid weekday %q (allowed: su, mo, tu, we, th, fr, sa)", in.K3sUpgrade.Day))
	}

	out.K3sUpgrade.Window = strings.TrimSpace(in.K3sUpgrade.Window)
	kStart, kEnd, kWinOK := parseTimeWindow(out.K3sUpgrade.Window)
	if !kWinOK {
		addErr("k3s_upgrade.window", "must be HH:MM-HH:MM in 24-hour format (e.g. 03:00-05:00)")
	} else {
		dur := windowDurationMinutes(kStart, kEnd)
		if dur == 0 {
			addErr("k3s_upgrade.window", "window end time must differ from start time")
		} else if time.Duration(dur)*time.Minute < MinWindowDuration {
			addErr("k3s_upgrade.window", fmt.Sprintf("upgrade window must be at least %s", MinWindowDuration))
		}
	}

	if out.K3sUpgrade.Concurrency < MinK3sConcurrency || out.K3sUpgrade.Concurrency > MaxK3sConcurrency {
		addErr("k3s_upgrade.concurrency", fmt.Sprintf("must be between %d and %d", MinK3sConcurrency, MaxK3sConcurrency))
	}

	out.K3sUpgrade.ApprovalMode = strings.ToLower(strings.TrimSpace(in.K3sUpgrade.ApprovalMode))
	if out.K3sUpgrade.ApprovalMode != ApprovalModePR && out.K3sUpgrade.ApprovalMode != ApprovalModePatchCVE {
		addErr("k3s_upgrade.approval_mode", "must be \"pr\" or \"auto_merge_patch_cve\"")
	}

	if len(errs) > 0 {
		return Settings{}, ValidationErrors{Errors: errs}
	}
	return out, nil
}

// EqualSettings reports whether two Settings values are semantically identical
// after canonical normalization.
func EqualSettings(a, b Settings) bool {
	na, errA := NormalizeAndValidate(a)
	nb, errB := NormalizeAndValidate(b)
	if errA != nil || errB != nil {
		return false
	}
	if na.OSUpdates.UnattendedUpgradesEnabled != nb.OSUpdates.UnattendedUpgradesEnabled ||
		na.OSUpdates.AutoRebootEnabled != nb.OSUpdates.AutoRebootEnabled ||
		na.OSUpdates.StartTime != nb.OSUpdates.StartTime ||
		na.OSUpdates.EndTime != nb.OSUpdates.EndTime ||
		na.OSUpdates.TimeZone != nb.OSUpdates.TimeZone ||
		na.OSUpdates.LockReleaseDelay != nb.OSUpdates.LockReleaseDelay ||
		len(na.OSUpdates.RebootDays) != len(nb.OSUpdates.RebootDays) {
		return false
	}
	for i := range na.OSUpdates.RebootDays {
		if na.OSUpdates.RebootDays[i] != nb.OSUpdates.RebootDays[i] {
			return false
		}
	}
	return na.K3sUpgrade == nb.K3sUpgrade && na.SafetyGates == nb.SafetyGates
}

// WindowSchedule describes the next (or currently active) scheduled maintenance window.
type WindowSchedule struct {
	Enabled    bool       `json:"enabled"`
	ActiveNow  bool       `json:"active_now"`
	StartAt    *time.Time `json:"start_at,omitempty"`
	EndAt      *time.Time `json:"end_at,omitempty"`
	LocalStart string     `json:"local_start,omitempty"`
	LocalEnd   string     `json:"local_end,omitempty"`
	Day        string     `json:"day,omitempty"`
}

// NextWindows reports upcoming OS reboot and K3s upgrade schedules.
type NextWindows struct {
	TimeZone   string         `json:"time_zone"`
	OSReboot   WindowSchedule `json:"os_reboot"`
	K3sUpgrade WindowSchedule `json:"k3s_upgrade"`
}

// ComputeNextWindows deterministically computes the next or currently active
// OS reboot and K3s upgrade windows relative to now.
func ComputeNextWindows(s Settings, now time.Time) NextWindows {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tz := strings.TrimSpace(s.OSUpdates.TimeZone)
	if tz == "" {
		tz = DefaultTimeZone
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		loc = time.UTC
		tz = "UTC"
	}

	out := NextWindows{TimeZone: tz}
	if s.OSUpdates.AutoRebootEnabled && len(s.OSUpdates.RebootDays) > 0 {
		if startMin, ok1 := parseClockMinutes(s.OSUpdates.StartTime); ok1 {
			if endMin, ok2 := parseClockMinutes(s.OSUpdates.EndTime); ok2 && startMin != endMin {
				out.OSReboot = nextWindowForDays(now, loc, s.OSUpdates.RebootDays, startMin, endMin)
			}
		}
	}
	if s.K3sUpgrade.Enabled && s.K3sUpgrade.Day != "" {
		if startMin, endMin, ok := parseTimeWindow(s.K3sUpgrade.Window); ok && startMin != endMin {
			out.K3sUpgrade = nextWindowForDays(now, loc, []string{s.K3sUpgrade.Day}, startMin, endMin)
		}
	}
	return out
}

func nextWindowForDays(now time.Time, loc *time.Location, days []string, startMin, endMin int) WindowSchedule {
	allowed := make(map[time.Weekday]string, len(days))
	for _, d := range days {
		norm := strings.ToLower(strings.TrimSpace(d))
		if wd, ok := weekdayTimeDay[norm]; ok {
			allowed[wd] = norm
		}
	}
	if len(allowed) == 0 {
		return WindowSchedule{Enabled: false}
	}

	localNow := now.In(loc)
	baseDate := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 0, 0, 0, 0, loc)
	overnight := endMin < startMin

	// Start at offset -1 to catch an overnight window that began yesterday and is still active.
	for offset := -1; offset <= 8; offset++ {
		dayDate := baseDate.AddDate(0, 0, offset)
		dayCode, ok := allowed[dayDate.Weekday()]
		if !ok {
			continue
		}
		startLocal := resolveLocalWallClock(dayDate, startMin, loc)
		endDate := dayDate
		if overnight {
			endDate = dayDate.AddDate(0, 0, 1)
		}
		endLocal := resolveLocalWallClock(endDate, endMin, loc)
		if !endLocal.After(startLocal) {
			continue
		}
		if !endLocal.After(localNow) {
			continue
		}
		startUTC := startLocal.UTC()
		endUTC := endLocal.UTC()
		active := !localNow.Before(startLocal) && localNow.Before(endLocal)
		return WindowSchedule{
			Enabled:    true,
			ActiveNow:  active,
			StartAt:    &startUTC,
			EndAt:      &endUTC,
			LocalStart: startLocal.Format("2006-01-02 15:04 MST"),
			LocalEnd:   endLocal.Format("2006-01-02 15:04 MST"),
			Day:        dayCode,
		}
	}
	return WindowSchedule{Enabled: true}
}

// resolveLocalWallClock builds a wall-clock timestamp on dayDate at minuteOfDay
// in loc. If minuteOfDay falls inside a DST spring-forward gap (where Go's
// time.Date rolls backward to the pre-transition hour), it advances forward to
// the first valid local instant at or after the transition.
func resolveLocalWallClock(dayDate time.Time, minuteOfDay int, loc *time.Location) time.Time {
	cand := time.Date(dayDate.Year(), dayDate.Month(), dayDate.Day(), minuteOfDay/60, minuteOfDay%60, 0, 0, loc)
	if cand.Year() == dayDate.Year() && cand.Month() == dayDate.Month() && cand.Day() == dayDate.Day() &&
		cand.Hour()*60+cand.Minute() == minuteOfDay {
		return cand
	}
	// Advance in 1-minute steps from cand (at most 120 minutes) to land at the
	// exact start of the post-gap local clock time (e.g. 03:00 PDT for 02:00).
	for step := 1; step <= 120; step++ {
		next := cand.Add(time.Duration(step) * time.Minute)
		if next.Year() == dayDate.Year() && next.Month() == dayDate.Month() && next.Day() == dayDate.Day() &&
			next.Hour()*60+next.Minute() >= minuteOfDay {
			return next
		}
	}
	return cand
}

// formatCanonicalDuration formats a non-negative whole-second duration using
// single-unit Go/kured tokens matching ^[0-9]+(s|m|h)$ (e.g. 0s, 10m, 90m, 2h).
func formatCanonicalDuration(d time.Duration, raw string) string {
	if d == 0 {
		return "0s"
	}
	// Preserve caller's preferred single unit if it is already canonical (e.g. 60m vs 1h).
	trimmed := strings.TrimSpace(raw)
	if d%time.Hour == 0 && strings.HasSuffix(trimmed, "h") && !strings.ContainsAny(trimmed, ".ms") {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 && strings.HasSuffix(trimmed, "m") && !strings.ContainsAny(trimmed, ".hs") {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	if d%time.Second == 0 && strings.HasSuffix(trimmed, "s") && !strings.ContainsAny(trimmed, ".hm") {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return fmt.Sprintf("%ds", int(d/time.Second))
}

// BuildAlertFilterRegexp builds the canonical kured alertFilterRegexp matching
// the enabled safety gates and always preserving AutoRebootDisabled.
func BuildAlertFilterRegexp(g SafetyGatesSettings) string {
	alerts := []string{"AutoRebootDisabled"}
	if g.RequireVaultUnsealed {
		alerts = append(alerts, "VaultNotReady")
	}
	if g.RequireLonghornReady {
		alerts = append(alerts, "LonghornInstanceManagerNotReady")
	}
	if g.RequireCNPGHealthy {
		alerts = append(alerts, "CNPGInstanceNotReady")
	}
	if g.RequireNodesReady {
		alerts = append(alerts, "KubeNodeNotReady")
	}
	if g.AbortOnCriticalAlerts {
		alerts = append(alerts, "AutoMaintenanceCriticalAlertFiring")
	}
	return "^(" + strings.Join(alerts, "|") + ")$"
}

func parseClockMinutes(raw string) (int, bool) {
	if len(raw) != 5 || raw[2] != ':' {
		return 0, false
	}
	h, errH := strconv.Atoi(raw[0:2])
	m, errM := strconv.Atoi(raw[3:5])
	if errH != nil || errM != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func parseTimeWindow(raw string) (int, int, bool) {
	parts := strings.Split(raw, "-")
	if len(parts) != 2 {
		return 0, 0, false
	}
	s, okS := parseClockMinutes(strings.TrimSpace(parts[0]))
	e, okE := parseClockMinutes(strings.TrimSpace(parts[1]))
	if !okS || !okE {
		return 0, 0, false
	}
	return s, e, true
}

func windowDurationMinutes(startMin, endMin int) int {
	if startMin == endMin {
		return 0
	}
	if endMin > startMin {
		return endMin - startMin
	}
	return (24*60 - startMin) + endMin
}
