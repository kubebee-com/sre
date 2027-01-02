package orchestrator

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/kubebee-com/sre/pkg/authorization"
	"github.com/kubebee-com/sre/pkg/identity"
	"github.com/kubebee-com/sre/pkg/incident"
	"github.com/kubebee-com/sre/pkg/maintenance"
	"github.com/kubebee-com/sre/pkg/storage/postgres"
)

func (s *Server) authorizeMaintenance(r *http.Request, requireWrite bool) error {
	p := principal(r)
	q := r.URL.Query()
	orgID := q.Get("organization_id")
	clusterID := q.Get("cluster_id")
	appID := q.Get("application_id")

	perms := []authorization.Permission{authorization.Read, authorization.Setup}
	if requireWrite {
		perms = []authorization.Permission{authorization.Setup, authorization.Approve}
	}

	// If any scope query parameter is supplied, enforce exact scope authorization.
	if orgID != "" || clusterID != "" || appID != "" {
		scope := identity.Scope{OrganizationID: orgID, ClusterID: clusterID, ApplicationID: appID}
		if scope.Validate() != nil {
			return authorization.ErrForbidden
		}
		for _, perm := range perms {
			if s.config.Policy.Authorize(p, scope, perm) == nil {
				return nil
			}
		}
		return authorization.ErrForbidden
	}

	// Cluster-level access: caller must hold required permission on at least one scope.
	for _, perm := range perms {
		if len(s.config.Policy.ScopesFor(p, perm)) > 0 {
			return nil
		}
	}
	return authorization.ErrForbidden
}

func (s *Server) maintenanceStatus(w http.ResponseWriter, r *http.Request) {
	if err := s.authorizeMaintenance(r, false); err != nil {
		respondError(w, err)
		return
	}
	if s.config.Maintenance == nil {
		writeError(w, http.StatusServiceUnavailable, "maintenance service not configured")
		return
	}
	status, err := s.config.Maintenance.GetStatus(r.Context())
	if err != nil {
		respondMaintenanceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) getMaintenanceSettings(w http.ResponseWriter, r *http.Request) {
	if err := s.authorizeMaintenance(r, false); err != nil {
		respondError(w, err)
		return
	}
	if s.config.Maintenance == nil {
		writeError(w, http.StatusServiceUnavailable, "maintenance service not configured")
		return
	}
	resp, err := s.config.Maintenance.GetSettings(r.Context())
	if err != nil {
		respondMaintenanceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) updateMaintenanceSettings(w http.ResponseWriter, r *http.Request) {
	if err := s.authorizeMaintenance(r, true); err != nil {
		respondError(w, err)
		return
	}
	if s.config.Maintenance == nil {
		writeError(w, http.StatusServiceUnavailable, "maintenance service not configured")
		return
	}

	dryRun := false
	if rawDryRun := strings.TrimSpace(r.URL.Query().Get("dry_run")); rawDryRun != "" {
		parsed, err := strconv.ParseBool(rawDryRun)
		if err != nil {
			writeError(w, http.StatusBadRequest, "dry_run query parameter must be a boolean")
			return
		}
		dryRun = parsed
	}

	req, err := decodeMaintenanceUpdateRequest(r)
	if err != nil {
		respondError(w, postgres.ErrInvalid)
		return
	}
	if req.DryRun {
		dryRun = true
	}

	actor := principal(r).ID
	res, err := s.config.Maintenance.UpdateSettings(r.Context(), actor, req, dryRun)
	if err != nil {
		respondMaintenanceError(w, err)
		return
	}
	code := http.StatusOK
	if !dryRun && res.Changed && res.PR != nil && !res.PR.Updated {
		code = http.StatusCreated
	}
	writeJSON(w, code, res)
}

func decodeMaintenanceUpdateRequest(r *http.Request) (maintenance.UpdateSettingsRequest, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return maintenance.UpdateSettingsRequest{}, postgres.ErrInvalid
	}
	canonical, err := incident.CanonicalObject(raw)
	if err != nil {
		return maintenance.UpdateSettingsRequest{}, postgres.ErrInvalid
	}

	var top map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &top); err != nil {
		return maintenance.UpdateSettingsRequest{}, postgres.ErrInvalid
	}

	if _, hasEnvelope := top["settings"]; hasEnvelope {
		var wrapped maintenance.UpdateSettingsRequest
		d := json.NewDecoder(bytes.NewReader(canonical))
		d.DisallowUnknownFields()
		if err := d.Decode(&wrapped); err != nil {
			return maintenance.UpdateSettingsRequest{}, postgres.ErrInvalid
		}
		if err := d.Decode(new(any)); err != io.EOF {
			return maintenance.UpdateSettingsRequest{}, postgres.ErrInvalid
		}
		return wrapped, nil
	}

	var direct maintenance.Settings
	d := json.NewDecoder(bytes.NewReader(canonical))
	d.DisallowUnknownFields()
	if err := d.Decode(&direct); err != nil {
		return maintenance.UpdateSettingsRequest{}, postgres.ErrInvalid
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return maintenance.UpdateSettingsRequest{}, postgres.ErrInvalid
	}
	return maintenance.UpdateSettingsRequest{Settings: direct}, nil
}

func respondMaintenanceError(w http.ResponseWriter, err error) {
	var valErr maintenance.ValidationErrors
	if errors.As(err, &valErr) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":             valErr.Error(),
			"validation_errors": valErr.Errors,
		})
		return
	}
	switch {
	case errors.Is(err, maintenance.ErrConflict):
		writeError(w, http.StatusConflict, "gitops state changed; refresh before retrying")
	case errors.Is(err, maintenance.ErrGitOpsNotConfigured):
		writeError(w, http.StatusServiceUnavailable, "gitops repository is not configured")
	case errors.Is(err, maintenance.ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "maintenance upstream unavailable")
	default:
		writeError(w, http.StatusServiceUnavailable, "maintenance service unavailable")
	}
}
