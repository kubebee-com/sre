package legacyserver

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/kubebee-com/sre/pkg/maintenance"
)

// MaintenanceService returns the configured Auto-Maintenance service, if any.
func (s *Server) MaintenanceService() *maintenance.Service { return s.maintenance }

func (s *Server) handleMaintenanceStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.maintenance == nil {
		s.writeError(w, http.StatusServiceUnavailable, "maintenance service not configured")
		return
	}
	status, err := s.maintenance.GetStatus(r.Context())
	if err != nil {
		s.respondMaintenanceError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleMaintenanceSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleGetMaintenanceSettings(w, r)
	case http.MethodPost:
		s.handleUpdateMaintenanceSettings(w, r)
	default:
		s.writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleGetMaintenanceSettings(w http.ResponseWriter, r *http.Request) {
	if s.maintenance == nil {
		s.writeError(w, http.StatusServiceUnavailable, "maintenance service not configured")
		return
	}
	resp, err := s.maintenance.GetSettings(r.Context())
	if err != nil {
		s.respondMaintenanceError(w, r, err)
		return
	}
	s.writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateMaintenanceSettings(w http.ResponseWriter, r *http.Request) {
	if s.maintenance == nil {
		s.writeError(w, http.StatusServiceUnavailable, "maintenance service not configured")
		return
	}
	if !requireJSONContentType(w, r) {
		return
	}

	dryRun := false
	if rawValues, ok := r.URL.Query()["dry_run"]; ok {
		if len(rawValues) > 1 {
			s.writeError(w, http.StatusBadRequest, "dry_run query parameter must not be repeated")
			return
		}
		if rawDryRun := strings.TrimSpace(rawValues[0]); rawDryRun != "" {
			parsed, err := strconv.ParseBool(rawDryRun)
			if err != nil {
				s.writeError(w, http.StatusBadRequest, "dry_run query parameter must be a boolean")
				return
			}
			dryRun = parsed
		}
	}

	req, err := maintenance.DecodeUpdateSettingsRequest(r.Body)
	if err != nil {
		if errors.Is(err, maintenance.ErrRequestTooLarge) {
			s.writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		s.writeError(w, http.StatusBadRequest, "invalid maintenance settings payload")
		return
	}
	if req.DryRun {
		dryRun = true
	}

	actor := requestActor(s, r)
	if actor == "" {
		s.writeError(w, http.StatusUnauthorized, "authenticated actor is required")
		return
	}

	res, err := s.maintenance.UpdateSettings(r.Context(), actor, req, dryRun)
	if err != nil {
		s.respondMaintenanceError(w, r, err)
		return
	}
	code := http.StatusOK
	if !dryRun && res.Changed && res.PR != nil && !res.PR.Updated {
		code = http.StatusCreated
	}
	s.writeJSON(w, code, res)
}

func (s *Server) respondMaintenanceError(w http.ResponseWriter, r *http.Request, err error) {
	var valErr maintenance.ValidationErrors
	if errors.As(err, &valErr) {
		s.recordBoundaryError(http.StatusBadRequest)
		s.writeJSON(w, http.StatusBadRequest, map[string]any{
			"schema_version":    "error/v1",
			"code":              boundaryErrorCode(http.StatusBadRequest),
			"status":            http.StatusBadRequest,
			"error":             valErr.Error(),
			"validation_errors": valErr.Errors,
		})
		return
	}
	switch {
	case errors.Is(err, maintenance.ErrConflict):
		s.writeError(w, http.StatusConflict, "gitops state changed; refresh before retrying")
	case errors.Is(err, maintenance.ErrGitOpsNotConfigured):
		s.writeError(w, http.StatusServiceUnavailable, "gitops repository is not configured")
	case errors.Is(err, maintenance.ErrUnavailable):
		s.writeError(w, http.StatusServiceUnavailable, "maintenance upstream unavailable")
	default:
		s.writeOperationError(w, r, http.StatusServiceUnavailable, "maintenance service unavailable", err)
	}
}
