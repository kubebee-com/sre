package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AlertmanagerClient fetches active alerts from Alertmanager's read-only v2 API.
type AlertmanagerClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

func (c *AlertmanagerClient) ListActiveAlerts(ctx context.Context) ([]ActiveAlert, error) {
	if c == nil || strings.TrimSpace(c.BaseURL) == "" {
		return nil, errors.New("alertmanager URL not configured")
	}
	endpoint := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/") + "/api/v2/alerts?active=true&silenced=false&inhibited=false"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query alertmanager: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("alertmanager returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var payload []struct {
		Labels       map[string]string `json:"labels"`
		Annotations  map[string]string `json:"annotations"`
		StartsAt     *time.Time        `json:"startsAt"`
		GeneratorURL string            `json:"generatorURL"`
		Status       struct {
			State string `json:"state"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("decode alertmanager alerts: %w", err)
	}
	alerts := make([]ActiveAlert, 0, len(payload))
	for _, item := range payload {
		if item.Status.State != "" && !strings.EqualFold(item.Status.State, "active") {
			continue
		}
		summary := item.Annotations["summary"]
		if summary == "" {
			summary = item.Annotations["description"]
		}
		alerts = append(alerts, ActiveAlert{
			Name:         item.Labels["alertname"],
			Severity:     item.Labels["severity"],
			Namespace:    item.Labels["namespace"],
			Summary:      summary,
			StartsAt:     item.StartsAt,
			GeneratorURL: item.GeneratorURL,
			Labels:       item.Labels,
		})
	}
	return alerts, nil
}

// K3sReleaseClient queries a configured K3s channel feed (update.k3s.io format)
// or GitHub releases API endpoint to determine the latest patch/minor version.
type K3sReleaseClient struct {
	FeedURL        string
	ReleaseBaseURL string
	HTTPClient     *http.Client
}

func (c *K3sReleaseClient) LatestRelease(ctx context.Context, currentVersion, channel string) (K3sReleaseInfo, error) {
	if c == nil || strings.TrimSpace(c.FeedURL) == "" {
		return K3sReleaseInfo{}, errors.New("k3s release feed URL not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(c.FeedURL), nil)
	if err != nil {
		return K3sReleaseInfo{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kubebee-sre")
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return K3sReleaseInfo{}, fmt.Errorf("fetch k3s releases: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return K3sReleaseInfo{}, fmt.Errorf("k3s release feed returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return K3sReleaseInfo{}, err
	}
	return selectLatestK3sRelease(raw, currentVersion, channel, c.ReleaseBaseURL)
}

func selectLatestK3sRelease(raw []byte, currentVersion, channel, releaseBaseURL string) (K3sReleaseInfo, error) {
	cur := parseK3sVersion(currentVersion)
	wantChannel := strings.ToLower(strings.TrimSpace(channel))
	if wantChannel == "" {
		wantChannel = ChannelPatch
	}

	type candidate struct {
		version string
		url     string
	}
	var candidates []candidate

	// Format 1: update.k3s.io channels JSON {"data":[{"id":"v1.35","latest":"v1.35.7+k3s1"}, ...]}
	var channelResp struct {
		Data []struct {
			ID         string `json:"id"`
			Latest     string `json:"latest"`
			ReleaseURL string `json:"release_url"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &channelResp) == nil && len(channelResp.Data) > 0 {
		base := strings.TrimRight(strings.TrimSpace(releaseBaseURL), "/")
		for _, item := range channelResp.Data {
			v := strings.TrimSpace(item.Latest)
			if parseK3sVersion(v).valid {
				relURL := strings.TrimSpace(item.ReleaseURL)
				if relURL == "" && base != "" {
					relURL = base + "/" + url.PathEscape(v)
				}
				candidates = append(candidates, candidate{
					version: v,
					url:     relURL,
				})
			}
		}
	}

	// Format 2: GitHub releases array [{"tag_name":"v1.35.7+k3s1","html_url":"...","prerelease":false,"draft":false}]
	if len(candidates) == 0 {
		var ghReleases []struct {
			TagName    string `json:"tag_name"`
			HTMLURL    string `json:"html_url"`
			Prerelease bool   `json:"prerelease"`
			Draft      bool   `json:"draft"`
		}
		if err := json.Unmarshal(raw, &ghReleases); err != nil {
			return K3sReleaseInfo{}, fmt.Errorf("decode k3s release feed: %w", err)
		}
		for _, r := range ghReleases {
			if r.Prerelease || r.Draft {
				continue
			}
			v := strings.TrimSpace(r.TagName)
			if parseK3sVersion(v).valid {
				candidates = append(candidates, candidate{version: v, url: r.HTMLURL})
			}
		}
	}

	best := candidate{}
	for _, cand := range candidates {
		pv := parseK3sVersion(cand.version)
		if !pv.valid {
			continue
		}
		if cur.valid {
			if wantChannel == ChannelPatch {
				if pv.major != cur.major || pv.minor != cur.minor {
					continue
				}
			} else if wantChannel == ChannelMinor {
				// Allow at most +1 minor step for safe Kubernetes skew compliance.
				if pv.major != cur.major || pv.minor < cur.minor || pv.minor > cur.minor+1 {
					continue
				}
			}
		}
		if best.version == "" || CompareK3sVersions(cand.version, best.version) > 0 {
			best = cand
		}
	}
	if best.version == "" {
		return K3sReleaseInfo{Channel: wantChannel}, nil
	}
	return K3sReleaseInfo{
		LatestVersion: best.version,
		ReleaseURL:    best.url,
		Channel:       wantChannel,
	}, nil
}

// HTTPClusterStatusClient reads a ClusterSnapshot via read-only HTTP GET from
// a remote in-cluster collector endpoint without holding Kubernetes credentials.
type HTTPClusterStatusClient struct {
	EndpointURL string
	BearerToken string `json:"-" yaml:"-"`
	HTTPClient  *http.Client
}

func (c *HTTPClusterStatusClient) CollectClusterStatus(ctx context.Context) (ClusterSnapshot, error) {
	if c == nil || strings.TrimSpace(c.EndpointURL) == "" {
		return ClusterSnapshot{}, errors.New("cluster status endpoint not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(c.EndpointURL), nil)
	if err != nil {
		return ClusterSnapshot{}, err
	}
	req.Header.Set("Accept", "application/json")
	if tok := strings.TrimSpace(c.BearerToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return ClusterSnapshot{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return ClusterSnapshot{}, fmt.Errorf("cluster status endpoint returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return ClusterSnapshot{}, err
	}
	var snap ClusterSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return ClusterSnapshot{}, fmt.Errorf("decode cluster status snapshot: %w", err)
	}
	return snap, nil
}
