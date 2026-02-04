package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type verifyResponse struct {
	Image  string   `json:"image"`
	Signed bool     `json:"signed"`
	SBOM   bool     `json:"sbom"`
	Errors []string `json:"errors,omitempty"`
}

type vulnSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

type vulnResponse struct {
	Namespace   string      `json:"namespace"`
	Kind        string      `json:"kind"`
	Name        string      `json:"name"`
	ReportCount int         `json:"reportCount"`
	Pass        bool        `json:"pass"`
	Summary     vulnSummary `json:"summary"`
	Errors      []string    `json:"errors,omitempty"`
}

type vulnDetail struct {
	ID               string   `json:"id,omitempty"`
	Package          string   `json:"package,omitempty"`
	InstalledVersion string   `json:"installedVersion,omitempty"`
	FixedVersion     string   `json:"fixedVersion,omitempty"`
	Severity         string   `json:"severity,omitempty"`
	Title            string   `json:"title,omitempty"`
	Description      string   `json:"description,omitempty"`
	PrimaryLink      string   `json:"primaryLink,omitempty"`
	Links            []string `json:"links,omitempty"`
	ReportName       string   `json:"reportName,omitempty"`
	Artifact         string   `json:"artifact,omitempty"`
}

type vulnDetailsResponse struct {
	Namespace   string       `json:"namespace"`
	Kind        string       `json:"kind"`
	Name        string       `json:"name"`
	Severity    string       `json:"severity,omitempty"`
	ReportCount int          `json:"reportCount"`
	Items       []vulnDetail `json:"items"`
	Errors      []string     `json:"errors,omitempty"`
}

type server struct {
	dyn            dynamic.Interface
	verifyTimeout  time.Duration
	oidcIssuer     string
	identityRegexp string
}

func main() {
	verifyTimeout := 15 * time.Second
	if raw := os.Getenv("TRUSTFLOW_VERIFY_TIMEOUT"); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil {
			verifyTimeout = parsed
		}
	}

	dyn, err := buildDynamicClient()
	if err != nil {
		log.Printf("warning: failed to create Kubernetes client: %v", err)
	}

	srv := &server{
		dyn:            dyn,
		verifyTimeout:  verifyTimeout,
		oidcIssuer:     os.Getenv("COSIGN_OIDC_ISSUER"),
		identityRegexp: os.Getenv("COSIGN_CERT_IDENTITY_REGEXP"),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/verify", srv.handleVerify)
	mux.HandleFunc("/vulns", srv.handleVulns)
	mux.HandleFunc("/vulns/details", srv.handleVulnDetails)

	addr := ":8080"
	if raw := os.Getenv("PORT"); raw != "" {
		addr = ":" + raw
	}

	log.Printf("trustflow-verifier listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}

func (s *server) handleVerify(w http.ResponseWriter, r *http.Request) {
	image := r.URL.Query().Get("image")
	if image == "" {
		writeError(w, http.StatusBadRequest, errors.New("missing image query parameter"))
		return
	}

	if s.oidcIssuer == "" || s.identityRegexp == "" {
		writeError(w, http.StatusBadRequest, errors.New("COSIGN_OIDC_ISSUER and COSIGN_CERT_IDENTITY_REGEXP must be set"))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.verifyTimeout)
	defer cancel()

	errorsOut := []string{}
	signed, err := runCosign(ctx, s.oidcIssuer, s.identityRegexp, "verify", nil, image)
	if err != nil {
		errorsOut = append(errorsOut, err.Error())
	}

	sbom, err := runCosign(ctx, s.oidcIssuer, s.identityRegexp, "verify-attestation", []string{"--type", "cyclonedx"}, image)
	if err != nil {
		errorsOut = append(errorsOut, err.Error())
	}

	writeJSON(w, http.StatusOK, verifyResponse{
		Image:  image,
		Signed: signed,
		SBOM:   sbom,
		Errors: errorsOut,
	})
}

func (s *server) handleVulns(w http.ResponseWriter, r *http.Request) {
	if s.dyn == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("kubernetes client unavailable"))
		return
	}

	namespace := r.URL.Query().Get("namespace")
	kind := r.URL.Query().Get("kind")
	name := r.URL.Query().Get("name")

	if namespace == "" || kind == "" || name == "" {
		writeError(w, http.StatusBadRequest, errors.New("namespace, kind, and name are required"))
		return
	}

	selector := labels.Set{
		"trivy-operator.resource.kind":      kind,
		"trivy-operator.resource.name":      name,
		"trivy-operator.resource.namespace": namespace,
	}.String()

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	summary := vulnSummary{}
	reportCount := 0

	list, err := s.listVulnReports(ctx, namespace, selector)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	reportCount += addReportSummary(&summary, list.Items)

	if reportCount == 0 && strings.EqualFold(kind, "Deployment") {
		replicaSets, err := s.findReplicaSetsForDeployment(ctx, namespace, name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		for _, replicaSet := range replicaSets {
			rsSelector := labels.Set{
				"trivy-operator.resource.kind":      "ReplicaSet",
				"trivy-operator.resource.name":      replicaSet,
				"trivy-operator.resource.namespace": namespace,
			}.String()
			rsList, err := s.listVulnReports(ctx, namespace, rsSelector)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			reportCount += addReportSummary(&summary, rsList.Items)
		}
	}

	pass := reportCount > 0 &&
		summary.Critical == 0 &&
		summary.High == 0 &&
		summary.Medium == 0 &&
		summary.Low == 0 &&
		summary.Unknown == 0

	writeJSON(w, http.StatusOK, vulnResponse{
		Namespace:   namespace,
		Kind:        kind,
		Name:        name,
		ReportCount: reportCount,
		Pass:        pass,
		Summary:     summary,
	})
}

func (s *server) handleVulnDetails(w http.ResponseWriter, r *http.Request) {
	if s.dyn == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("kubernetes client unavailable"))
		return
	}

	namespace := r.URL.Query().Get("namespace")
	kind := r.URL.Query().Get("kind")
	name := r.URL.Query().Get("name")
	severity := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("severity")))

	if namespace == "" || kind == "" || name == "" {
		writeError(w, http.StatusBadRequest, errors.New("namespace, kind, and name are required"))
		return
	}

	selector := labels.Set{
		"trivy-operator.resource.kind":      kind,
		"trivy-operator.resource.name":      name,
		"trivy-operator.resource.namespace": namespace,
	}.String()

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	reportCount := 0
	details := []vulnDetail{}

	list, err := s.listVulnReports(ctx, namespace, selector)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	reportCount += len(list.Items)
	details = append(details, readReportDetails(list.Items, severity)...)

	if reportCount == 0 && strings.EqualFold(kind, "Deployment") {
		replicaSets, err := s.findReplicaSetsForDeployment(ctx, namespace, name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		for _, replicaSet := range replicaSets {
			rsSelector := labels.Set{
				"trivy-operator.resource.kind":      "ReplicaSet",
				"trivy-operator.resource.name":      replicaSet,
				"trivy-operator.resource.namespace": namespace,
			}.String()
			rsList, err := s.listVulnReports(ctx, namespace, rsSelector)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err)
				return
			}
			reportCount += len(rsList.Items)
			details = append(details, readReportDetails(rsList.Items, severity)...)
		}
	}

	writeJSON(w, http.StatusOK, vulnDetailsResponse{
		Namespace:   namespace,
		Kind:        kind,
		Name:        name,
		Severity:    severity,
		ReportCount: reportCount,
		Items:       details,
	})
}

func (s *server) listVulnReports(ctx context.Context, namespace, selector string) (*unstructured.UnstructuredList, error) {
	gvr := schema.GroupVersionResource{
		Group:    "aquasecurity.github.io",
		Version:  "v1alpha1",
		Resource: "vulnerabilityreports",
	}
	return s.dyn.Resource(gvr).Namespace(namespace).List(ctx, metav1.ListOptions{
		LabelSelector: selector,
	})
}

func (s *server) findReplicaSetsForDeployment(ctx context.Context, namespace, deploymentName string) ([]string, error) {
	gvr := schema.GroupVersionResource{
		Group:    "apps",
		Version:  "v1",
		Resource: "replicasets",
	}
	list, err := s.dyn.Resource(gvr).Namespace(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}

	var matches []string
	for _, item := range list.Items {
		owners, found, err := unstructured.NestedSlice(item.Object, "metadata", "ownerReferences")
		if err != nil || !found {
			continue
		}
		for _, owner := range owners {
			ref, ok := owner.(map[string]interface{})
			if !ok {
				continue
			}
			if ref["kind"] == "Deployment" && ref["name"] == deploymentName {
				matches = append(matches, item.GetName())
				break
			}
		}
	}
	return matches, nil
}

func readReportDetails(items []unstructured.Unstructured, severity string) []vulnDetail {
	details := []vulnDetail{}
	for _, item := range items {
		details = append(details, readVulnDetails(item, severity)...)
	}
	return details
}

func addReportSummary(total *vulnSummary, items []unstructured.Unstructured) int {
	count := 0
	for _, item := range items {
		itemSummary, ok := readSummary(item)
		if !ok {
			continue
		}
		total.Critical += itemSummary.Critical
		total.High += itemSummary.High
		total.Medium += itemSummary.Medium
		total.Low += itemSummary.Low
		total.Unknown += itemSummary.Unknown
		count++
	}
	return count
}

func runCosign(ctx context.Context, issuer, identity, subcommand string, extra []string, image string) (bool, error) {
	flags := []string{
		"--certificate-oidc-issuer", issuer,
		"--certificate-identity-regexp", identity,
	}
	cmdArgs := append([]string{subcommand}, extra...)
	cmdArgs = append(cmdArgs, flags...)
	cmdArgs = append(cmdArgs, image)
	cmd := exec.CommandContext(ctx, "cosign", cmdArgs...)
	cmd.Env = append(os.Environ(), "COSIGN_EXPERIMENTAL=1")
	output, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(output))
		if msg == "" {
			msg = err.Error()
		}
		return false, fmt.Errorf("cosign %s failed: %s", subcommand, msg)
	}
	return true, nil
}

func readSummary(item unstructured.Unstructured) (vulnSummary, bool) {
	summaryMap, found, err := unstructured.NestedMap(item.Object, "report", "summary")
	if err != nil || !found {
		return vulnSummary{}, false
	}
	return vulnSummary{
		Critical: readCount(summaryMap, "criticalCount", "critical"),
		High:     readCount(summaryMap, "highCount", "high"),
		Medium:   readCount(summaryMap, "mediumCount", "medium"),
		Low:      readCount(summaryMap, "lowCount", "low"),
		Unknown:  readCount(summaryMap, "unknownCount", "unknown"),
	}, true
}

func readVulnDetails(item unstructured.Unstructured, severity string) []vulnDetail {
	vulnerabilities, found, err := unstructured.NestedSlice(item.Object, "report", "vulnerabilities")
	if err != nil || !found {
		return nil
	}

	artifact := readArtifact(item)
	reportName := item.GetName()
	details := make([]vulnDetail, 0, len(vulnerabilities))

	for _, entry := range vulnerabilities {
		fields, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}

		itemSeverity := strings.ToUpper(readString(fields, "severity"))
		if severity != "" && itemSeverity != severity {
			continue
		}

		details = append(details, vulnDetail{
			ID:               readString(fields, "vulnerabilityID", "vulnerabilityId", "id"),
			Package:          readString(fields, "pkgName", "packageName", "package", "pkg"),
			InstalledVersion: readString(fields, "installedVersion", "installed", "version"),
			FixedVersion:     readString(fields, "fixedVersion", "fixed"),
			Severity:         itemSeverity,
			Title:            readString(fields, "title", "name"),
			Description:      readString(fields, "description"),
			PrimaryLink:      readString(fields, "primaryLink", "primaryUrl", "primaryURL"),
			Links:            readStringSlice(fields, "links", "references"),
			ReportName:       reportName,
			Artifact:         artifact,
		})
	}

	return details
}

func readCount(summary map[string]interface{}, keys ...string) int {
	for _, key := range keys {
		if value, ok := summary[key]; ok {
			switch typed := value.(type) {
			case int64:
				return int(typed)
			case int:
				return typed
			case float64:
				return int(typed)
			case json.Number:
				if parsed, err := typed.Int64(); err == nil {
					return int(parsed)
				}
			}
		}
	}
	return 0
}

func readArtifact(item unstructured.Unstructured) string {
	artifact, found, err := unstructured.NestedMap(item.Object, "report", "artifact")
	if err != nil || !found {
		return ""
	}

	repo := readString(artifact, "repository", "name", "artifactName")
	tag := readString(artifact, "tag")
	digest := readString(artifact, "digest")

	label := repo
	if label == "" {
		label = readString(artifact, "image", "ref")
	}

	if tag != "" {
		if label == "" {
			label = tag
		} else {
			label = fmt.Sprintf("%s:%s", label, tag)
		}
	}
	if digest != "" {
		if label == "" {
			label = digest
		} else {
			label = fmt.Sprintf("%s@%s", label, digest)
		}
	}
	return label
}

func readString(values map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		value, ok := values[key]
		if !ok {
			continue
		}
		switch typed := value.(type) {
		case string:
			return typed
		case []byte:
			return string(typed)
		case fmt.Stringer:
			return typed.String()
		}
	}
	return ""
}

func readStringSlice(values map[string]interface{}, keys ...string) []string {
	for _, key := range keys {
		value, ok := values[key]
		if !ok {
			continue
		}
		switch typed := value.(type) {
		case []string:
			return typed
		case []interface{}:
			out := make([]string, 0, len(typed))
			for _, entry := range typed {
				switch v := entry.(type) {
				case string:
					out = append(out, v)
				case []byte:
					out = append(out, string(v))
				case fmt.Stringer:
					out = append(out, v.String())
				case map[string]interface{}:
					if link := readString(v, "url", "link"); link != "" {
						out = append(out, link)
					}
				}
			}
			return out
		case string:
			return []string{typed}
		}
	}
	return nil
}

func buildDynamicClient() (dynamic.Interface, error) {
	if kubeconfig := os.Getenv("KUBECONFIG"); kubeconfig != "" {
		cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			return nil, err
		}
		return dynamic.NewForConfig(cfg)
	}

	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, err
	}
	return dynamic.NewForConfig(cfg)
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{
		"error": err.Error(),
	})
}
