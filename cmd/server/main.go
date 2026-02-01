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

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

	gvr := schema.GroupVersionResource{
		Group:    "aquasecurity.github.io",
		Version:  "v1alpha1",
		Resource: "vulnerabilityreports",
	}

	list, err := s.dyn.Resource(gvr).Namespace(namespace).List(ctx, metav1.ListOptions{
		LabelSelector: selector,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	summary := vulnSummary{}
	for _, item := range list.Items {
		itemSummary, ok := readSummary(item)
		if !ok {
			continue
		}
		summary.Critical += itemSummary.Critical
		summary.High += itemSummary.High
		summary.Medium += itemSummary.Medium
		summary.Low += itemSummary.Low
		summary.Unknown += itemSummary.Unknown
	}

	pass := list != nil &&
		len(list.Items) > 0 &&
		summary.Critical == 0 &&
		summary.High == 0 &&
		summary.Medium == 0 &&
		summary.Low == 0 &&
		summary.Unknown == 0

	writeJSON(w, http.StatusOK, vulnResponse{
		Namespace:   namespace,
		Kind:        kind,
		Name:        name,
		ReportCount: len(list.Items),
		Pass:        pass,
		Summary:     summary,
	})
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
