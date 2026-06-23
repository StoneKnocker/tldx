package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/brandonyoungdev/tldx/internal/config"
	"github.com/brandonyoungdev/tldx/internal/resolver"
	"github.com/spf13/cobra"
)

func NewServeCmd() *cobra.Command {
	var port int

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start a local HTTP API for domain whois/availability checks",
		Long: `Start a local HTTP server that provides a query.domains-compatible API.

Endpoints:
  GET /api/v1/check?domain=example.com,example.io&format=json

The response format matches query.domains, making it a drop-in replacement:
  {"data":{"domains":[{"domain":"example.com","registered":"2020-01-15T00:00:00Z"},...]}}

No API key required. Uses RDAP → DNS → WHOIS fallback internally.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runServe(cmd.Context(), port)
		},
	}

	cmd.Flags().IntVarP(&port, "port", "p", 8788, "HTTP server port")
	return cmd
}

func runServe(ctx context.Context, port int) error {
	app := config.NewTldxContext()
	svc := resolver.NewResolverService(app)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/check", handleCheck(svc, app))
	mux.HandleFunc("/health", handleHealth())

	srv := &http.Server{
		Addr:         fmt.Sprintf("127.0.0.1:%d", port),
		Handler:      withLogging(mux),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	// Graceful shutdown on SIGINT/SIGTERM
	errCh := make(chan error, 1)
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		slog.Info("Shutting down...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		errCh <- srv.Shutdown(shutdownCtx)
	}()

	fmt.Fprintf(os.Stderr, "tldx API server listening on http://%s\n", srv.Addr)
	fmt.Fprintf(os.Stderr, "  Endpoint: http://%s/api/v1/check?domain=example.com&format=json\n", srv.Addr)

	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		return fmt.Errorf("server error: %w", err)
	}
	return <-errCh
}

func handleCheck(svc *resolver.ResolverService, app *config.TldxContext) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}

		domainParam := r.URL.Query().Get("domain")
		if domainParam == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing domain parameter"})
			return
		}

		domains := splitAndTrim(domainParam)
		if len(domains) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty domain list"})
			return
		}

		// Cap batch size
		if len(domains) > 200 {
			domains = domains[:200]
		}

		type domainResult struct {
			Domain     string `json:"domain"`
			Registered string `json:"registered,omitempty"`
		}

		results := make([]domainResult, len(domains))
		var wg sync.WaitGroup

		for i, d := range domains {
			i, d := i, d
			wg.Add(1)
			go func() {
				defer wg.Done()

				checkCtx, cancel := context.WithTimeout(r.Context(), app.Config.ContextTimeout)
				defer cancel()

				result, err := svc.CheckDomain(checkCtx, d)
				dr := domainResult{Domain: d}
				if err == nil && result.Registered && result.CreatedDate != "" {
					dr.Registered = result.CreatedDate
				}
				results[i] = dr
			}()
		}

		wg.Wait()

		writeJSON(w, http.StatusOK, map[string]any{
			"data": map[string]any{
				"domains": results,
			},
		})
	}
}

func handleHealth() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

func splitAndTrim(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		slog.Debug("request", "method", r.Method, "path", r.URL.Path,
			"query", r.URL.RawQuery, "duration", time.Since(start))
	})
}
