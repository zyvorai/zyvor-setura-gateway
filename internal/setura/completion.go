package setura

import (
	"fmt"
	"io"
	"strings"
)

var commandNames = []string{
	"publish",
	"explain",
	"check",
	"inspect",
	"listeners",
	"gate",
	"compare",
	"snapshot",
	"diff",
	"migrate",
	"replay",
	"pr-check",
	"chaos",
	"map",
	"ui",
	"connections",
	"top",
	"impact",
	"lint",
	"ai",
	"certs",
	"grpc-health",
	"bench",
	"split",
	"cors",
	"load",
	"why",
	"doctor",
	"init",
	"capabilities",
	"exposure",
	"gateway",
	"shadow",
	"usage",
	"contract",
	"completion",
	"watch",
	"history",
	"echo",
	"licence",
	"man",
	"version",
}

// migrateFlags are offered after "setura migrate".
var migrateFlags = []string{"--ingress", "--routes", "--services", "--objects", "--ingress-class", "--namespace", "-A", "--ingress-url", "--gateway-url",
	"--probe-extra", "--address", "--ingress-address", "--gateway-address", "--ca", "--timeout", "--header", "--format",
	"check", "convert", "--from", "--gateway-class", "--out", "--force", "--report", "--no-check", "--compat-report"}

// replayFlags are offered after "setura replay".
var replayFlags = []string{"--log", "--before", "--after", "--format", "--limit", "--ignore-weights", "--fail-on", "--default-host", "--before-rate-limit", "--after-rate-limit"}

// chaosFlags are offered after "setura chaos".
var chaosFlags = []string{"run", "stop", "status", "--plan", "--admin", "--report", "--format", "--dry-run", "--takeover"}

// prCheckFlags are offered after "setura pr-check".
var prCheckFlags = []string{"--base", "--head", "--traffic", "--format", "--fail-if-changed-over", "--limit", "--default-host",
	"--base-rate-limit", "--head-rate-limit"}

// gatewayFlags are offered after "setura gateway".
var gatewayFlags = []string{"--config", "--new", "--checks", "--admin", "--observe", "--steps", "--rollback-on-fail", "--max-error-rate",
	"--max-p95", "--keep", "--to", "--force", "--format", "--probe-interval", "--apply-timeout", "--no-steps", "--lock-timeout",
	"--shadow-diff", "--shadow-state", "--learn", "--learn-max", "--contract-spec", "--contract-enforce", "--admin-token", "--admin-open-ready", "--ocsp-staple", "--kind", "--iterations", "--udp-idle-timeout", "--udp-max-sessions",
	"--acme-dir", "--acme-directory", "--acme-production", "--acme-email", "--acme-dns-hook", "--acme-challenge", "--proxy-protocol", "--alt-svc",
	"--max-request-body", "--max-header-bytes", "--header-read-timeout", "--idle-timeout", "--stream-idle-timeout",
	"--normalize-path", "--merge-slashes", "--reject-escaped-slashes", "--tls-min-version", "--tls-max-version", "--tls-cipher-suites", "--tls-session-resumption",
	"--client-allow-san", "--client-allow-cn", "--client-cert-xfcc", "--access-log-exclude", "--access-log-sample",
	"install", "status", "--service-type", "--node-port", "--listener-port", "--external-traffic-policy", "--host-network", "--arg", "--resources",
	"--node-selector", "--admin-token-secret", "--no-admin-secret", "--create-admin-secret", "--crds", "--gateway-api-version", "--gateway-api-channel", "--check",
	"--image", "--class", "--replicas", "--with-monitoring", "--expose-gateway-ports", "--all-controllers", "--all-namespaces", "-A",
	"--plans", "--plans-interval", "--usage-state", "--usage-interval", "--usage-max-series", "--usage-retention-days",
	"--ai-prices", "--ai-max-key-labels", "ai-usage", "--route", "--key",
	"--load-balancer", "--zone", "--dns-ttl-min", "--dns-ttl-max", "--envoy-compat",
	"--redis", "--redis-password-file", "--redis-tls", "--redis-ca", "--redis-timeout", "--redis-dial-timeout", "--redis-pool",
	"--compress", "--compress-types", "--compress-encodings", "--compress-min-size", "--compress-level",
	"--max-connections", "--max-connections-per-ip", "--tcp-keepalive-idle", "--tcp-keepalive-interval", "--tcp-keepalive-count", "--tcp-keepalive-off",
	"--h2-max-streams", "--h2-initial-window", "--h2-max-frame-size", "--h2-max-conn-window",
	"--bandwidth-request", "--bandwidth-response", "--request-id"}

// connectionsFlags are offered after "setura connections".
var connectionsFlags = []string{"--admin", "--follow", "--format", "--filter", "--limit", "--interval"}

// licenceFlags are offered after "setura licence".
// topFlags are offered after "setura top".
var topFlags = []string{"--admin", "--interval", "--once", "--format"}

var licenceFlags = []string{"verify", "show", "--file", "--format"}

// uiFlags are offered after "setura ui".
var uiFlags = []string{"--listen", "--snapshot", "--kube", "--token", "--redact", "--config", "--interval", "--namespace"}

var shadowFlags = []string{"--admin", "--follow", "--format", "--fail-under", "--interval"}

// whyFlags are offered after "setura why".
var whyFlags = []string{"--config", "--snapshot", "--admin", "--format", "--grpc", "--sni", "-H", "--header", "--client-ip", "--rate-limit", "--rate-burst", "--rate-key", "--shadow-diff", "--normalize-path", "--merge-slashes", "--reject-escaped-slashes", "--plans"}

// usageFlags are offered after "setura usage".
var usageFlags = []string{"invoice", "--admin", "--format", "--since", "--until", "--by", "--identity", "--route", "--plan", "--period", "--plans"}

// lintFlags are offered after "setura lint".
var lintFlags = []string{"--format", "--manifest-dir", "--baseline", "--write-baseline", "--disable", "--severity-override", "--snapshot", "--strict", "--rules", "--namespace", "--plans"}

// initFlags are offered after "setura init".
var initFlags = []string{"--route", "--openapi", "--upstream", "--out", "--listen-port", "--hostname", "--name", "--force", "--no-lint", "--format"}

// doctorFlags are offered after "setura doctor" (gateway checks).
var doctorFlags = []string{"--config", "--admin", "--format", "--warn-cert-days", "--timeout", "--namespace", "--proxy-namespace", "--kube", "--gateway-api-version"}

// flagSets maps a command to the flags completed after it. Adding a command's
// flags is one entry here; the three shell scripts are generated from it.
var flagSets = []struct {
	cmd   string
	flags []string
}{
	{"migrate", migrateFlags},
	{"replay", replayFlags},
	{"pr-check", prCheckFlags},
	{"chaos", chaosFlags},
	{"gateway", gatewayFlags},
	{"shadow", shadowFlags},
	{"usage", usageFlags},
	{"lint", lintFlags},
	{"contract", contractFlags},
	{"why", whyFlags},
	{"connections", connectionsFlags},
	{"top", topFlags},
	{"licence", licenceFlags},
	{"ui", uiFlags},
	{"init", initFlags},
	{"doctor", doctorFlags},
}

// Completion writes a shell completion script for command names and for the
// flags of the commands in flagSets.
func Completion(shell string, w io.Writer) error {
	names := strings.Join(commandNames, " ")
	switch shell {
	case "bash":
		fmt.Fprintf(w, "_setura() {\n  local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n  if [ \"$COMP_CWORD\" -eq 1 ]; then\n    COMPREPLY=($(compgen -W \"%s\" -- \"$cur\"))\n", names)
		for _, fs := range flagSets {
			fmt.Fprintf(w, "  elif [ \"${COMP_WORDS[1]}\" = %s ] && [[ \"$cur\" == -* ]]; then\n    COMPREPLY=($(compgen -W \"%s\" -- \"$cur\"))\n", fs.cmd, strings.Join(fs.flags, " "))
		}
		fmt.Fprint(w, "  else\n    COMPREPLY=($(compgen -f -- \"$cur\"))\n  fi\n}\ncomplete -F _setura setura\n")
	case "zsh":
		fmt.Fprintf(w, "#compdef setura\n_setura() {\n  if (( CURRENT == 2 )); then\n    compadd %s\n", names)
		for _, fs := range flagSets {
			fmt.Fprintf(w, "  elif [[ ${words[2]} == %s && ${words[CURRENT]} == -* ]]; then\n    compadd -- %s\n", fs.cmd, strings.Join(fs.flags, " "))
		}
		fmt.Fprint(w, "  else\n    _files\n  fi\n}\ncompdef _setura setura\n")
	case "fish":
		fmt.Fprintf(w, "complete -c setura -f -n '__fish_use_subcommand' -a '%s'\n", names)
		for _, fs := range flagSets {
			for _, f := range fs.flags {
				if strings.HasPrefix(f, "--") {
					fmt.Fprintf(w, "complete -c setura -n '__fish_seen_subcommand_from %s' -l %s\n", fs.cmd, f[2:])
				}
			}
		}
	default:
		return userError("completion supports bash, zsh and fish")
	}
	return nil
}
