# Security policy

Please report suspected vulnerabilities privately to **sales@zyvor.dev** with the subject "Zyvor Setura security". Do not open a public issue for a vulnerability. Include the version (`setura version`), what you observed, and steps to reproduce. We aim to acknowledge reports within three business days.

## Scope notes

- Setura reads cluster state through your existing `kubectl` credentials and the CLI never writes to the cluster (`gateway install` only prints manifests). `setura gateway run --kubernetes`, the in-cluster controller, uses its own service account and writes Gateway and route status. `publish` runs `kubectl port-forward` bound to `127.0.0.1`.
- Probes bypass HTTP proxy environment variables and use Go's TLS trust configuration; `--ca` replaces the system trust store for that one request.
- The optional `ai` command only talks to a model endpoint on loopback or a private network (Ollama or an OpenAI-compatible server) unless you pass `--allow-remote`, and treats report contents as untrusted data.
