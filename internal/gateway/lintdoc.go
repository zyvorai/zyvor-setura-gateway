package gateway

import (
	"encoding/json"
	"strings"
)

// The dashboard lints what was loaded, not a re-encoding of the compiled
// configuration: compiling drops the keys and annotations it cannot use, which
// are exactly the ones lint has to report.

// fileLintDoc is a config file as `setura lint` sees it, for linting only. The
// sections lint never reads that hold key material are left out, and resource
// keys are written the way specSnapshot writes them, so findings name the same
// objects the dashboard draws. It returns nil if raw is not a JSON object.
func fileLintDoc(raw []byte, namespace string) []byte {
	var doc map[string]json.RawMessage
	var resources map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil || json.Unmarshal(doc["resources"], &resources) != nil {
		return nil
	}
	delete(doc, "secrets")
	delete(doc, "caCertificates")
	keyed := make(map[string]json.RawMessage, len(resources))
	for k, v := range resources {
		kind, rest, _ := strings.Cut(k, "/")
		if ns, name, ok := strings.Cut(rest, "/"); ok && ns == namespace {
			k = kind + "/" + name
		}
		keyed[k] = v
	}
	doc["namespace"], _ = json.Marshal(namespace)
	doc["resources"], _ = json.Marshal(keyed)
	b, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	return b
}

// kubeLintSpec is a cluster object's spec as written, with its Setura
// annotations where a snapshot carries them and only the parentRefs that are
// ours (nil for a Gateway). It returns nil if item cannot be read.
func kubeLintSpec(item json.RawMessage, parents []ParentRef) json.RawMessage {
	var o struct {
		Metadata meta           `json:"metadata"`
		Spec     map[string]any `json:"spec"`
	}
	if json.Unmarshal(item, &o) != nil || o.Spec == nil {
		return nil
	}
	ann := map[string]string{}
	for k, v := range o.Metadata.Annotations {
		if strings.HasPrefix(k, ExtPrefix) {
			ann[k] = v
		}
	}
	if len(ann) > 0 {
		o.Spec[SeturaAnnotationsKey] = ann
	}
	if parents != nil {
		o.Spec["parentRefs"] = parents
	}
	b, err := json.Marshal(o.Spec)
	if err != nil {
		return nil
	}
	return b
}

// kubeLintSpecs collects kubeLintSpec for the Gateways, HTTPRoutes and
// GRPCRoutes of cfg, keyed as specSnapshot keys them.
func kubeLintSpecs(cfg *Config, gateways, routes map[string]json.RawMessage, extra map[string]extraRaw) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	add := func(kind, ns, name string, item json.RawMessage, parents []ParentRef) {
		if spec := kubeLintSpec(item, parents); spec != nil {
			out[kind+"."+APIGroup+"/"+ns+"/"+name] = spec
		}
	}
	for _, g := range cfg.Gateways {
		add("gateways", g.NS, g.Name, gateways[g.Key()], nil)
	}
	for _, r := range cfg.Routes {
		add("httproutes", r.NS, r.Name, routes[r.Key()], r.Parents)
	}
	for _, r := range cfg.GRPCRoutes {
		add("grpcroutes", r.NS, r.Name, extra[r.stub().StatusKey()].raw, r.Parents)
	}
	return out
}

// lintInput is the document the dashboard lints for c. It may hold credentials:
// see UIInput.LintSnapshot.
func lintInput(c *Config) []byte {
	if c.lintFile != nil {
		return c.lintFile
	}
	compiled := lintSnapshot(c)
	if len(c.lintSpecs) == 0 {
		return compiled
	}
	var doc map[string]any
	if json.Unmarshal(compiled, &doc) != nil {
		return compiled
	}
	resources, _ := doc["resources"].(map[string]any)
	for k, v := range c.lintSpecs {
		if _, ok := resources[k]; ok {
			resources[k] = v
		}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return compiled
	}
	return b
}
