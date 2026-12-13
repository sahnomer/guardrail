//! Kubernetes manifest loader.
//!
//! Accepts plain multi-document YAML, `helm template` output (keeps the `# Source:` comment as
//! the location so findings point at the chart template), `kustomize build` output, and `List`
//! objects (`kubectl get -o yaml`).

use serde_json::Value;

use crate::model::*;

const WORKLOAD_KINDS: &[&str] = &[
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
];

/// A YAML document and the 1-based line it starts on.
struct Doc<'a> {
    text: &'a str,
    line: usize,
}

/// Split a YAML stream on `---` separators, tracking start lines.
fn split_documents(text: &str) -> Vec<Doc<'_>> {
    let mut docs = Vec::new();
    let mut start = 0usize;
    let mut start_line = 1usize;
    let mut offset = 0usize;
    for (idx, line) in text.split_inclusive('\n').enumerate() {
        let trimmed = line.trim_end();
        if trimmed == "---" || trimmed.starts_with("--- ") {
            docs.push(Doc {
                text: &text[start..offset],
                line: start_line,
            });
            start = offset + line.len();
            start_line = idx + 2;
        }
        offset += line.len();
    }
    docs.push(Doc {
        text: &text[start..],
        line: start_line,
    });
    docs.retain(|d| {
        d.text
            .lines()
            .any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
    });
    docs
}

/// Cheap check used by input sniffing: does any document have `apiVersion` and `kind`?
pub fn looks_like_manifests(text: &str) -> bool {
    text.lines().any(|l| l.starts_with("apiVersion:"))
        && text.lines().any(|l| l.starts_with("kind:"))
}

pub fn load(text: &str, file: &str) -> anyhow::Result<Vec<Resource>> {
    let mut out = Vec::new();
    for doc in split_documents(text) {
        let value: Value = yaml_serde::from_str(doc.text)
            .map_err(|e| anyhow::anyhow!("YAML document starting at line {}: {e}", doc.line))?;
        let helm_source = doc
            .text
            .lines()
            .find_map(|l| l.trim().strip_prefix("# Source:"))
            .map(|s| s.trim().to_string());
        let first_content_line = doc.line
            + doc
                .text
                .lines()
                .position(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                .unwrap_or(0);
        let loc = Location {
            file: file.to_string(),
            line: Some(first_content_line),
        };
        expand(&value, &loc, helm_source.as_deref(), &mut out);
    }
    Ok(out)
}

fn expand(value: &Value, loc: &Location, helm_source: Option<&str>, out: &mut Vec<Resource>) {
    let kind = value.get("kind").and_then(Value::as_str).unwrap_or("");
    if kind == "List" || (kind.ends_with("List") && value.get("items").is_some()) {
        for item in value
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            expand(item, loc, helm_source, out);
        }
        return;
    }
    if let Some(r) = to_resource(value, loc.clone(), helm_source) {
        out.push(r);
    }
}

fn to_resource(v: &Value, location: Location, helm_source: Option<&str>) -> Option<Resource> {
    let api_version = v.get("apiVersion")?.as_str()?.to_string();
    let kind = v.get("kind")?.as_str()?.to_string();
    let name = v
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("<unnamed>")
        .to_string();
    let explicit_ns = v.pointer("/metadata/namespace").and_then(Value::as_str);
    let namespace = explicit_ns.unwrap_or("default").to_string();

    let (id, spec) = match kind.as_str() {
        "Namespace" => (
            format!("Namespace/{name}"),
            Spec::K8sNamespace(Namespace { name: name.clone() }),
        ),
        "NetworkPolicy" => {
            let selects_all = v
                .pointer("/spec/podSelector")
                .and_then(Value::as_object)
                .is_some_and(|m| {
                    m.values()
                        .all(|x| x.as_object().is_some_and(|o| o.is_empty()))
                });
            (
                format!("NetworkPolicy/{namespace}/{name}"),
                Spec::K8sNetworkPolicy(NetworkPolicy {
                    namespace: namespace.clone(),
                    selects_all_pods: selects_all,
                }),
            )
        }
        k if WORKLOAD_KINDS.contains(&k) => {
            let pod = pod_spec(v, k)?;
            let wl = workload(k, &namespace, explicit_ns.is_none(), pod);
            (format!("{kind}/{namespace}/{name}"), Spec::K8sWorkload(wl))
        }
        _ => (
            match explicit_ns {
                Some(ns) => format!("{kind}/{ns}/{name}"),
                None => format!("{kind}/{name}"),
            },
            Spec::Unmodelled,
        ),
    };

    Some(Resource {
        id,
        type_name: format!("k8s:{kind}"),
        name,
        origin: Origin::Kubernetes {
            api_version,
            helm_source: helm_source.map(str::to_string),
        },
        location,
        spec,
        unknown: Default::default(),
        raw: v.clone(),
    })
}

fn pod_spec<'a>(v: &'a Value, kind: &str) -> Option<&'a Value> {
    match kind {
        "Pod" => v.get("spec"),
        "CronJob" => v.pointer("/spec/jobTemplate/spec/template/spec"),
        _ => v.pointer("/spec/template/spec"),
    }
}

fn workload(kind: &str, namespace: &str, defaulted: bool, pod: &Value) -> Workload {
    let bool_at = |p: &str| pod.pointer(p).and_then(Value::as_bool);
    let host_path_volumes = pod
        .get("volumes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|vol| {
            let path = vol.pointer("/hostPath/path")?.as_str()?;
            Some(HostPathVolume {
                name: vol
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                path: path.to_string(),
            })
        })
        .collect();

    let mut containers = Vec::new();
    for (key, init) in [("containers", false), ("initContainers", true)] {
        for c in pod.get(key).and_then(Value::as_array).into_iter().flatten() {
            containers.push(container(c, init));
        }
    }

    Workload {
        kind: kind.to_string(),
        namespace: namespace.to_string(),
        namespace_defaulted: defaulted,
        host_network: bool_at("/hostNetwork").unwrap_or(false),
        host_pid: bool_at("/hostPID").unwrap_or(false),
        host_ipc: bool_at("/hostIPC").unwrap_or(false),
        host_path_volumes,
        pod_run_as_non_root: bool_at("/securityContext/runAsNonRoot"),
        pod_run_as_user: pod
            .pointer("/securityContext/runAsUser")
            .and_then(Value::as_i64),
        containers,
    }
}

fn container(c: &Value, init: bool) -> Container {
    let str_at = |p: &str| c.pointer(p).and_then(quantity);
    Container {
        name: c
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        image: c
            .get("image")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        init,
        privileged: c
            .pointer("/securityContext/privileged")
            .and_then(Value::as_bool),
        allow_privilege_escalation: c
            .pointer("/securityContext/allowPrivilegeEscalation")
            .and_then(Value::as_bool),
        run_as_non_root: c
            .pointer("/securityContext/runAsNonRoot")
            .and_then(Value::as_bool),
        run_as_user: c
            .pointer("/securityContext/runAsUser")
            .and_then(Value::as_i64),
        limits_cpu: str_at("/resources/limits/cpu"),
        limits_memory: str_at("/resources/limits/memory"),
        env: c
            .get("env")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|e| EnvVar {
                name: e
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                value: e.get("value").and_then(quantity),
            })
            .collect(),
    }
}

/// Kubernetes quantities and env values may be YAML strings or numbers.
fn quantity(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HELM: &str = r#"---
# Source: web/templates/deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: app
          image: nginx
          resources:
            limits:
              cpu: 1
---
# Source: web/templates/empty.yaml
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Namespace
    metadata:
      name: shop
  - apiVersion: networking.k8s.io/v1
    kind: NetworkPolicy
    metadata:
      name: default-deny
      namespace: shop
    spec:
      podSelector: {}
"#;

    #[test]
    fn loads_helm_output_and_lists() {
        let res = load(HELM, "rendered.yaml").unwrap();
        let ids: Vec<&str> = res.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "Deployment/default/web",
                "Namespace/shop",
                "NetworkPolicy/shop/default-deny"
            ]
        );
        let dep = &res[0];
        assert_eq!(dep.location.line, Some(3));
        let Origin::Kubernetes { helm_source, .. } = &dep.origin else {
            panic!()
        };
        assert_eq!(
            helm_source.as_deref(),
            Some("web/templates/deployment.yaml")
        );
        let Spec::K8sWorkload(w) = &dep.spec else {
            panic!()
        };
        assert!(w.host_network && w.namespace_defaulted);
        assert_eq!(w.containers[0].limits_cpu.as_deref(), Some("1"));
        let Spec::K8sNetworkPolicy(np) = &res[2].spec else {
            panic!()
        };
        assert!(np.selects_all_pods);
    }

    #[test]
    fn cronjob_pod_spec_is_found() {
        let y = "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: c, namespace: ops}\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers: [{name: x, image: busybox:1.36}]\n";
        let res = load(y, "c.yaml").unwrap();
        let Spec::K8sWorkload(w) = &res[0].spec else {
            panic!()
        };
        assert_eq!(w.containers[0].image, "busybox:1.36");
    }
}
