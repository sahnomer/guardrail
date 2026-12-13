//! Kubernetes workload rules (Pod Security Standards "baseline"/"restricted" subset plus
//! supply-chain and secret hygiene checks).

use std::collections::{BTreeMap, BTreeSet};

use crate::engine::{Domain, Outcome, RuleMeta, Severity, Violation};
use crate::model::*;
use crate::rules::BuiltinRule;

pub fn rules() -> Vec<BuiltinRule> {
    vec![
        BuiltinRule::new(
            RuleMeta::builtin("k8s-privileged-container", "Container runs privileged", Severity::High, Domain::Kubernetes)
                .rationale("A privileged container has all capabilities and device access; escaping to the node is trivial.")
                .remediation("Remove privileged: true. Grant only the specific capabilities needed, or use a dedicated node pool for system agents.")
                .kubernetes_fix(
                    r#"
                    securityContext:
                      privileged: false
                      allowPrivilegeEscalation: false
                      capabilities:
                        drop: ["ALL"]
                    "#,
                ),
            check_privileged,
        ),
        BuiltinRule::new(
            RuleMeta::builtin("k8s-host-access", "Pod shares host namespaces or mounts host paths", Severity::High, Domain::Kubernetes)
                .rationale(
                    "hostNetwork, hostPID and hostIPC break the isolation between pod and node; hostPath \
                     volumes give direct access to the node filesystem (and to the container runtime \
                     socket, which is equivalent to root on the node).",
                )
                .remediation("Remove hostNetwork/hostPID/hostIPC and replace hostPath with emptyDir, a PVC, a ConfigMap or a CSI volume.")
                .kubernetes_fix(
                    r#"
                    spec:
                      hostNetwork: false
                      hostPID: false
                      hostIPC: false
                      volumes:
                        - name: cache
                          emptyDir: {}
                    "#,
                ),
            check_host_access,
        ),
        BuiltinRule::new(
            RuleMeta::builtin("k8s-run-as-root", "Container may run as root", Severity::Medium, Domain::Kubernetes)
                .rationale("Running as UID 0 turns any container escape or writable host mount into node root.")
                .remediation("Set runAsNonRoot: true and a non-zero runAsUser at pod level; build images with a non-root USER.")
                .kubernetes_fix(
                    r#"
                    securityContext:
                      runAsNonRoot: true
                      runAsUser: 10001
                      runAsGroup: 10001
                    "#,
                ),
            check_run_as_root,
        ),
        BuiltinRule::new(
            RuleMeta::builtin("k8s-resource-limits", "Container has no resource limits", Severity::Low, Domain::Kubernetes)
                .rationale(
                    "Without a memory limit one container can exhaust node memory and get neighbours \
                     OOM-killed. CPU limits are debated (they cause throttling); missing CPU limits are \
                     reported as info, missing memory limits as low.",
                )
                .remediation("Set resources.limits.memory (and requests) on every container; set CPU requests, and CPU limits where your platform policy requires them.")
                .kubernetes_fix(
                    r#"
                    resources:
                      requests:
                        cpu: 100m
                        memory: 256Mi
                      limits:
                        memory: 256Mi
                    "#,
                ),
            check_limits,
        ),
        BuiltinRule::new(
            RuleMeta::builtin("k8s-image-latest", "Container image uses the latest tag or no tag", Severity::Medium, Domain::Kubernetes)
                .rationale("Mutable tags make deployments non-reproducible and let an upstream push change what runs in production without a review.")
                .remediation("Pin images to an immutable version tag, ideally with a digest (image: repo/app:1.4.2@sha256:...).")
                .kubernetes_fix(
                    r#"
                    image: 123456789012.dkr.ecr.us-east-1.amazonaws.com/api:1.4.2@sha256:<digest>
                    "#,
                ),
            check_image_tag,
        ),
        BuiltinRule::new(
            RuleMeta::builtin("k8s-env-secret-literal", "Secret value hard-coded in container env", Severity::High, Domain::Kubernetes)
                .rationale(
                    "Literal secrets in manifests end up in Git history, Helm release secrets, kubectl \
                     describe output and CI logs.",
                )
                .remediation("Move the value to a Secret (ideally synced from AWS Secrets Manager via External Secrets) and reference it with valueFrom.secretKeyRef. Rotate the exposed credential.")
                .kubernetes_fix(
                    r#"
                    env:
                      - name: DB_PASSWORD
                        valueFrom:
                          secretKeyRef:
                            name: db-credentials
                            key: password
                    "#,
                ),
            check_env_secrets,
        ),
        BuiltinRule::new(
            RuleMeta::builtin("k8s-network-policy-missing", "Namespace has workloads but no NetworkPolicy", Severity::Medium, Domain::Kubernetes)
                .rationale("Without a NetworkPolicy every pod can reach every other pod in the cluster; one compromised pod can move laterally freely.")
                .remediation("Add a default-deny NetworkPolicy per namespace, then allow required traffic explicitly. (Requires a CNI that enforces policies, e.g. the VPC CNI network policy agent, Calico or Cilium.)")
                .kubernetes_fix(
                    r#"
                    apiVersion: networking.k8s.io/v1
                    kind: NetworkPolicy
                    metadata:
                      name: default-deny
                      namespace: my-app
                    spec:
                      podSelector: {}
                      policyTypes: ["Ingress", "Egress"]
                    "#,
                ),
            check_network_policies,
        ),
    ]
}

fn container_violation(r: &Resource, c: &Container, cause: &str, msg: String) -> Violation {
    Violation::new(r, cause, msg)
        .evidence(
            "container",
            format!("{}{}", c.name, if c.init { " (init)" } else { "" }),
        )
        .evidence("image", c.image.clone())
}

fn check_privileged(inv: &Inventory, out: &mut Outcome) {
    for (r, w) in inv.workloads() {
        out.checked(r);
        for c in w.containers.iter().filter(|c| c.privileged == Some(true)) {
            out.report(container_violation(
                r,
                c,
                "privileged-container",
                format!(
                    "{} '{}' container '{}' runs privileged",
                    w.kind, r.name, c.name
                ),
            ));
        }
    }
}

/// Host paths that are effectively root on the node.
const CRITICAL_HOST_PATHS: &[&str] = &[
    "/",
    "/var/run/docker.sock",
    "/run/containerd/containerd.sock",
    "/var/run/containerd/containerd.sock",
    "/var/run/crio/crio.sock",
    "/etc",
    "/root",
    "/var/lib/kubelet",
];

fn check_host_access(inv: &Inventory, out: &mut Outcome) {
    for (r, w) in inv.workloads() {
        out.checked(r);
        for (on, cause, what) in [
            (w.host_network, "host-network", "hostNetwork"),
            (w.host_pid, "host-pid", "hostPID"),
            (w.host_ipc, "host-ipc", "hostIPC"),
        ] {
            if on {
                out.report(
                    Violation::new(
                        r,
                        cause,
                        format!("{} '{}' sets {what}: true", w.kind, r.name),
                    )
                    .evidence("field", format!("spec.{what}")),
                );
            }
        }
        for v in &w.host_path_volumes {
            let critical =
                CRITICAL_HOST_PATHS.contains(&v.path.trim_end_matches('/')) || v.path == "/";
            let mut viol = Violation::new(
                r,
                "host-path-volume",
                format!(
                    "{} '{}' mounts hostPath {} (volume '{}')",
                    w.kind, r.name, v.path, v.name
                ),
            )
            .evidence("host_path", v.path.clone());
            if critical {
                viol = viol
                    .severity(Severity::Critical)
                    .evidence("impact", "path grants root-equivalent access to the node");
            }
            out.report(viol);
        }
    }
}

fn check_run_as_root(inv: &Inventory, out: &mut Outcome) {
    for (r, w) in inv.workloads() {
        out.checked(r);
        for c in &w.containers {
            let uid = c.run_as_user.or(w.pod_run_as_user);
            let non_root = c.run_as_non_root.or(w.pod_run_as_non_root);
            if uid == Some(0) {
                out.report(container_violation(
                    r,
                    c,
                    "run-as-uid-0",
                    format!(
                        "{} '{}' container '{}' explicitly runs as UID 0",
                        w.kind, r.name, c.name
                    ),
                ));
            } else if uid.is_none() && non_root != Some(true) {
                out.report(container_violation(
                    r,
                    c,
                    "run-as-non-root-not-set",
                    format!(
                        "{} '{}' container '{}' sets neither runAsNonRoot nor a non-zero runAsUser; it runs as the image's USER (often root)",
                        w.kind, r.name, c.name
                    ),
                ));
            }
        }
    }
}

fn check_limits(inv: &Inventory, out: &mut Outcome) {
    for (r, w) in inv.workloads() {
        out.checked(r);
        for c in w.containers.iter().filter(|c| !c.init) {
            if c.limits_memory.is_none() {
                out.report(container_violation(
                    r,
                    c,
                    "missing-memory-limit",
                    format!(
                        "{} '{}' container '{}' has no memory limit",
                        w.kind, r.name, c.name
                    ),
                ));
            }
            if c.limits_cpu.is_none() {
                out.report(
                    container_violation(
                        r,
                        c,
                        "missing-cpu-limit",
                        format!(
                            "{} '{}' container '{}' has no CPU limit",
                            w.kind, r.name, c.name
                        ),
                    )
                    .severity(Severity::Info),
                );
            }
        }
    }
}

/// Returns the tag of an image reference, `None` when untagged, ignoring registry ports.
pub fn image_tag(image: &str) -> Option<&str> {
    let without_digest = image.split('@').next().unwrap_or(image);
    let last = without_digest.rsplit('/').next().unwrap_or(without_digest);
    last.split_once(':').map(|(_, t)| t)
}

fn check_image_tag(inv: &Inventory, out: &mut Outcome) {
    for (r, w) in inv.workloads() {
        out.checked(r);
        for c in &w.containers {
            if c.image.contains("@sha256:") || c.image.is_empty() {
                continue;
            }
            let (cause, msg) = match image_tag(&c.image) {
                None => ("image-untagged", "has no tag (implicitly :latest)"),
                Some("latest") => ("image-latest-tag", "uses the mutable :latest tag"),
                Some(_) => continue,
            };
            out.report(container_violation(
                r,
                c,
                cause,
                format!(
                    "{} '{}' container '{}' image {} {msg}",
                    w.kind, r.name, c.name, c.image
                ),
            ));
        }
    }
}

const SECRET_NAME_HINTS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "TOKEN",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "CONNECTION_STRING",
];

/// AWS access key id shape: AKIA/ASIA + 16 upper-case alphanumerics.
fn looks_like_aws_key(v: &str) -> bool {
    v.len() == 20
        && (v.starts_with("AKIA") || v.starts_with("ASIA"))
        && v.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Values that are obviously not secrets (placeholders, booleans, references).
fn is_placeholder(v: &str) -> bool {
    let l = v.trim().to_ascii_lowercase();
    l.is_empty()
        || matches!(l.as_str(), "true" | "false" | "changeme" | "none" | "null")
        || l.starts_with("${")
        || l.starts_with("arn:aws:secretsmanager:")
        || l.starts_with("/")
}

fn check_env_secrets(inv: &Inventory, out: &mut Outcome) {
    for (r, w) in inv.workloads() {
        out.checked(r);
        for c in &w.containers {
            for e in &c.env {
                let Some(value) = &e.value else { continue };
                if looks_like_aws_key(value) {
                    out.report(
                        container_violation(
                            r,
                            c,
                            "env-aws-access-key",
                            format!(
                                "Env var {} in container '{}' contains an AWS access key id",
                                e.name, c.name
                            ),
                        )
                        .severity(Severity::Critical)
                        .evidence("env", e.name.clone())
                        .evidence("value", format!("{}... (redacted)", &value[..4])),
                    );
                    continue;
                }
                let upper = e.name.to_ascii_uppercase();
                if SECRET_NAME_HINTS.iter().any(|h| upper.contains(h)) && !is_placeholder(value) {
                    out.report(
                        container_violation(
                            r,
                            c,
                            "env-secret-literal",
                            format!(
                                "Env var {} in container '{}' holds a literal secret value",
                                e.name, c.name
                            ),
                        )
                        .evidence("env", e.name.clone())
                        .evidence("value", format!("<redacted, {} chars>", value.len())),
                    );
                }
            }
        }
    }
}

fn check_network_policies(inv: &Inventory, out: &mut Outcome) {
    let covered: BTreeSet<&str> = inv
        .network_policies()
        .map(|(_, np)| np.namespace.as_str())
        .collect();
    let mut by_ns: BTreeMap<&str, Vec<(&Resource, &Workload)>> = BTreeMap::new();
    for (r, w) in inv.workloads() {
        by_ns.entry(w.namespace.as_str()).or_default().push((r, w));
    }
    for (ns, workloads) in by_ns {
        let ns_id = format!("Namespace/{ns}");
        let anchor = inv
            .get(&ns_id)
            .map(|r| r.id.clone())
            .unwrap_or_else(|| workloads[0].0.id.clone());
        out.checked_id(&ns_id);
        if covered.contains(ns) {
            continue;
        }
        let names: Vec<&str> = workloads.iter().map(|(r, _)| r.id.as_str()).collect();
        let mut v = Violation::for_id(
            &ns_id,
            "namespace-no-network-policy",
            format!(
                "Namespace '{ns}' runs {} workload(s) but has no NetworkPolicy",
                names.len()
            ),
        )
        .located_at(&anchor)
        .evidence("workloads", names.join(", "));
        if workloads.iter().all(|(_, w)| w.namespace_defaulted) {
            v = v.evidence(
                "note",
                "manifests do not set metadata.namespace; assumed 'default' (helm/kubectl -n may override at deploy time)",
            );
        }
        out.report(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::testutil::*;

    fn wl(f: impl FnOnce(&mut Workload)) -> Spec {
        let mut w = Workload {
            kind: "Deployment".into(),
            namespace: "shop".into(),
            pod_run_as_non_root: Some(true),
            containers: vec![Container {
                name: "app".into(),
                image: "ghcr.io/acme/app:1.2.3".into(),
                limits_cpu: Some("500m".into()),
                limits_memory: Some("256Mi".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        f(&mut w);
        Spec::K8sWorkload(w)
    }

    #[test]
    fn hardened_workload_passes_container_rules() {
        for rule in [
            "k8s-privileged-container",
            "k8s-host-access",
            "k8s-run-as-root",
            "k8s-resource-limits",
            "k8s-image-latest",
            "k8s-env-secret-literal",
        ] {
            assert!(
                run(rule, vec![resource("d", wl(|_| {}))]).is_empty(),
                "{rule}"
            );
        }
    }

    #[test]
    fn image_tags() {
        assert_eq!(image_tag("nginx"), None);
        assert_eq!(image_tag("nginx:latest"), Some("latest"));
        assert_eq!(image_tag("registry:5000/team/app"), None);
        assert_eq!(image_tag("registry:5000/team/app:2.0"), Some("2.0"));
        let v = run(
            "k8s-image-latest",
            vec![resource(
                "d",
                wl(|w| w.containers[0].image = "registry:5000/app".into()),
            )],
        );
        assert_eq!(causes(&v), ["image-untagged"]);
    }

    #[test]
    fn host_access_and_critical_paths() {
        let v = run(
            "k8s-host-access",
            vec![resource(
                "d",
                wl(|w| {
                    w.host_network = true;
                    w.host_path_volumes.push(HostPathVolume {
                        name: "sock".into(),
                        path: "/var/run/docker.sock".into(),
                    });
                }),
            )],
        );
        assert_eq!(causes(&v), ["host-network", "host-path-volume"]);
        assert_eq!(v[1].severity, Some(Severity::Critical));
    }

    #[test]
    fn run_as_root_container_overrides_pod() {
        let v = run(
            "k8s-run-as-root",
            vec![resource("d", wl(|w| w.containers[0].run_as_user = Some(0)))],
        );
        assert_eq!(causes(&v), ["run-as-uid-0"]);
        let v = run(
            "k8s-run-as-root",
            vec![resource("d", wl(|w| w.pod_run_as_non_root = None))],
        );
        assert_eq!(causes(&v), ["run-as-non-root-not-set"]);
    }

    #[test]
    fn env_secrets_are_redacted() {
        let v = run(
            "k8s-env-secret-literal",
            vec![resource(
                "d",
                wl(|w| {
                    w.containers[0].env = vec![
                        EnvVar {
                            name: "DB_PASSWORD".into(),
                            value: Some("hunter2hunter2".into()),
                        },
                        EnvVar {
                            name: "AWS_ACCESS_KEY_ID".into(),
                            value: Some("AKIAIOSFODNN7EXAMPLE".into()),
                        },
                        EnvVar {
                            name: "FEATURE_TOKEN_ENABLED".into(),
                            value: Some("true".into()),
                        },
                        EnvVar {
                            name: "API_TOKEN".into(),
                            value: None,
                        },
                    ]
                }),
            )],
        );
        assert_eq!(causes(&v), ["env-secret-literal", "env-aws-access-key"]);
        assert!(
            v.iter()
                .all(|v| v.evidence.iter().all(|e| !e.value.contains("hunter2")))
        );
    }

    #[test]
    fn network_policy_per_namespace() {
        let np = Spec::K8sNetworkPolicy(NetworkPolicy {
            namespace: "shop".into(),
            selects_all_pods: true,
        });
        let v = run(
            "k8s-network-policy-missing",
            vec![
                resource("d", wl(|_| {})),
                resource("e", wl(|w| w.namespace = "ops".into())),
                resource("np", np),
            ],
        );
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].resource_id, "Namespace/ops");
        assert_eq!(v[0].location_of.as_deref(), Some("e"));
    }
}
