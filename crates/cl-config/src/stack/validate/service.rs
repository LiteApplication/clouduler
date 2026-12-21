use crate::cluster::ClusterConfig;
use crate::error::{ConfigError, Result};
use crate::names::is_dns_label;
use crate::stack::port::Protocol;
use crate::stack::StackFile;
use std::collections::BTreeMap;

impl StackFile {
    pub(super) fn validate_container_router(
        &self,
        stack: &str,
        cluster: &ClusterConfig,
    ) -> Result<()> {
        for (name, svc) in &self.services {
            if let Some(net) = cluster.container_router_of(stack, name) {
                if svc.networks.iter().any(|n| n == net) {
                    return Err(ConfigError::invalid(
                        format!("services.{name}.networks"),
                        format!(
                            "{name} is the router of container network {net} and is attached to it automatically, remove it from networks"
                        ),
                    ));
                }
                let deploy = svc.deploy.as_ref();
                let global = deploy.and_then(|d| d.mode) == Some(crate::stack::DeployMode::Global);
                if global || deploy.and_then(|d| d.replicas).unwrap_or(1) > 1 {
                    return Err(ConfigError::invalid(
                        format!("services.{name}.deploy"),
                        format!(
                            "{name} is the router of container network {net} and must run exactly one replica (no global mode, replicas at most 1)"
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_service_names(&self) -> Result<()> {
        for name in self.services.keys() {
            if !is_dns_label(name) {
                return Err(ConfigError::invalid(
                    format!("services.{name}"),
                    "service name must be a valid DNS label (lowercase letters, digits, hyphens, not starting or ending with a hyphen) since it becomes an overlay hostname",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn validate_depends_on(&self) -> Result<()> {
        for (name, svc) in &self.services {
            for dep in &svc.depends_on {
                if !self.services.contains_key(dep) {
                    return Err(ConfigError::invalid(
                        format!("services.{name}.depends_on"),
                        format!("no service named {dep} in this stack"),
                    ));
                }
                if dep == name {
                    return Err(ConfigError::invalid(
                        format!("services.{name}.depends_on"),
                        "a service cannot depend on itself",
                    ));
                }
            }
        }
        // A cycle would leave every service in it waiting for the others forever.
        // Depth first, tracking the path so the message can name the loop.
        fn visit<'a>(
            file: &'a StackFile,
            name: &'a str,
            path: &mut Vec<&'a str>,
            done: &mut std::collections::BTreeSet<&'a str>,
        ) -> Option<String> {
            if let Some(at) = path.iter().position(|n| *n == name) {
                let mut cycle: Vec<&str> = path[at..].to_vec();
                cycle.push(name);
                return Some(cycle.join(" -> "));
            }
            if done.contains(name) {
                return None;
            }
            path.push(name);
            for dep in &file.services[name].depends_on {
                if let Some(found) = visit(file, dep, path, done) {
                    return Some(found);
                }
            }
            path.pop();
            done.insert(name);
            None
        }
        let mut done = std::collections::BTreeSet::new();
        for name in self.services.keys() {
            if let Some(cycle) = visit(self, name, &mut Vec::new(), &mut done) {
                return Err(ConfigError::invalid(
                    format!("services.{name}.depends_on"),
                    format!("dependency cycle: {cycle}"),
                ));
            }
        }
        Ok(())
    }

    /// `x-clouduler.schedule`: the expression and zone parse, an `action` exists, and a job
    /// is one container that is not kept up between runs.
    pub(super) fn validate_schedules(&self) -> Result<()> {
        for (name, svc) in &self.services {
            let Some(schedule) = svc.schedule() else {
                continue;
            };
            let at = format!("services.{name}.x-clouduler.schedule");
            schedule
                .check()
                .map_err(|e| ConfigError::invalid(at.clone(), e))?;
            let ext = svc.x_clouduler.as_ref();
            if let Some(action) = &schedule.action {
                let found = ext.and_then(|e| e.actions.get(action));
                match found {
                    None => {
                        return Err(ConfigError::invalid(
                            format!("{at}.action"),
                            format!("{name} has no action named {action:?}"),
                        ))
                    }
                    Some(a) if a.standalone => {
                        return Err(ConfigError::invalid(
                            format!("{at}.action"),
                            "a standalone action cannot be scheduled",
                        ))
                    }
                    Some(_) => {}
                }
                if schedule.timeout.is_some() {
                    return Err(ConfigError::invalid(
                        format!("{at}.timeout"),
                        "an action has its own timeout; set it on the action",
                    ));
                }
                continue;
            }
            let deploy = svc.deploy.as_ref();
            let global = deploy.and_then(|d| d.mode) == Some(crate::stack::DeployMode::Global);
            if global || deploy.and_then(|d| d.replicas).unwrap_or(1) > 1 {
                return Err(ConfigError::invalid(
                    format!("services.{name}.deploy"),
                    "a scheduled job runs one container (no global mode, replicas at most 1)",
                ));
            }
            if !matches!(svc.restart, None | Some(crate::stack::RestartPolicy::No)) {
                return Err(ConfigError::invalid(
                    format!("services.{name}.restart"),
                    "a scheduled job runs once per tick and is not restarted: remove restart or use \"no\"",
                ));
            }
            if !svc.ports.is_empty()
                || ext.is_some_and(|e| !e.proxy.is_empty() || !e.expose.is_empty())
            {
                return Err(ConfigError::invalid(
                    format!("services.{name}"),
                    "a scheduled job is not reachable: remove ports, proxy and expose",
                ));
            }
        }
        Ok(())
    }

    /// `env_file` is parsed but never injected, so a service relying on it would
    /// start without its variables. The web UI rewrites it into `environment`
    /// and secrets before the spec is sent.
    pub(super) fn validate_env_file(&self) -> Result<()> {
        for (name, svc) in &self.services {
            if !svc.env_file.is_empty() {
                return Err(ConfigError::invalid(
                    format!("services.{name}.env_file"),
                    "env_file is not supported in a stack file; move its entries into environment, or paste it in the web UI's stack editor to import it",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn validate_service_networks_declared(&self) -> Result<()> {
        for (name, svc) in &self.services {
            for net in &svc.networks {
                if !self.networks.contains_key(net) {
                    return Err(ConfigError::invalid(
                        format!("services.{name}.networks"),
                        format!("network {net} is not declared in this stack's top-level networks"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// A published port is bound on every node and CLDR-IN then lets containers reach it, so one
    /// equal to the daemon's own listeners would expose them (or shadow them) to every container.
    pub(super) fn validate_expose_ports_free(
        &self,
        cluster: &crate::cluster::ClusterConfig,
    ) -> Result<()> {
        let mut reserved: BTreeMap<u16, String> = BTreeMap::new();
        reserved.insert(
            cluster.web.port,
            "the web/API listener (web.port)".to_string(),
        );
        reserved.insert(
            cluster.web.backend_port,
            "the proxy's loopback API listener (web.backend_port)".to_string(),
        );
        reserved.insert(
            cluster.proxy.http_port,
            "the proxy's http listener (proxy.http_port)".to_string(),
        );
        reserved.insert(
            cluster.proxy.https_port,
            "the proxy's https listener (proxy.https_port)".to_string(),
        );
        for (node, n) in &cluster.nodes {
            reserved.insert(
                n.rpc_port,
                format!("node {node}'s raft/rpc listener (rpc_port)"),
            );
            reserved.insert(
                n.rpc_port.wrapping_add(1),
                format!("node {node}'s drive sync listener (rpc_port + 1)"),
            );
            reserved.insert(
                n.rpc_port.wrapping_add(2),
                format!("node {node}'s container relay listener (rpc_port + 2)"),
            );
        }
        for (name, svc) in &self.services {
            let Some(ext) = &svc.x_clouduler else {
                continue;
            };
            for (idx, expose) in ext.expose.iter().enumerate() {
                if expose.protocol != Protocol::Tcp {
                    continue;
                }
                if let Some(what) = reserved.get(&expose.published) {
                    return Err(ConfigError::invalid(
                        format!("services.{name}.x-clouduler.expose[{idx}]"),
                        format!(
                            "published port {} is used by {what} on the nodes: pick another",
                            expose.published
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn validate_no_duplicate_ports(&self) -> Result<()> {
        // The bool is true for an expose entry bound on only the nodes running its container
        // (`all_nodes: false`); two of those may share a port, as each node binds just its own.
        let mut seen: BTreeMap<(Protocol, u16), (String, bool)> = BTreeMap::new();

        for (name, svc) in &self.services {
            for (idx, port) in svc.ports.iter().enumerate() {
                let Some(published) = port.published else {
                    continue;
                };
                for p in published.start..=published.end {
                    let at = format!("services.{name}.ports[{idx}]");
                    if let Some(existing) = seen.insert((port.protocol, p), (at.clone(), false)) {
                        let (existing, _) = existing;
                        return Err(ConfigError::invalid(
                            at,
                            format!(
                                "port {p}/{} is already published by {existing}",
                                port.protocol
                            ),
                        ));
                    }
                }
            }
            if let Some(ext) = &svc.x_clouduler {
                for (idx, expose) in ext.expose.iter().enumerate() {
                    let at = format!("services.{name}.x-clouduler.expose[{idx}]");
                    let local_only = !expose.all_nodes;
                    if let Some((existing, existing_local)) = seen.insert(
                        (expose.protocol, expose.published),
                        (at.clone(), local_only),
                    ) {
                        if !(local_only && existing_local) {
                            return Err(ConfigError::invalid(
                                at,
                                format!(
                                    "port {}/{} is already published by {existing}",
                                    expose.published, expose.protocol
                                ),
                            ));
                        }
                    }
                    // Rejected rather than ignored: silently dropping it would leave someone
                    // believing the backend sees real client addresses.
                    if expose.proxy_protocol && expose.protocol == Protocol::Udp {
                        return Err(ConfigError::invalid(
                            at,
                            "proxy_protocol only applies to tcp: the header is written once at the \
                             head of a stream, and udp has no stream to put it at the head of",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}
