//! The `clouduler stack` commands.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use cl_config::{ClusterConfig, StackBundle};
use cl_raft::client::Client;
use cl_raft::state::{base64_encode, DesiredState, Request, MAX_OBJECT_BYTES};
use cl_secret::{ClusterKey, Sealed};

use crate::node_channel::{internal_http_client, load_key};
use tracing::debug;

/// Pick a node to talk to. Any node will do for a write, since it forwards to
/// the leader, so prefer the one asked for and otherwise take the first manager.
pub use cl_raft::client::client_for;

pub async fn deploy(
    cfg: &ClusterConfig,
    file: &Path,
    name: Option<String>,
    via: Option<&str>,
) -> Result<()> {
    let bundle = StackBundle::load(file).with_context(|| format!("reading {}", file.display()))?;
    let name = name.unwrap_or_else(|| bundle.name.clone());
    let base = file.parent().unwrap_or(Path::new("."));
    let terraform = crate::terraform_cli::load_modules(base, &bundle.parsed)?;
    deploy_bundle(cfg, name, bundle, terraform, via).await
}

/// Shared by `stack deploy` and `stack source set`. Creates the stack or bumps
/// its revision (see `Request::DeployStack`).
async fn deploy_bundle(
    cfg: &ClusterConfig,
    name: String,
    bundle: StackBundle,
    terraform: Option<std::collections::BTreeMap<String, String>>,
    via: Option<&str>,
) -> Result<()> {
    debug!(
        name,
        services = bundle.parsed.services.len(),
        files = bundle.files.len(),
        "loaded bundle"
    );

    // Catch what the cluster would reject anyway, but locally.
    bundle
        .parsed
        .validate_named(&name, cfg)
        .context("validating stack")?;

    for (name, f) in &bundle.files {
        if f.content.len() > MAX_OBJECT_BYTES {
            bail!(
                "{name} is {} bytes, over the {MAX_OBJECT_BYTES} byte limit",
                f.content.len()
            );
        }
    }

    let client = client_for(cfg, via)?;
    debug!(name, "submitting DeployStack");
    let response = client
        .submit(Request::DeployStack {
            name: name.clone(),
            spec: bundle.spec.clone(),
            at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;

    if let Some(error) = response.error {
        bail!("cluster rejected the stack: {error}");
    }

    debug!(
        files = bundle.files.len(),
        "publishing bundled config and secret objects"
    );
    publish_objects(cfg, &client, &name, &bundle).await?;

    if let Some(modules) = terraform {
        let count = modules.len();
        let response = client
            .submit(Request::SetStackTerraform {
                stack: name.clone(),
                modules,
            })
            .await
            .map_err(|e| anyhow!("{e}"))?;
        if let Some(error) = response.error {
            bail!("cluster rejected the terraform modules: {error}");
        }
        println!("{count} terraform module(s) stored");
    }

    let stacks = client.state().await.map_err(|e| anyhow!("{e}"))?;
    let revision = stacks.stacks.get(&name).map(|s| s.revision).unwrap_or(0);
    println!(
        "deployed {name} revision {revision}, {} services, {} bundled files",
        bundle.parsed.services.len(),
        bundle.files.len()
    );
    Ok(())
}

/// Print a stack's raw source yaml as bundled at deploy time (`stack show` without `--files`).
pub async fn source_get(cfg: &ClusterConfig, name: &str, via: Option<&str>) -> Result<()> {
    let state = client_for(cfg, via)?
        .state()
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let stack = state
        .stacks
        .get(name)
        .ok_or_else(|| anyhow!("no stack named {name}"))?;
    print!("{}", stack.spec);
    Ok(())
}

/// Replace a stack's source from `file` or stdin. Unlike `stack deploy`, refuses
/// a name with no existing stack.
pub async fn source_set(
    cfg: &ClusterConfig,
    name: &str,
    file: Option<&Path>,
    via: Option<&str>,
) -> Result<()> {
    let state = client_for(cfg, via)?
        .state()
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if !state.stacks.contains_key(name) {
        bail!("no stack named {name}; use `clouduler stack deploy` to create one");
    }

    let (spec, base) = match file {
        Some(file) => (
            std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?,
            file.parent().unwrap_or(Path::new(".")).to_path_buf(),
        ),
        None => {
            use std::io::Read;
            let mut spec = String::new();
            std::io::stdin()
                .read_to_string(&mut spec)
                .context("reading stdin")?;
            (
                spec,
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            )
        }
    };

    let bundle =
        cl_config::StackBundle::from_spec(name, &spec, &base).context("parsing stack source")?;
    let terraform = crate::terraform_cli::load_modules(&base, &bundle.parsed)?;
    deploy_bundle(cfg, name.to_string(), bundle, terraform, via).await
}

/// Turn the stack's bundled files into cluster config and secret objects.
/// Secrets are sealed here because plaintext must never travel through the
/// raft log, which needs the cluster key.
async fn publish_objects(
    cfg: &ClusterConfig,
    client: &Client,
    stack: &str,
    bundle: &StackBundle,
) -> Result<()> {
    let mut configs = BTreeSet::new();
    let mut secrets = BTreeSet::new();

    let needs_key = bundle.files.values().any(|f| f.secret);
    let key = if needs_key {
        Some(
            ClusterKey::load(&cfg.secrets.key_file).with_context(|| {
                format!(
                    "this stack has secrets, so the cluster key at {} is needed. Deploy from a node that holds it, or use the web ui",
                    cfg.secrets.key_file.display()
                )
            })?,
        )
    } else {
        None
    };

    for (name, file) in &bundle.files {
        debug!(
            name,
            secret = file.secret,
            bytes = file.content.len(),
            "publishing object"
        );
        let request = if file.secret {
            let key = key
                .as_ref()
                .context("cluster key was not loaded for a secret file")?;
            let sealed = Sealed::seal(key, name, &file.content)
                .with_context(|| format!("sealing secret {name}"))?;
            secrets.insert(name.clone());
            Request::PutSecret {
                name: name.clone(),
                sealed: sealed.blob,
                key_fingerprint: key.fingerprint(),
                owner: Some(stack.to_string()),
            }
        } else {
            configs.insert(name.clone());
            Request::PutConfig {
                name: name.clone(),
                content: base64_encode(&file.content),
                owner: Some(stack.to_string()),
            }
        };

        let response = client.submit(request).await.map_err(|e| anyhow!("{e}"))?;
        if let Some(error) = response.error {
            bail!("cluster rejected {name}: {error}");
        }
    }

    let requirements = bundle.parsed.requirements();

    // Recorded last, so a failure halfway leaves objects the stack does not yet
    // claim rather than claims with nothing behind them.
    debug!(
        configs = configs.len(),
        secrets = secrets.len(),
        "submitting SetStackObjects"
    );
    let response = client
        .submit(Request::SetStackObjects {
            name: stack.to_string(),
            configs,
            secrets,
            used_configs: requirements.configs,
            used_secrets: requirements.secrets,
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("cluster rejected the object list: {error}");
    }
    Ok(())
}

pub async fn list(cfg: &ClusterConfig, via: Option<&str>) -> Result<()> {
    let state = client_for(cfg, via)?
        .state()
        .await
        .map_err(|e| anyhow!("{e}"))?;

    if state.stacks.is_empty() {
        println!("no stacks deployed");
        return Ok(());
    }

    for (name, stack) in &state.stacks {
        let running = state
            .assignments
            .keys()
            .filter(|id| &id.stack == name)
            .count();
        println!(
            "{name}\trevision={}\tconfigs={}\tsecrets={}\tinstances={running}",
            stack.revision,
            stack.configs.len(),
            stack.secrets.len()
        );
    }
    Ok(())
}

pub async fn show(cfg: &ClusterConfig, name: &str, files: bool, via: Option<&str>) -> Result<()> {
    let state = client_for(cfg, via)?
        .state()
        .await
        .map_err(|e| anyhow!("{e}"))?;
    let stack = state
        .stacks
        .get(name)
        .ok_or_else(|| anyhow!("no stack named {name}"))?;

    if files {
        for name in &stack.configs {
            println!("{name}\tconfig");
        }
        // Secret values never leave the node, so only the name shows.
        for name in &stack.secrets {
            println!("{name}\tsecret");
        }
        return Ok(());
    }

    print!("{}", stack.spec);
    Ok(())
}

pub async fn remove(cfg: &ClusterConfig, name: &str, via: Option<&str>) -> Result<()> {
    debug!(name, "submitting RemoveStack");
    let response = client_for(cfg, via)?
        .submit(Request::RemoveStack {
            name: name.to_string(),
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;

    if let Some(error) = response.error {
        bail!("cluster rejected the removal: {error}");
    }
    println!("removed {name}");
    Ok(())
}

/// Ask raft to skip the verify step of `instance`'s move. The driving node picks it up.
pub async fn skip_migration_verify(
    cfg: &ClusterConfig,
    instance: &str,
    via: Option<&str>,
) -> Result<()> {
    let instance: cl_raft::InstanceId = instance.parse().map_err(|e: String| anyhow!(e))?;
    debug!(%instance, "submitting SkipMigrationVerify");
    let response = client_for(cfg, via)?
        .submit(Request::SkipMigrationVerify {
            instance: instance.clone(),
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("cluster rejected the skip: {error}");
    }
    println!("verification of {instance}'s move will be skipped; the target copy is unchecked");
    Ok(())
}

/// Ask raft to cancel `instance`'s move. Refused from the switch on.
pub async fn cancel_migration(
    cfg: &ClusterConfig,
    instance: &str,
    via: Option<&str>,
) -> Result<()> {
    let instance: cl_raft::InstanceId = instance.parse().map_err(|e: String| anyhow!(e))?;
    debug!(%instance, "submitting CancelMigration");
    let response = client_for(cfg, via)?
        .submit(Request::CancelMigration {
            instance: instance.clone(),
        })
        .await
        .map_err(|e| anyhow!("{e}"))?;
    if let Some(error) = response.error {
        bail!("cluster rejected the cancel: {error}");
    }
    println!("move of {instance} cancelled; it stays on its source node");
    Ok(())
}

pub async fn stop(cfg: &ClusterConfig, name: &str, via: Option<&str>) -> Result<()> {
    set_all_desired(cfg, name, via, DesiredState::Stopped).await
}

pub async fn start(cfg: &ClusterConfig, name: &str, via: Option<&str>) -> Result<()> {
    set_all_desired(cfg, name, via, DesiredState::Running).await
}

async fn set_all_desired(
    cfg: &ClusterConfig,
    name: &str,
    via: Option<&str>,
    desired: DesiredState,
) -> Result<()> {
    let client = client_for(cfg, via)?;
    let state = client.state().await.map_err(|e| anyhow!("{e}"))?;
    let instances = crate::logs::resolve_target(&state, name)?;

    for assignment in &instances {
        debug!(instance = %assignment.instance, ?desired, "submitting SetDesiredState");
        let response = client
            .submit(Request::SetDesiredState {
                instance: assignment.instance.clone(),
                desired,
            })
            .await
            .map_err(|e| anyhow!("{e}"))?;
        if let Some(error) = response.error {
            bail!(
                "could not set {} to {desired:?}: {error}",
                assignment.instance
            );
        }
    }

    let verb = match desired {
        DesiredState::Running => "started",
        DesiredState::Stopped => "stopped",
    };
    println!("{verb} {} instance(s) of {name}", instances.len());
    Ok(())
}

/// Path of the node-local endpoint that stops and removes an instance's
/// container; the reconcile loop then rebuilds it.
fn remove_container_path(instance: &impl std::fmt::Display) -> String {
    format!("/api/instances/internal/{instance}/remove-container")
}

/// Restarts every running instance in place: the owning node removes the container
/// and reconcile rebuilds it. Placement, volume primaries and image pins are
/// untouched (an `Unassign` would drop all three); stopped stacks are skipped.
pub async fn restart(cfg: &ClusterConfig, name: &str, via: Option<&str>) -> Result<()> {
    let client = client_for(cfg, via)?;
    let state = client.state().await.map_err(|e| anyhow!("{e}"))?;
    let instances = crate::logs::resolve_target(&state, name)?;
    let key = load_key(cfg, "the nodes")?;
    let http = internal_http_client(None)?;

    let mut failed = Vec::new();
    let mut restarted = 0;
    for assignment in &instances {
        if assignment.desired != DesiredState::Running {
            continue;
        }
        debug!(instance = %assignment.instance, node = %assignment.node, "removing container for rebuild");
        let result: Result<()> = async {
            let base = cl_update::peers::base_url(cfg, &assignment.node).ok_or_else(|| {
                anyhow!(
                    "node {} has no address on the internal network",
                    assignment.node
                )
            })?;
            let path = remove_container_path(&assignment.instance);
            let resp = cl_update::internal_client::authenticate(
                http.post(format!("{base}{path}")),
                &key,
                "POST",
                &path,
                b"",
            )
            .send()
            .await
            .with_context(|| format!("asking {}", assignment.node))?;
            if !resp.status().is_success() {
                bail!("{} answered {}", assignment.node, resp.status());
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => restarted += 1,
            Err(e) => {
                eprintln!("{}: {e:#}", assignment.instance);
                failed.push(assignment.instance.to_string());
            }
        }
    }

    if !failed.is_empty() {
        bail!("failed to restart: {}", failed.join(", "));
    }
    println!("restarted {restarted} instance(s) of {name}");
    Ok(())
}

#[cfg(test)]
mod restart_tests {
    use super::remove_container_path;

    #[test]
    fn restart_removes_the_container_on_the_owning_node_instead_of_unassigning() {
        assert_eq!(
            remove_container_path(&"web.app.0"),
            "/api/instances/internal/web.app.0/remove-container"
        );
    }
}
