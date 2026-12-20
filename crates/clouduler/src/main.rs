use anyhow::Result;
use cl_cli::cli::{
    BackupCommand, Cli, Command, CompletionsCommand, ConfigCommand, DriveCommand, GitBackupCommand,
    NodeCommand, RegistryCommand, SecretCommand, SourceCommand, StackCommand,
    StackMigrationCommand, TerraformCommand, VolumeCommand,
};
use cl_config::ClusterConfig;
use cl_init::detect;
use clap::{CommandFactory, FromArgMatches};
use clap_complete::CompleteEnv;
use tracing_subscriber::EnvFilter;

// mimalloc purges freed heap back to the OS promptly, unlike glibc malloc, which holds it in per-thread arenas.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn install_crypto_provider() {
    // Err means someone already installed one, which is just as good.
    let _ = rustls::crypto::ring::default_provider().install_default();
}

#[tokio::main]
async fn main() -> Result<()> {
    // First, so every reported version is this binary's.
    cl_config::set_version(env!("CARGO_PKG_VERSION"));

    // Must run first: answers a shell completion request (`COMPLETE` set) and exits.
    CompleteEnv::with_factory(Cli::command).complete();

    let cli = Cli::from_arg_matches(&Cli::command().version(cl_config::version()).get_matches())
        .unwrap_or_else(|e| e.exit());
    init_tracing(&cli.log, cli.verbose)?;
    install_crypto_provider();

    // Init and completions run without a config or cluster.
    match cli.command {
        Command::Init(args) => return cl_init::run(*args, cli.config).await,
        Command::Completions {
            command: CompletionsCommand::Print { shell },
        } => return cl_cli::completions::print(shell),
        Command::Completions {
            command: CompletionsCommand::Install { shell },
        } => return cl_cli::completions::install(shell),
        Command::Daemon { node } => {
            let node = match node {
                Some(n) => n,
                None => hostname()?,
            };
            let cfg = ClusterConfig::load(&cli.config)?;
            return match cl_daemon::daemon::run(cfg, node, cli.data_dir, cli.config).await {
                Err(e) if e.is::<cl_daemon::daemon::Removed>() => {
                    eprintln!("Error: {e}");
                    std::process::exit(i32::from(cl_daemon::daemon::REMOVED_EXIT_CODE));
                }
                result => result,
            };
        }
        _ => {}
    }

    let cfg = ClusterConfig::load(&cli.config)?;

    match cli.command {
        Command::Init(_) | Command::Completions { .. } | Command::Daemon { .. } => {
            unreachable!()
        }
        Command::Check => {
            cl_cli::report::summary(&cfg);
            Ok(())
        }
        Command::Config { command } => match command {
            ConfigCommand::Reload { via } => cl_cli::config::reload(&cfg, via.as_deref()).await,
        },
        Command::Node { command } => match command {
            NodeCommand::List => {
                cl_cli::report::nodes(&cfg);
                Ok(())
            }
            NodeCommand::Add {
                name,
                role,
                rpc_addr,
                drive,
                label,
                via,
            } => {
                let role = match role {
                    cl_cli::cli::RoleArg::Manager => cl_raft::state::Role::Manager,
                    cl_cli::cli::RoleArg::Worker => cl_raft::state::Role::Worker,
                };
                cl_cli::node::add(&cfg, name, role, rpc_addr, &drive, &label, via.as_deref()).await
            }
            NodeCommand::Remove { name, via } => {
                cl_cli::node::remove(&cfg, &name, via.as_deref()).await
            }
            NodeCommand::SetAvailability {
                name,
                availability,
                via,
            } => cl_cli::node::set_availability(&cfg, &name, availability, via.as_deref()).await,
        },
        Command::Stack { command } => match command {
            StackCommand::Deploy { file, name, via } => {
                cl_cli::stack::deploy(&cfg, &file, name, via.as_deref()).await
            }
            StackCommand::List { via } => cl_cli::stack::list(&cfg, via.as_deref()).await,
            StackCommand::Show { name, files, via } => {
                cl_cli::stack::show(&cfg, &name, files, via.as_deref()).await
            }
            StackCommand::Remove { name, via } => {
                cl_cli::stack::remove(&cfg, &name, via.as_deref()).await
            }
            StackCommand::Stop { name, via } => {
                cl_cli::stack::stop(&cfg, &name, via.as_deref()).await
            }
            StackCommand::Start { name, via } => {
                cl_cli::stack::start(&cfg, &name, via.as_deref()).await
            }
            StackCommand::Migration { command } => match command {
                StackMigrationCommand::SkipVerify { instance, via } => {
                    cl_cli::stack::skip_migration_verify(&cfg, &instance, via.as_deref()).await
                }
                StackMigrationCommand::Cancel { instance, via } => {
                    cl_cli::stack::cancel_migration(&cfg, &instance, via.as_deref()).await
                }
            },
            StackCommand::Restart { name, via } => {
                cl_cli::stack::restart(&cfg, &name, via.as_deref()).await
            }
            StackCommand::Logs {
                name,
                follow,
                tail,
                via,
            } => {
                cl_cli::logs::merged(
                    &cfg,
                    &name,
                    cl_cli::logs::LogsArgs { follow, tail },
                    via.as_deref(),
                )
                .await
            }
            StackCommand::Unhealthy {
                node,
                uptime,
                placement,
                logs,
                all,
                via,
            } => {
                let flags = if all {
                    cl_cli::health::ShowFlags {
                        node: true,
                        uptime: true,
                        placement: true,
                        logs: Some(logs.unwrap_or(10)),
                    }
                } else {
                    cl_cli::health::ShowFlags {
                        node,
                        uptime,
                        placement,
                        logs,
                    }
                };
                cl_cli::health::run(&cfg, via.as_deref(), flags).await
            }
            StackCommand::Source { name, action, via } => {
                match action.unwrap_or(SourceCommand::Get) {
                    SourceCommand::Get => {
                        cl_cli::stack::source_get(&cfg, &name, via.as_deref()).await
                    }
                    SourceCommand::Set { file } => {
                        cl_cli::stack::source_set(&cfg, &name, file.as_deref(), via.as_deref())
                            .await
                    }
                }
            }
        },
        Command::Secret { command } => match command {
            SecretCommand::Set {
                name,
                value,
                file,
                no_trim,
                via,
            } => {
                cl_cli::secret::set(&cfg, &name, value, file.as_deref(), no_trim, via.as_deref())
                    .await
            }
            SecretCommand::Rotate {
                name,
                value,
                file,
                generate,
                charset,
                no_trim,
                restart,
                via,
            } => {
                cl_cli::secret::rotate(
                    &cfg,
                    &name,
                    cl_cli::secret::NewValue::from_args(value, file, generate, &charset)?,
                    no_trim,
                    restart,
                    via.as_deref(),
                )
                .await
            }
            SecretCommand::Delete { name, via } => {
                cl_cli::secret::delete(&cfg, &name, via.as_deref()).await
            }
            SecretCommand::List { via } => cl_cli::secret::list(&cfg, via.as_deref()).await,
        },
        Command::Registry { command } => match command {
            RegistryCommand::Login {
                server,
                username,
                password,
                password_stdin,
                via,
            } => {
                cl_cli::registry::login(
                    &cfg,
                    &server,
                    &username,
                    password,
                    password_stdin,
                    via.as_deref(),
                )
                .await
            }
            RegistryCommand::List { via } => cl_cli::registry::list(&cfg, via.as_deref()).await,
            RegistryCommand::Test { server, via } => {
                cl_cli::registry::test(&cfg, &server, via.as_deref()).await
            }
            RegistryCommand::Remove { server, via } => {
                cl_cli::registry::remove(&cfg, &server, via.as_deref()).await
            }
        },
        Command::Volume { command } => match command {
            VolumeCommand::Freeze { volume, force, via } => {
                cl_daemon::volume_freeze::freeze(&cfg, &hostname()?, &volume, force, via.as_deref())
                    .await
            }
            VolumeCommand::Unfreeze {
                volume,
                no_start,
                via,
            } => {
                cl_daemon::volume_freeze::unfreeze(
                    &cfg,
                    &hostname()?,
                    &volume,
                    !no_start,
                    via.as_deref(),
                )
                .await
            }
        },
        Command::Drive { command } => match command {
            DriveCommand::List => {
                cl_cli::report::drives(&cfg);
                Ok(())
            }
            DriveCommand::Recover {
                drive,
                node,
                force,
                via,
            } => cl_cli::drive_cli::recover(&cfg, &drive, &node, force, via.as_deref()).await,
        },
        Command::FolderImport(args) => {
            let node = match &args.node {
                Some(n) => n.clone(),
                None => detect::hostname()?,
            };
            cl_cli::folder_import::run(&cfg, &node, *args).await
        }
        Command::Emergency { stacks, node, yes } => {
            let node = match &node {
                Some(n) => n.clone(),
                None => detect::hostname()?,
            };
            cl_cli::node::emergency(&cfg, &node, &stacks, cli.data_dir, yes).await
        }
        Command::Restore {
            source,
            age_identity_file,
            age_identity_stdin,
            branch,
            node,
            yes,
        } => {
            cl_cli::restore::run(
                &cfg,
                cl_cli::restore::RestoreArgs {
                    name: node.as_deref().unwrap_or(&hostname()?),
                    source: &source,
                    age_identity_file: age_identity_file.as_deref(),
                    age_identity_stdin,
                    branch: &branch,
                    data_dir_override: cli.data_dir,
                    yes,
                },
            )
            .await
        }
        Command::Rebalance { via, yes } => cl_cli::rebalance::run(&cfg, via.as_deref(), yes).await,
        Command::Status { via } => cl_cli::status::run(&cfg, via.as_deref()).await,
        Command::Logs {
            target,
            follow,
            tail,
            via,
        } => {
            cl_cli::logs::run(
                &cfg,
                &target,
                cl_cli::logs::LogsArgs { follow, tail },
                via.as_deref(),
            )
            .await
        }
        Command::Exec {
            target,
            user,
            via,
            cmd,
        } => cl_cli::exec::run(&cfg, &target, cmd, user, via.as_deref()).await,
        Command::Capture {
            target,
            network,
            write,
            via,
            filter,
        } => cl_cli::capture::run(&cfg, &target, network, write, filter, via.as_deref()).await,
        Command::Backup { command } => match *command {
            BackupCommand::Destination { command } => {
                cl_cli::backup_cli::destination(&cfg, command).await
            }
            BackupCommand::Target { command } => cl_cli::backup_cli::target(&cfg, command).await,
            BackupCommand::Run { id, via } => {
                cl_cli::backup_cli::run(&cfg, &id, via.as_deref()).await
            }
            BackupCommand::History { target, via } => {
                cl_cli::backup_cli::history(&cfg, target.as_deref(), via.as_deref()).await
            }
            BackupCommand::List { via } => cl_cli::backup_cli::overview(&cfg, via.as_deref()).await,
            BackupCommand::Snapshots {
                destination,
                drive,
                via,
            } => {
                cl_cli::backup_cli::snapshots(
                    &cfg,
                    &hostname()?,
                    &destination,
                    drive.as_deref(),
                    via.as_deref(),
                )
                .await
            }
            BackupCommand::Ls {
                destination,
                drive,
                path,
                snapshot,
                via,
            } => {
                cl_cli::backup_cli::ls(
                    &cfg,
                    &hostname()?,
                    &cl_cli::backup_cli::SnapshotLocation {
                        destination: &destination,
                        drive: &drive,
                        snapshot: snapshot.as_deref(),
                        path: &path,
                        via: via.as_deref(),
                    },
                )
                .await
            }
            BackupCommand::Cat {
                destination,
                drive,
                path,
                snapshot,
                max_bytes,
                via,
            } => {
                cl_cli::backup_cli::cat(
                    &cfg,
                    &hostname()?,
                    &cl_cli::backup_cli::SnapshotLocation {
                        destination: &destination,
                        drive: &drive,
                        snapshot: snapshot.as_deref(),
                        path: &path,
                        via: via.as_deref(),
                    },
                    max_bytes,
                )
                .await
            }
            BackupCommand::RestoreDrive {
                drive,
                destination,
                snapshot,
                paths,
                yes,
                via,
            } => {
                cl_cli::backup_cli::restore_drive(
                    &cfg,
                    &hostname()?,
                    &drive,
                    &destination,
                    &cl_cli::backup_cli::RestoreOpts {
                        snapshot: snapshot.as_deref(),
                        paths: &paths,
                        yes,
                        via: via.as_deref(),
                    },
                )
                .await
            }
            BackupCommand::RestoreVolume {
                volume,
                destination,
                snapshot,
                paths,
                yes,
                via,
            } => {
                cl_cli::backup_cli::restore_volume(
                    &cfg,
                    &hostname()?,
                    &volume,
                    &destination,
                    &cl_cli::backup_cli::RestoreOpts {
                        snapshot: snapshot.as_deref(),
                        paths: &paths,
                        yes,
                        via: via.as_deref(),
                    },
                )
                .await
            }
            BackupCommand::RestoreService {
                stack,
                service,
                destination,
                snapshot,
                yes,
                via,
            } => {
                cl_cli::backup_cli::restore_service(
                    &cfg,
                    &hostname()?,
                    &cl_cli::backup_cli::ServiceRestore {
                        stack: &stack,
                        service: &service,
                        destination: destination.as_deref(),
                        snapshot: snapshot.as_deref(),
                        yes,
                        via: via.as_deref(),
                    },
                )
                .await
            }
        },
        Command::Prioritize { stack, reset, via } => {
            cl_cli::prioritize::run(&cfg, stack.as_deref(), reset, via.as_deref()).await
        }
        Command::Terraform { command } => match command {
            TerraformCommand::Plan {
                stack,
                service,
                via,
            } => {
                cl_cli::terraform_cli::run(&cfg, false, &stack, service.as_deref(), via.as_deref())
                    .await
            }
            TerraformCommand::Apply {
                stack,
                service,
                via,
            } => {
                cl_cli::terraform_cli::run(&cfg, true, &stack, service.as_deref(), via.as_deref())
                    .await
            }
            TerraformCommand::Status {
                stack,
                service,
                via,
            } => {
                cl_cli::terraform_cli::status(&cfg, &stack, service.as_deref(), via.as_deref())
                    .await
            }
        },
        Command::ClearErrors { via } => cl_cli::clear_errors::run(&cfg, via.as_deref()).await,
        Command::GitBackup { command } => match command {
            GitBackupCommand::Pull { via } => {
                cl_cli::git_backup_cli::pull(&cfg, via.as_deref()).await
            }
            GitBackupCommand::Reconcile { via } => {
                cl_cli::git_backup_cli::reconcile(&cfg, via.as_deref()).await
            }
            GitBackupCommand::Commits { via } => {
                cl_cli::git_backup_cli::commits(&cfg, via.as_deref()).await
            }
            GitBackupCommand::Rollback { commit, via, yes } => {
                cl_cli::git_backup_cli::rollback(&cfg, via.as_deref(), &commit, yes).await
            }
            GitBackupCommand::Reset {
                commit,
                release_tag,
                keep_current_release,
                via,
                yes,
            } => {
                cl_cli::git_backup_cli::reset(
                    &cfg,
                    via.as_deref(),
                    &commit,
                    release_tag.as_deref(),
                    keep_current_release,
                    yes,
                )
                .await
            }
        },
        Command::Update { instances, via } => {
            cl_cli::update_cli::apply(&cfg, instances, via.as_deref()).await
        }
        Command::SelfUpdate {
            tag,
            force,
            downgrade,
            ui_only,
            no_wait,
            via,
        } => {
            cl_cli::self_update_cli::run(
                &cfg,
                via.as_deref(),
                cl_cli::self_update_cli::Options {
                    tag,
                    force,
                    downgrade,
                    ui_only,
                    no_wait,
                },
            )
            .await
        }
    }
}

fn init_tracing(log: &str, verbose: bool) -> Result<()> {
    let filter = if verbose {
        format!("debug,{log}")
    } else {
        log.to_string()
    };
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let fmt = tracing_subscriber::fmt::layer().with_target(false);
    // journald already stamps every line and does not render colour codes.
    // Boxed so both variants have one type.
    let fmt: Box<dyn tracing_subscriber::Layer<_> + Send + Sync> =
        if std::env::var_os("JOURNAL_STREAM").is_some() {
            Box::new(fmt.with_ansi(false).without_time())
        } else {
            Box::new(fmt)
        };
    // The ring sits behind the same filter, so the ui shows what the journal
    // shows.
    tracing_subscriber::registry()
        .with(EnvFilter::new(filter))
        .with(fmt)
        .with(cl_api::node_logs::LogRingLayer)
        .try_init()?;
    Ok(())
}

fn hostname() -> Result<String> {
    detect::hostname()
}
