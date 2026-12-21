use super::*;

#[test]
fn invalid_service_name_rejected() {
    let raw = "services:\n  Bad_Name:\n    image: x\n";
    let err = StackFile::parse(raw).unwrap_err();
    assert!(err.to_string().contains("services.Bad_Name"));
    assert!(err.to_string().contains("DNS label"));
}

#[test]
fn depends_on_target_must_exist() {
    let raw = "services:\n  a:\n    image: x\n    depends_on: [b]\n";
    let err = StackFile::parse(raw).unwrap_err();
    assert!(err.to_string().contains("services.a.depends_on"));
    assert!(err.to_string().contains("no service named b"));
}

#[test]
fn env_file_is_rejected_in_a_stack_file() {
    let raw = "services:\n  a:\n    image: x\n    env_file: .env\n";
    let err = StackFile::parse(raw).unwrap_err();
    assert!(err.to_string().contains("services.a.env_file"));
    assert!(err.to_string().contains("import it"));

    let raw = "services:\n  a:\n    image: x\n    env_file: [.env, .env.local]\n";
    assert!(StackFile::parse(raw).is_err());
}

#[test]
fn depends_on_self_rejected() {
    let raw = "services:\n  a:\n    image: x\n    depends_on: [a]\n";
    let err = StackFile::parse(raw).unwrap_err();
    assert!(err.to_string().contains("services.a.depends_on"));
    assert!(err.to_string().contains("cannot depend on itself"));
}

#[test]
fn depends_on_cycle_rejected() {
    let raw = "services:\n  a:\n    image: x\n    depends_on: [b]\n  b:\n    image: x\n    depends_on: [c]\n  c:\n    image: x\n    depends_on: [a]\n";
    let err = StackFile::parse(raw).unwrap_err();
    assert!(err
        .to_string()
        .contains("dependency cycle: a -> b -> c -> a"));
}

#[test]
fn depends_on_diamond_is_not_a_cycle() {
    let raw = "services:\n  a:\n    image: x\n    depends_on: [b, c]\n  b:\n    image: x\n    depends_on: [d]\n  c:\n    image: x\n    depends_on: [d]\n  d:\n    image: x\n";
    StackFile::parse(raw).unwrap();
}

#[test]
fn service_network_must_be_declared_in_stack() {
    let raw = "services:\n  a:\n    image: x\n    networks: [wan]\n";
    let err = StackFile::parse(raw).unwrap_err();
    assert!(err.to_string().contains("services.a.networks"));
    assert!(err.to_string().contains("not declared"));
}

#[test]
fn duplicate_published_ports_rejected() {
    let raw = r#"
services:
  a:
    image: x
    ports: ["8080:80"]
  b:
    image: x
    ports: ["8080:81"]
"#;
    let err = StackFile::parse(raw).unwrap_err();
    assert!(err.to_string().contains("already published by"));
}

#[test]
fn expose_ports_may_be_shared_only_when_all_nodes_is_false() {
    let spec = |a: &str, b: &str| {
        format!(
            "services:\n  a:\n    image: x\n    x-clouduler:\n      expose:\n        - {{ port: 22, published: 2222, network: lan{a} }}\n  b:\n    image: x\n    x-clouduler:\n      expose:\n        - {{ port: 22, published: 2222, network: lan{b} }}\n"
        )
    };
    let local = ", all_nodes: false";
    let cluster = ClusterConfig::parse(include_str!("../../../../../../examples/cluster.yaml"))
        .expect("reference cluster is valid");
    StackFile::parse(&spec(local, local))
        .unwrap()
        .validate(&cluster)
        .unwrap();
    for (a, b) in [("", ""), (local, ""), ("", local)] {
        let err = StackFile::parse(&spec(a, b)).unwrap_err();
        assert!(err.to_string().contains("already published by"), "{err}");
    }
}

fn job(extra: &str) -> String {
    format!(
        "services:\n  j:\n    image: x\n    x-clouduler:\n      schedule:\n        cron: \"0 3 * * *\"\n{extra}"
    )
}

#[test]
fn a_schedule_makes_a_job_and_an_action_schedule_does_not() {
    let f = StackFile::parse(&job("")).unwrap();
    assert!(f.services["j"].is_job());
    let raw = "services:\n  a:\n    image: x\n    x-clouduler:\n      actions:\n        Ping:\n          cmd: echo hi\n      schedule:\n        cron: \"@daily\"\n        action: Ping\n        timezone: Europe/Paris\n        timeout: 5m\n        catchup: 1h\n";
    let f = StackFile::parse(raw).unwrap();
    assert!(!f.services["a"].is_job());
    assert!(f.services["a"].schedule().is_some());
}

#[test]
fn a_bad_schedule_is_refused_with_its_path() {
    let err = StackFile::parse(&job("        timezone: Mars/Base\n")).unwrap_err();
    assert!(err.to_string().contains("services.j.x-clouduler.schedule"));
    let err = StackFile::parse(&job("        catchup: 1s\n")).unwrap_err();
    assert!(err.to_string().contains("catchup"));
    let raw = "services:\n  a:\n    image: x\n    x-clouduler:\n      schedule:\n        cron: \"* * * *\"\n";
    assert!(StackFile::parse(raw).is_err());
    let err = StackFile::parse(&job("        bogus: 1\n")).unwrap_err();
    assert!(err.to_string().contains("bogus"));
}

#[test]
fn a_scheduled_action_must_exist_and_not_be_standalone() {
    let raw = "services:\n  a:\n    image: x\n    x-clouduler:\n      schedule:\n        cron: \"@daily\"\n        action: Nope\n";
    assert!(StackFile::parse(raw)
        .unwrap_err()
        .to_string()
        .contains("no action named"));
    let raw = "services:\n  a:\n    image: x\n    x-clouduler:\n      actions:\n        Run:\n          cmd: echo\n          standalone: true\n      schedule:\n        cron: \"@daily\"\n        action: Run\n";
    assert!(StackFile::parse(raw)
        .unwrap_err()
        .to_string()
        .contains("standalone"));
}

#[test]
fn a_job_runs_one_unrestarted_unreachable_container() {
    let err = StackFile::parse(
        "services:\n  j:\n    image: x\n    deploy:\n      replicas: 2\n    x-clouduler:\n      schedule:\n        cron: \"@daily\"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("services.j.deploy"));
    let err = StackFile::parse(
        "services:\n  j:\n    image: x\n    restart: always\n    x-clouduler:\n      schedule:\n        cron: \"@daily\"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("services.j.restart"));
    let err = StackFile::parse(
        "services:\n  j:\n    image: x\n    ports: [\"80:80\"]\n    x-clouduler:\n      schedule:\n        cron: \"@daily\"\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("not reachable"));
    assert!(StackFile::parse(&job("")).is_ok());
    assert!(StackFile::parse(
        "services:\n  j:\n    image: x\n    restart: \"no\"\n    x-clouduler:\n      schedule:\n        cron: \"@daily\"\n"
    )
    .is_ok());
}
