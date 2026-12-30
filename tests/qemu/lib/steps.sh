#!/usr/bin/env bash
# Step verbs a scenario's `steps:` list can use. Each function takes the
# step's JSON argument (a jq value, possibly empty/null for bare steps) on
# stdin via $1.
#
# Reads are answered by any node, writes only by the leader. `any_manager`
# resolves the leader for writes; a step that waits for an election has to
# re-resolve on each poll rather than pin one node up front, since at the moment
# it starts there may be no leader at all.
#
# `instances_everywhere` asks a single reachable node for /api/instances: since
# cross-node forwarding landed (see `summarize` in
# crates/cl-api/src/routes/instances.rs), any node answers for the whole
# cluster, not just what it runs locally. It tries a few nodes in case the
# first one it asks cannot be reached.
#
# Sourced by scenario-run.sh, not run directly.

step_wait_quorum() {
  local timeout; timeout="$(echo "$1" | jq -r '.timeout // 30')"
  wait_for "cluster quorum" "$timeout" "_quorum_reached"
  log "quorum reached, leader is $(leader_node)"
}

_quorum_reached() {
  local leader
  leader="$(leader_node)" || return 1
  api_get "$leader" /api/status 2>/dev/null \
    | jq -e '.has_quorum == true and .leader != null' >/dev/null 2>&1
}

step_deploy_stack() {
  local file name via
  file="$(echo "$1" | jq -r '.file')"
  name="$(echo "$1" | jq -r '.name // empty')"
  via="$(echo "$1" | jq -r '.via // empty')"
  local args=(stack deploy "$(basename "$file")")
  [[ -n "$name" ]] && args+=(--name "$name")
  [[ -n "$via" ]] && args+=(--via "$via")
  # config/secret file: paths in the stack are resolved relative to the cwd
  # of the deploying process, so run from the stack's own directory.
  (cd "$QEMU_DIR/scenarios/$(dirname "$file")" && cli "${args[@]}") || die "stack deploy failed"
  log "deployed stack from $file"
}

step_deploy_stack_async() {
  local file name
  file="$(echo "$1" | jq -r '.file')"
  name="$(echo "$1" | jq -r '.name // empty')"
  local args=(stack deploy "$(basename "$file")")
  [[ -n "$name" ]] && args+=(--name "$name")
  (cd "$QEMU_DIR/scenarios/$(dirname "$file")" && cli "${args[@]}") \
    > "$RUN_DIR/deploy_async.log" 2>&1 &
  echo $! > "$RUN_DIR/deploy_async.pid"
  log "fired async deploy of $file (pid $!)"
}

# Confirms an in-flight deploy landed all-or-nothing: either the stack is
# absent (write never took), or it is present and fully readable back (write
# took, no half-applied state visible).
step_assert_stack_clean() {
  local stack mgr listing
  stack="$(echo "$1" | jq -r '.stack')"
  if [[ -f "$RUN_DIR/deploy_async.pid" ]]; then
    wait "$(cat "$RUN_DIR/deploy_async.pid")" 2>/dev/null || true
  fi
  mgr="$(any_manager)"
  listing="$(cli stack list --via "$mgr" 2>&1 || true)"
  if echo "$listing" | grep -q "$stack"; then
    cli stack show "$stack" --via "$mgr" >/dev/null 2>&1 \
      || die "stack $stack is listed but show failed: looks half-applied"
    log "deploy landed cleanly: $stack present and readable"
  else
    log "deploy did not land: $stack absent, which is a clean outcome too"
  fi
}

# Every instance in the cluster, as one json array. /api/instances is already
# a whole-cluster view from any node, so this asks one node rather than every
# node — merging one copy per node would count each real instance once per
# node that happened to answer.
instances_everywhere() {
  local n out
  for n in "$(any_manager)" $(jq -r '.nodes[].name' "$RUN_DIR/topology.json"); do
    [[ -n "$n" ]] || continue
    vm_running "$n" || continue
    out="$(api_get "$n" /api/instances 2>/dev/null)"
    if echo "$out" | jq -e 'type == "array"' >/dev/null 2>&1; then
      echo "$out"
      return
    fi
  done
  echo '[]'
}

# A container is up to three sweeps away from running, and the sweeps belong to
# two independent 10s loops: the leader records the placement, the next overlay
# pass gives the instance its address, and only the pass after that can create
# the container. Add the image pull on top, so anything under ~40s here fails on
# tick phase rather than on the behaviour under test.
step_wait_running() {
  local stack svc timeout
  stack="$(echo "$1" | jq -r '.stack')"
  svc="$(echo "$1" | jq -r '.service')"
  timeout="$(echo "$1" | jq -r '.timeout // 90')"
  wait_for "$stack.$svc running" "$timeout" \
    "instances_everywhere | jq -e --arg s '$stack' --arg v '$svc' \
      '[.[] | select(.id | startswith(\$s + \".\" + \$v))] | any(.state == \"running\")' >/dev/null 2>&1"
  log "$stack.$svc is running"
}

step_kill_service_node() {
  local svc save mgr node
  svc="$(echo "$1" | jq -r '.service')"
  save="$(echo "$1" | jq -r '.save_as // "victim"')"
  mgr="$(any_manager)"
  node="$(instances_everywhere | jq -r --arg v "$svc" \
    '[.[] | select(.id|contains($v)) | select(.state=="running")][0].node // empty')"
  [[ -n "$node" ]] || die "no running $svc instance found to kill"
  echo -n "$node" > "$RUN_DIR/var_$save"
  vm_kill "$node"
  log "killed node running $svc: $node (saved as \$$save)"
}

# save_service_node: { service: app, save_as: home } - remembers the node running the service.
step_save_service_node() {
  local svc save node
  svc="$(echo "$1" | jq -r '.service')"
  save="$(echo "$1" | jq -r '.save_as // "home"')"
  node="$(instances_everywhere | jq -r --arg v "$svc" \
    '[.[] | select(.id|contains($v)) | select(.state=="running")][0].node // empty')"
  [[ -n "$node" ]] || die "no running $svc instance found"
  echo -n "$node" > "$RUN_DIR/var_$save"
  log "$svc runs on $node (saved as \$$save)"
}

# save_other_node: { not: "${home}", among: [n4, n5], save_as: other } - the first of `among` that is not `not`.
step_save_other_node() {
  local not save node
  not="$(echo "$1" | jq -r '.not')"
  save="$(echo "$1" | jq -r '.save_as // "other"')"
  node="$(echo "$1" | jq -r --arg n "$not" '[.among[] | select(. != $n)][0] // empty')"
  [[ -n "$node" ]] || die "no node left among the candidates besides $not"
  echo -n "$node" > "$RUN_DIR/var_$save"
  log "other node: $node (saved as \$$save)"
}

step_kill_leader() {
  local save mgr node
  save="$(echo "$1" | jq -r '.save_as // "victim"')"
  mgr="$(any_manager)"
  node="$(api_get "$mgr" /api/status | jq -r '.leader // empty')"
  [[ -n "$node" ]] || die "no leader known, cannot kill it"
  echo -n "$node" > "$RUN_DIR/var_$save"
  vm_kill "$node"
  log "killed leader: $node (saved as \$$save)"
}

step_kill_node() {
  local node; node="$(echo "$1" | jq -r 'if type=="string" then . else .node end')"
  vm_kill "$node"
}

step_start_node() {
  local node ip idx mcast
  node="$(echo "$1" | jq -r 'if type=="string" then . else .node end')"
  ip="$(jq -r --arg n "$node" '.nodes[] | select(.name==$n) | .ip' "$RUN_DIR/topology.json")"
  idx="$(jq -r --arg n "$node" '[.nodes[].name] | index($n)' "$RUN_DIR/topology.json")"
  mcast="$(jq -r '.mcast_group' "$RUN_DIR/topology.json")"
  vm_restart "$node" "$ip" "$mcast" "$idx"
}

# Boots a node the initial boot loop skipped (scenario declared it with
# `join: true`) into an already-running, already-quorate cluster: pushes the
# config that names it straight to the leader's own `/api/config` (the same
# route the web ui's config editor uses), then starts its VM. Proves a node
# can be added without restarting anything already running - see
# docs/networking.md and the online-node-join scenario.
#
# Goes through the leader's api rather than `clouduler config reload`
# deliberately: `config reload` re-serializes and pushes whatever `-c` file
# it loaded, and this harness's control.yaml deliberately holds host-loopback
# addresses (127.0.0.x) so the cli, running on the host, can reach a node's
# forwarded port - pushing that file's content as the cluster's payload would
# hand every node a rewritten address book full of loopback addresses instead
# of the real guest (10.10.0.x) ones its peers actually listen on. Posting
# cluster-joined.json (built from the real addresses) straight to a node's
# own already-host-forwarded api port sidesteps the mismatch entirely.
step_join_node() {
  local node; node="$(echo "$1" | jq -r 'if type=="string" then . else .node end')"
  local ip web_port rpc_port http_port expose_port host_ip idx mcast
  ip="$(jq -r --arg n "$node" '.nodes[] | select(.name==$n) | .ip' "$RUN_DIR/topology.json")"
  web_port="$(jq -r --arg n "$node" '.nodes[] | select(.name==$n) | .web_port' "$RUN_DIR/topology.json")"
  rpc_port="$(jq -r --arg n "$node" '.nodes[] | select(.name==$n) | .rpc_port' "$RUN_DIR/topology.json")"
  http_port="$(jq -r --arg n "$node" '.nodes[] | select(.name==$n) | .http_port' "$RUN_DIR/topology.json")"
  expose_port="$(jq -r --arg n "$node" '.nodes[] | select(.name==$n) | .expose_port' "$RUN_DIR/topology.json")"
  host_ip="$(jq -r --arg n "$node" '.nodes[] | select(.name==$n) | .control_ip' "$RUN_DIR/topology.json")"
  idx="$(jq -r --arg n "$node" '[.nodes[].name] | index($n)' "$RUN_DIR/topology.json")"
  mcast="$(jq -r '.mcast_group' "$RUN_DIR/topology.json")"

  local leader; leader="$(leader_node)" || die "no leader to push the joined config to"
  local leader_host leader_port
  leader_host="$(cat "$RUN_DIR/$leader.host_ip")"
  leader_port="$(cat "$RUN_DIR/$leader.web_port")"

  local payload status
  payload="$(jq -n --slurpfile cfg "$RUN_DIR/cluster-joined.json" '{config: $cfg[0]}')"
  status="$(curl -sk -o /dev/null -w '%{http_code}' -m 10 -X PUT \
    -H "Authorization: Bearer $(api_key)" -H "Content-Type: application/json" \
    -d "$payload" "https://$leader_host:$leader_port/api/config")"
  [[ "$status" == "200" ]] || die "pushing the joined config for $node failed (http $status)"

  log "pushed the joined config (adds $node) via $leader's api, without touching $leader's own process"

  # The next disk built bakes whatever is currently at cluster.yaml. Existing
  # nodes' disks were already built at boot and are untouched; only $node's
  # disk, built by vm_start below, picks up the joined config.
  cp "$RUN_DIR/cluster-joined.yaml" "$RUN_DIR/cluster.yaml"

  vm_start "$node" "$ip" "$web_port" "$rpc_port" "$mcast" "$idx" "$host_ip" "$http_port" "$expose_port"
  log "booted $node to join the already-running cluster"
}

step_record_leader() {
  local save; save="$(echo "$1" | jq -r '.save_as // "leader"')"
  local leader; leader="$(leader_node)" || die "no leader to record"
  echo -n "$leader" > "$RUN_DIR/var_$save"
  log "recorded the current leader as \$$save: $leader"
}

step_record_pid() {
  local node save pid
  node="$(echo "$1" | jq -r '.node')"
  save="$(echo "$1" | jq -r '.save_as')"
  pid="$(vm_pid "$node")"
  [[ -n "$pid" ]] || die "$node has no recorded pid, is it running?"
  echo -n "$pid" > "$RUN_DIR/var_$save"
  log "recorded $node's pid as \$$save: $pid"
}

# assert_pid_unchanged: { node: n1, was: "${leader_pid}" }
#
# Confirms a node's qemu process never restarted, not just that it is running
# again: a killed-and-respawned node would also read "running" but is a
# different pid. This is the direct check that adding another node did not
# require restarting anything already up.
step_assert_pid_unchanged() {
  local node was now
  node="$(echo "$1" | jq -r '.node')"
  was="$(echo "$1" | jq -r '.was')"
  now="$(vm_pid "$node")"
  [[ -n "$now" ]] || die "$node is not running (expected pid $was)"
  [[ "$now" == "$was" ]] || die "$node was restarted: pid $was -> $now"
  log "$node never restarted (pid $now unchanged)"
}

step_sleep() {
  local secs; secs="$(echo "$1" | jq -r 'if type=="number" or type=="string" then . else .seconds end')"
  log "sleeping ${secs}s"
  sleep "$secs"
}

step_partition() {
  local node
  for node in $(echo "$1" | jq -r '.[]'); do partition_isolate "$node"; done
}

step_heal() {
  local node
  for node in $(echo "$1" | jq -r '.[]'); do partition_heal "$node"; done
}

# vpn_down/vpn_up: ["n1"] or "n1". Brings the vpn-segment link (not the
# cluster network) up or down on the named node(s), to prove an egress
# network's kill-switch has no fallback when its interface disappears.
step_vpn_down() {
  local node
  for node in $(echo "$1" | jq -r 'if type=="array" then .[] else . end'); do vpn_down "$node"; done
}

step_vpn_up() {
  local node
  for node in $(echo "$1" | jq -r 'if type=="array" then .[] else . end'); do vpn_up "$node"; done
}

step_restart_all() {
  local n
  for n in "${VM_NODES[@]}"; do vm_kill "$n"; done
  sleep 2
  for n in "${VM_NODES[@]}"; do
    local ip idx mcast
    ip="$(jq -r --arg n "$n" '.nodes[] | select(.name==$n) | .ip' "$RUN_DIR/topology.json")"
    idx="$(jq -r --arg n "$n" '[.nodes[].name] | index($n)' "$RUN_DIR/topology.json")"
    mcast="$(jq -r '.mcast_group' "$RUN_DIR/topology.json")"
    vm_restart "$n" "$ip" "$mcast" "$idx"
  done
  log "restarted full cluster"
}

# ---- assertions -----------------------------------------------------------

step_assert_unreachable() {
  local node="$(echo "$1" | jq -r 'if type=="string" then . else .node end')"
  local timeout; timeout="$(echo "$1" | jq -r 'if type=="object" then (.timeout // 45) else 45 end')"
  local mgr; mgr="$(any_manager)"
  wait_for "$node marked unreachable" "$timeout" \
    "api_get '$mgr' /api/nodes/$node 2>/dev/null | jq -e '.reachable == false' >/dev/null 2>&1"
  log "$node correctly marked unreachable"
}

step_assert_reachable() {
  local node="$(echo "$1" | jq -r 'if type=="string" then . else .node end')"
  local timeout; timeout="$(echo "$1" | jq -r 'if type=="object" then (.timeout // 45) else 45 end')"
  local mgr; mgr="$(any_manager)"
  wait_for "$node marked reachable" "$timeout" \
    "api_get '$mgr' /api/nodes/$node 2>/dev/null | jq -e '.reachable == true' >/dev/null 2>&1"
  log "$node rejoined and is reachable"
}

step_assert_rescheduled() {
  local svc not_on timeout mgr
  svc="$(echo "$1" | jq -r '.service')"
  not_on="$(echo "$1" | jq -r '.not_on')"
  timeout="$(echo "$1" | jq -r '.timeout // 30')"
  mgr="$(any_manager)"
  wait_for "$svc rescheduled off $not_on" "$timeout" \
    "instances_everywhere | jq -e --arg v '$svc' --arg n '$not_on' \
      '[.[] | select(.id | contains(\$v))] | any(.state == \"running\" and .node != \$n)' >/dev/null 2>&1"
  log "$svc rescheduled away from $not_on"
}

step_assert_no_duplicate() {
  local svc mgr
  svc="$(echo "$1" | jq -r '.service')"
  mgr="$(any_manager)"
  local count
  count="$(_running_count "$svc")"
  [[ "$count" -le 1 ]] || die "$svc has $count running copies, expected at most 1"
  log "$svc has no duplicate after rejoin ($count running)"
}

# assert_fenced: ["n3", "n4"] or { nodes: [...], timeout: 60 }
#
# The default timeout is generous on purpose. A node gives up its containers
# fence_timeout after losing quorum, the scheduler notices on its next sweep
# (up to 10s later), and stopping a container waits out its grace period
# (10s). Thirty seconds is inside that budget and fails for the wrong reason.
step_assert_fenced() {
  local nodes timeout
  if [[ "$(echo "$1" | jq -r 'type')" == "array" ]]; then
    nodes="$(echo "$1" | jq -r '.[]')"
    timeout=60
  else
    nodes="$(echo "$1" | jq -r '.nodes[]')"
    timeout="$(echo "$1" | jq -r '.timeout // 60')"
  fi

  local node
  for node in $nodes; do
    wait_for "$node fenced (no running containers)" "$timeout" \
      "instances_everywhere | jq -e --arg n '$node' \
        '[.[] | select(.node == \$n and .state == \"running\")] | length == 0' >/dev/null 2>&1"
  done
  log "fencing confirmed for: $(echo "$nodes" | tr '\n' ' ')"
}

step_assert_leader_elected() {
  local timeout
  timeout="$(echo "$1" | jq -r '.timeout // 30')"
  wait_for "a leader is elected" "$timeout" "leader_node >/dev/null"
  local leader; leader="$(leader_node)"
  log "leader elected: $(api_get "$leader" /api/status | jq -r '.leader')"
}

step_assert_converged() {
  local timeout; timeout="$(echo "$1" | jq -r '.timeout // 30')"
  local mgrs; mgrs="$(managers)"
  wait_for "all managers converge on the same state version" "$timeout" \
    "_all_versions_match \"$mgrs\""
}

# /api/status is answered by every node, leader or not, and reports that node's
# own applied state version. That is what makes this a real convergence check
# rather than one node's opinion repeated three times.
_all_versions_match() {
  local mgrs="$1" first="" v n
  for n in $mgrs; do
    vm_running "$n" || continue
    v="$(api_get "$n" /api/status 2>/dev/null | jq -r '.state_version // empty')"
    [[ -z "$v" ]] && return 1
    [[ -z "$first" ]] && first="$v"
    [[ "$v" != "$first" ]] && return 1
  done
  return 0
}

step_assert_volume_migrates() {
  local prefix to timeout mgr id
  prefix="$(echo "$1" | jq -r '.instance_prefix')"
  to="$(echo "$1" | jq -r '.to')"
  timeout="$(echo "$1" | jq -r '.timeout // 60')"
  mgr="$(any_manager)"
  id="$(instances_everywhere | jq -r --arg p "$prefix" \
    '[.[] | select(.id|startswith($p))][0].id // empty')"
  [[ -n "$id" ]] || die "no instance matching $prefix"
  api_call POST "$mgr" "/api/instances/$id/move" "{\"node\":\"$to\"}" >/dev/null
  wait_for "instance $id running on $to" "$timeout" \
    "api_get '$to' /api/instances/$id 2>/dev/null | jq -e --arg n '$to' \
      '.node == \$n and .state == \"running\"' >/dev/null 2>&1"
  # the migration state machine (docs/drives.md) only flips the assignment
  # after a hash-verified sync, so a running instance on the target is
  # already good evidence the volume arrived intact; this additionally
  # confirms the drive api agrees the target now holds the volume.
  # `replicas` is an array of {node, generation, in_sync}, not a map, so this
  # matches on .node rather than asking `has` for a key it cannot look up.
  wait_for "volume tracked on $to" 20 \
    "api_get '$mgr' /api/volumes 2>/dev/null | jq -e --arg n '$to' \
      'any(.[]?; .primary == \$n or any(.replicas[]?; .node == \$n))' >/dev/null 2>&1"
  log "instance $id migrated to $to with volume tracked"
}

step_move_instance() {
  local id to mgr
  id="$(echo "$1" | jq -r '.instance')"
  to="$(echo "$1" | jq -r '.to')"
  mgr="$(any_manager)"
  api_call POST "$mgr" "/api/instances/$id/move" "{\"node\":\"$to\"}" >/dev/null
  log "requested move of $id to $to"
}

step_assert_stack_files_present() {
  local stack via mgr
  stack="$(echo "$1" | jq -r '.stack')"
  mgr="$(any_manager)"
  local out
  out="$(cli stack show "$stack" --files --via "$mgr")" || die "stack show $stack failed"
  echo "$out" | grep -q "$(echo "$1" | jq -r '.config // "config"')" \
    || die "config not present in stack $stack per manager $mgr"
  log "stack $stack files present via $mgr"
}

step_assert_config_on_all_managers() {
  local name mgrs n
  name="$(echo "$1" | jq -r '.config')"
  mgrs="$(jq -r '.nodes[] | select(.role=="manager") | .name' "$RUN_DIR/topology.json")"
  for n in $mgrs; do
    api_get "$n" /api/configs | jq -e --arg c "$name" 'any(.[]?; .name==$c)' >/dev/null \
      || die "config $name missing on manager $n"
  done
  log "config $name present on every manager"
}

step_assert_secret_ciphertext() {
  local node name
  node="$(echo "$1" | jq -r '.node')"
  name="$(echo "$1" | jq -r '.secret')"
  # A quick, indirect check: the api never returns secret values (per
  # docs/api.md), and the plaintext we deployed must not appear anywhere
  # under the node's data dir on disk. We can't read the guest's disk from
  # the host without mounting the image, so this instead confirms the api
  # refuses to serve a value and only exposes metadata.
  local mgr; mgr="$(any_manager)"
  local resp; resp="$(api_get "$mgr" /api/secrets)"
  echo "$resp" | jq -e --arg n "$name" 'any(.[]; .name == $n)' >/dev/null \
    || die "secret $name missing from /api/secrets on $mgr"
  echo "$resp" | jq -e 'all(.[]; has("value") | not)' >/dev/null \
    || die "a secret value leaked through /api/secrets"
  log "secret $name present as metadata only, no value in the api response"
}

# Counting has to select twice: `select(.id | contains($v) and .state == ...)`
# pipes the object away and then asks a string for its .state, which is a jq
# error, not a false. Under set -e that took the whole run down.
_running_count() {
  instances_everywhere | jq --arg v "$1" \
    '[.[] | select(.id | contains($v)) | select(.state == "running")] | length'
}

step_assert_no_new_starts() {
  local svc timeout mgr before after
  svc="$(echo "$1" | jq -r '.service')"
  timeout="$(echo "$1" | jq -r '.timeout // 10')"
  mgr="$(any_manager)"
  before="$(_running_count "$svc")"
  sleep "$timeout"
  after="$(_running_count "$svc")"
  [[ "$before" == "$after" ]] || die "$svc instance count changed during fencing ($before -> $after)"
  log "no new $svc instances started while fenced"
}

# ---- publishing (internal dns, published ports, reverse proxy) ------------

# Every node runs the proxy and every node listens on every published port, so
# these assertions try each running node in turn rather than looking up where
# the container landed. A route that only answers on the node hosting the
# container is a bug this is meant to catch.
_running_nodes() {
  local n
  for n in $(jq -r '.nodes[].name' "$RUN_DIR/topology.json"); do
    vm_running "$n" && echo "$n"
  done
}

# assert_http_route: { host: app.cl.test, path: /, contains: "..." , timeout: 60 }
# assert_http_route: { host, path: /, contains: "...", absent: "...", headers: { Name: value }, timeout: 60 }
# `headers` are sent with the request, `absent` must not be in the body.
step_assert_http_route() {
  local host path contains absent timeout headers
  host="$(echo "$1" | jq -r '.host')"
  path="$(echo "$1" | jq -r '.path // "/"')"
  contains="$(echo "$1" | jq -r '.contains // empty')"
  absent="$(echo "$1" | jq -r '.absent // empty')"
  timeout="$(echo "$1" | jq -r '.timeout // 60')"
  headers="$(echo "$1" | jq -c '.headers // {}')"

  wait_for "$host$path answered by the proxy" "$timeout" \
    "_http_route_ok '$host' '$path' '$contains' '$absent' '$headers'"
  log "$host$path is served through the reverse proxy"
}

_http_route_ok() {
  local host="$1" path="$2" contains="$3" absent="${4:-}" headers="${5:-}" node body
  local -a hargs=()
  [[ -n "$headers" ]] || headers='{}'
  while IFS= read -r h; do
    [[ -n "$h" ]] && hargs+=(-H "$h")
  done < <(jq -r 'to_entries[] | "\(.key): \(.value)"' <<<"$headers")
  for node in $(_running_nodes); do
    body="$(curl -s -m 5 -H "Host: $host" "${hargs[@]}" "http://$(host_addr "$node" http_port)$path" 2>/dev/null)" || continue
    if [[ -z "$contains" || "$body" == *"$contains"* ]] && [[ -z "$absent" || "$body" != *"$absent"* ]]; then
      return 0
    fi
  done
  return 1
}

# assert_published_port: { contains: "...", path: /, timeout: 60 }
#
# The published port is forwarded straight through, so anything that speaks
# to it works; http is used because the harness already has curl and the test
# service already answers it.
step_assert_published_port() {
  local contains path timeout
  contains="$(echo "$1" | jq -r '.contains // empty')"
  path="$(echo "$1" | jq -r '.path // "/"')"
  timeout="$(echo "$1" | jq -r '.timeout // 60')"

  wait_for "the published port answers on every node" "$timeout" \
    "_published_port_ok '$path' '$contains'"
  log "the published port is forwarded to the container"
}

_published_port_ok() {
  local path="$1" contains="$2" node body
  for node in $(_running_nodes); do
    body="$(curl -s -m 5 "http://$(host_addr "$node" expose_port)$path" 2>/dev/null)" || continue
    if [[ -z "$contains" || "$body" == *"$contains"* ]]; then
      return 0
    fi
  done
  return 1
}

# assert_healthy: { stack: publish, service: probe, timeout: 90 }
#
# Used to check things only a container can see. The container's healthcheck
# is the assertion; this waits for docker to report it passing.
step_assert_healthy() {
  local stack svc timeout
  stack="$(echo "$1" | jq -r '.stack')"
  svc="$(echo "$1" | jq -r '.service')"
  timeout="$(echo "$1" | jq -r '.timeout // 90')"
  wait_for "$stack.$svc healthy" "$timeout" \
    "instances_everywhere | jq -e --arg s '$stack' --arg v '$svc' \
      '[.[] | select(.id | startswith(\$s + \".\" + \$v))] | any(.health == \"healthy\")' >/dev/null 2>&1"
  log "$stack.$svc reports healthy"
}

# assert_logs: { stack: scan, service: scanner, contains: "nginx", timeout: 120 }
#
# For output only a container produces and nothing publishes: waits for the
# instance's buffered log (any replica of the service) to contain a string.
step_assert_logs() {
  local stack svc contains timeout
  stack="$(echo "$1" | jq -r '.stack')"
  svc="$(echo "$1" | jq -r '.service')"
  contains="$(echo "$1" | jq -r '.contains')"
  timeout="$(echo "$1" | jq -r '.timeout // 90')"
  (wait_for "$stack.$svc logs contain '$contains'" "$timeout" \
    "_logs_contain '$stack' '$svc' '$contains'") || { _dump_logs "$stack" "$svc"; exit 1; }
  log "$stack.$svc logged '$contains'"
}

# assert_serial: { node: n1, contains: "...", timeout: 60 }
#
# For what a guest itself printed on its console rather than a container
# (a scenario's probe script, see guest-init.sh). Every VM's console is its
# serial log on the host.
step_assert_serial() {
  local node contains timeout
  node="$(echo "$1" | jq -r '.node')"
  contains="$(echo "$1" | jq -r '.contains')"
  timeout="$(echo "$1" | jq -r '.timeout // 60')"
  wait_for "$node's console shows '$contains'" "$timeout" \
    "grep -qF -- '$contains' '$RUN_DIR/$node.serial.log'"
  log "$node printed '$contains'"
}

# assert_serial_absent: { node: n1, regex: "..." }
step_assert_serial_absent() {
  local node regex
  node="$(echo "$1" | jq -r '.node')"
  regex="$(echo "$1" | jq -r '.regex')"
  if grep -Eq -- "$regex" "$RUN_DIR/$node.serial.log"; then
    grep -E -- "$regex" "$RUN_DIR/$node.serial.log" | head -5 | sed 's/^/    /'
    die "$node's console matched /$regex/"
  fi
  log "$node never printed /$regex/"
}

# assert_logs_absent: { stack: dns-probe, service: probe1, regex: "net=wan .* -> [0-9]" }
#
# The converse of assert_logs, for leaks: fails if any line of any replica's
# buffered log matches the extended regex.
step_assert_logs_absent() {
  local stack svc regex node id logs
  stack="$(echo "$1" | jq -r '.stack')"
  svc="$(echo "$1" | jq -r '.service')"
  regex="$(echo "$1" | jq -r '.regex')"
  node="$(any_manager)"
  for id in $(instances_everywhere | jq -r --arg s "$stack" --arg v "$svc" \
      '.[] | select(.id | startswith($s + "." + $v + ".")) | .id'); do
    logs="$(api_get "$node" "/api/instances/$id/logs?tail=500" 2>/dev/null)" || true
    if grep -Eq -- "$regex" <<<"$logs"; then
      log "unexpected line in $id's log:"
      grep -E -- "$regex" <<<"$logs" | head -5 | sed 's/^/    /'
      die "$id logged something matching /$regex/"
    fi
  done
  log "$stack.$svc never logged /$regex/"
}

# Prints what the service did log, so a failed assert_logs shows why.
_dump_logs() {
  local stack="$1" svc="$2" node id
  node="$(any_manager)"
  for id in $(instances_everywhere | jq -r --arg s "$stack" --arg v "$svc" \
      '.[] | select(.id | startswith($s + "." + $v + ".")) | .id'); do
    log "logs of $id:"
    api_get "$node" "/api/instances/$id/logs?tail=40" 2>&1 | sed 's/^/    /'
  done
}

_logs_contain() {
  local stack="$1" svc="$2" contains="$3" node id logs
  node="$(any_manager)"
  for id in $(instances_everywhere | jq -r --arg s "$stack" --arg v "$svc" \
      '.[] | select(.id | startswith($s + "." + $v + ".")) | .id'); do
    # Not `| grep -q`: grep exiting early SIGPIPEs curl, and pipefail turns that into a miss.
    logs="$(api_get "$node" "/api/instances/$id/logs?tail=500" 2>/dev/null)" || true
    [[ "$logs" == *"$contains"* ]] && return 0
  done
  return 1
}

# ---- guest inspection (scenarios that start an exec listener) --------------

# Runs `cmd` in a guest's shell, through the listener in the scenario's probe
# script, and prints the output. Only ever aimed at a node whose vm is running:
# polling a killed node here would burn the whole timeout on connect errors.
guest_exec() {
  local node="$1" cmd="$2"
  vm_running "$node" || { echo "node $node is not running"; return 0; }
  python3 "$LIB_DIR/guest_exec.py" "$(cat "$RUN_DIR/$node.host_ip")" "$(cat "$RUN_DIR/$node.expose_port")" "$cmd" 2>&1
}

# Shell helpers every exec starts with: `cx NAME args...` runs args in the
# first running container whose name contains NAME.
_GUEST_PRELUDE='cx() { n=$(docker ps --format "{{.Names}}" | grep -m1 -- "$1"); shift; docker exec "$n" "$@"; }; '

# assert_exec: { node: n3, cmd: "ip rule", matches: "regex", absent: "regex", timeout: 60 }
#
# Polls until the command's output matches `matches` (grep -E) and, when given,
# does not match `absent`. On timeout the last output is printed.
step_assert_exec() {
  local node cmd matches absent timeout
  node="$(echo "$1" | jq -r '.node')"
  cmd="$(echo "$1" | jq -r '.cmd')"
  matches="$(echo "$1" | jq -r '.matches // empty')"
  absent="$(echo "$1" | jq -r '.absent // empty')"
  timeout="$(echo "$1" | jq -r '.timeout // 60')"
  local deadline=$(( SECONDS + timeout )) out=""
  while (( SECONDS < deadline )); do
    # A command that exits non-zero while the thing it checks is not there yet
    # (a grep that finds nothing) must not end the run under set -e.
    out="$(guest_exec "$node" "$_GUEST_PRELUDE$cmd")" || true
    if [[ -z "$matches" ]] || grep -Eq -- "$matches" <<<"$out"; then
      if [[ -z "$absent" ]] || ! grep -Eq -- "$absent" <<<"$out"; then
        log "$node: ok (${matches:+matches /$matches/}${absent:+ absent /$absent/})"
        return 0
      fi
    fi
    sleep 2
  done
  log "last output of '$cmd' on $node:"
  sed 's/^/    /' <<<"$out"
  die "$node: '$cmd' never satisfied matches=/$matches/ absent=/$absent/"
}

# exec_info: { node: n1, cmd: "ip route" } - prints the output, asserts nothing.
step_exec_info() {
  local node cmd
  node="$(echo "$1" | jq -r '.node')"
  cmd="$(echo "$1" | jq -r '.cmd')"
  log "$node \$ $cmd"
  guest_exec "$node" "$_GUEST_PRELUDE$cmd" | sed 's/^/    /'
}

# assert_router: { network: ctn, state: missing|down|up, timeout: 60 }
# What GET /api/networks/NAME/status says about the router of a container network.
step_assert_router() {
  local network state timeout
  network="$(echo "$1" | jq -r '.network')"
  state="$(echo "$1" | jq -r '.state')"
  timeout="$(echo "$1" | jq -r '.timeout // 60')"
  wait_for "router of $network is $state" "$timeout" \
    "api_get \"\$(any_manager)\" /api/networks/$network/status 2>/dev/null | jq -e '.router.state == \"$state\"' >/dev/null 2>&1"
  log "router of $network is $state"
}

# remove_stack: { name: ctn-router } / stop_stack / start_stack
step_remove_stack() { cli stack remove "$(echo "$1" | jq -r '.name')" --via "$(any_manager)" >/dev/null || die "stack remove failed"; log "removed stack"; }
step_stop_stack()   { cli stack stop "$(echo "$1" | jq -r '.name')" --via "$(any_manager)" >/dev/null || die "stack stop failed"; log "stopped stack"; }
step_restart_stack() { cli stack restart "$(echo "$1" | jq -r '.name')" --via "$(any_manager)" >/dev/null || die "stack restart failed"; log "restarted stack"; }
step_start_stack()  { cli stack start "$(echo "$1" | jq -r '.name')" --via "$(any_manager)" >/dev/null || die "stack start failed"; log "started stack"; }

# remove_networks: ["ctn", "narrow"] - drops those networks from the live cluster config.
step_remove_networks() {
  local mgr cfg names
  mgr="$(any_manager)"
  names="$1"
  cfg="$(api_get "$mgr" /api/config)" || die "could not read the cluster config"
  cfg="$(jq -c --argjson n "$names" '{config: (.networks |= with_entries(select(.key as $k | $n | index($k) | not)))}' <<<"$cfg")"
  local status
  status="$(curl -sk -o "$RUN_DIR/remove_networks.out" -w '%{http_code}' -m 10 -X PUT \
    -H "Authorization: Bearer $(api_key)" -H "Content-Type: application/json" -d "$cfg" \
    "https://$(cat "$RUN_DIR/$mgr.host_ip"):$(cat "$RUN_DIR/$mgr.web_port")/api/config")"
  [[ "$status" == "200" ]] || die "removing networks failed (http $status): $(cat "$RUN_DIR/remove_networks.out")"
  log "removed networks $names from the cluster config"
}

# rename_network: { from: media, to: films } - the cross-store rename endpoint.
step_rename_network() {
  local from to mgr status
  from="$(echo "$1" | jq -r '.from')"
  to="$(echo "$1" | jq -r '.to')"
  mgr="$(any_manager)"
  status="$(curl -sk -o "$RUN_DIR/rename_network.out" -w '%{http_code}' -m 20 -X POST \
    -H "Authorization: Bearer $(api_key)" -H "Content-Type: application/json" \
    -d "$(jq -cn --arg n "$to" '{new_name: $n}')" \
    "https://$(cat "$RUN_DIR/$mgr.host_ip"):$(cat "$RUN_DIR/$mgr.web_port")/api/config/networks/$from/rename")"
  [[ "$status" == "200" ]] || die "renaming network $from failed (http $status): $(cat "$RUN_DIR/rename_network.out")"
  log "renamed network $from to $to"
}

# set_network_access: { lan: [dmz], dmz: [] } / { lan: null } - sets (or, with
# null, removes) the `access` list of those networks in the live cluster config.
step_set_network_access() {
  local mgr cfg status
  mgr="$(any_manager)"
  cfg="$(api_get "$mgr" /api/config)" || die "could not read the cluster config"
  cfg="$(jq -c --argjson a "$1" '{config: (reduce ($a | to_entries[]) as $e (.; if $e.value == null then del(.networks[$e.key].access) else .networks[$e.key].access = $e.value end))}' <<<"$cfg")"
  status="$(curl -sk -o "$RUN_DIR/set_network_access.out" -w '%{http_code}' -m 10 -X PUT \
    -H "Authorization: Bearer $(api_key)" -H "Content-Type: application/json" -d "$cfg" \
    "https://$(cat "$RUN_DIR/$mgr.host_ip"):$(cat "$RUN_DIR/$mgr.web_port")/api/config")"
  [[ "$status" == "200" ]] || die "setting network access failed (http $status): $(cat "$RUN_DIR/set_network_access.out")"
  log "set network access $1"
}

# switch_cluster_network: { to: next, addresses: { n3: 192.168.50.99 }, status: 409, contains: "..." }
# PUTs the live config with another `cluster.network`, optionally overriding node addresses
# on it, and checks the status and, when given, the response body.
step_switch_cluster_network() {
  local mgr cfg to addresses want contains status
  mgr="$(any_manager)"
  to="$(echo "$1" | jq -r '.to')"
  addresses="$(echo "$1" | jq -c '.addresses // {}')"
  want="$(echo "$1" | jq -r '.status')"
  contains="$(echo "$1" | jq -r '.contains // empty')"
  cfg="$(api_get "$mgr" /api/config)" || die "could not read the cluster config"
  cfg="$(jq -c --arg to "$to" --argjson a "$addresses" \
    '{config: (reduce ($a | to_entries[]) as $e (.cluster.network = $to; .nodes[$e.key].network[$to] = $e.value))}' <<<"$cfg")"
  status="$(curl -sk -o "$RUN_DIR/switch.out" -w '%{http_code}' -m 120 -X PUT \
    -H "Authorization: Bearer $(api_key)" -H "Content-Type: application/json" -d "$cfg" \
    "https://$(host_addr "$mgr" web_port)/api/config")" || true
  [[ "$status" == "$want" ]] || die "switching to $to answered http $status, not $want: $(cat "$RUN_DIR/switch.out")"
  [[ -z "$contains" ]] || grep -qF -- "$contains" "$RUN_DIR/switch.out" \
    || die "switching to $to did not say '$contains': $(cat "$RUN_DIR/switch.out")"
  log "switching the cluster network to $to answered $status"
}

# assert_any_serial: { regex: "...", timeout: 60 }
# For a line only one node prints, whichever it is (the leader's). Colour codes are stripped,
# or they would split every `key=value` field.
step_assert_any_serial() {
  local regex timeout
  regex="$(echo "$1" | jq -r '.regex')"
  timeout="$(echo "$1" | jq -r '.timeout // 60')"
  wait_for "a console matches /$regex/" "$timeout" \
    "grep -Eq -- '$regex' <(sed 's/\x1b\[[0-9;]*m//g' '$RUN_DIR'/*.serial.log)"
  log "a node printed /$regex/"
}

dispatch_step() {
  local key val
  key="$(echo "$1" | jq -r 'keys[0]')"
  val="$(echo "$1" | jq -c '.[keys[0]]')"
  local fn="step_${key}"
  if declare -f "$fn" >/dev/null; then
    "$fn" "$val"
  else
    die "unknown step verb: $key"
  fi
}
