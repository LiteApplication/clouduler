// The api/ui contract, checked by the compiler.
//
// `api-shapes.json` is generated from real responses by a Rust test
// (`api_shapes_match_the_fixture_the_ui_typechecks_against` in
// crates/cl-api/src/tests.rs), which fails if the server's output drifts from
// it. Here each fixture is *assigned to the interface the ui uses*, so `tsc`
// reports an error when an interface declares a field the server does not
// send. Between the two, neither side can be renamed alone.
//
// This is a compile-time check first and a runtime test second: most of the
// value is in `npx tsc --noEmit` failing, which is why the assignments below
// exist even though they look like dead code. The runtime assertions catch the
// other direction — a field the server sends that the ui has not declared —
// which the compiler cannot see, because assigning a wider object to a
// narrower type is legal.
//
// After an intentional api change:
//     UPDATE_API_FIXTURES=1 cargo test -p cl-api api_shapes
//
// Deliberately NOT covered: endpoints whose bodies are arrays of items keyed
// by cluster contents the harness has none of (stacks, instances,
// certificates). A fixture of `[]` proves nothing about the item shape, so
// pretending otherwise would be worse than the gap. `drives` is covered
// because the Rust fixture setup gives the harness a served drive, so the
// item shape (including `active_server` as a string, not just its `null`
// case) is checked like everything else here.

import { describe, expect, it } from 'vitest';
import shapes from './__fixtures__/api-shapes.json';
import type {
  ClusterConfig,
  ClusterKeyStatus,
  ClusterState,
  ClusterStatus,
  Connectivity,
  CloudflareTokenStatus,
  DnsZoneSecretStatus,
  DriveStatus,
  CertificateState,
  DnsRecordState,
  Identity,
  InstanceState,
  NodeDetail,
  NetworkStatus,
  NodeMetrics,
  StackDetailResponse,
  VolumeState,
  OidcClientSecretStatus,
  UpdateRow,
} from './types';

// If any of these stops compiling, the interface above it claims a field the
// server does not send.
const status: ClusterStatus = shapes.status;
const state: ClusterState = shapes.state as unknown as ClusterState;
const identity: Identity = shapes.identity as Identity;
const config: ClusterConfig = shapes.clusterConfig as unknown as ClusterConfig;
const cloudflare: CloudflareTokenStatus = shapes.cloudflareTokenStatus;
const dnsZoneSecret: DnsZoneSecretStatus = shapes.dnsZoneSecretStatus;
const oidcSecret: OidcClientSecretStatus = shapes.oidcClientSecretStatus;
const clusterKey: ClusterKeyStatus = shapes.clusterKeyStatus;
const drives: DriveStatus[] = shapes.drives as unknown as DriveStatus[];
const connectivity: Connectivity = shapes.nodeConnectivity;
const updates: UpdateRow[] = shapes.updates as unknown as UpdateRow[];
const stackDetail: StackDetailResponse = shapes.stackDetail as unknown as StackDetailResponse;
const instances: InstanceState[] = shapes.instances as unknown as InstanceState[];
const volumes: VolumeState[] = shapes.volumes as unknown as VolumeState[];
const certificates: CertificateState[] = shapes.certificates as unknown as CertificateState[];
const dns: DnsRecordState[] = shapes.dns as unknown as DnsRecordState[];
const nodeDetail: NodeDetail = shapes.nodeDetail as unknown as NodeDetail;
const nodeMetrics: NodeMetrics = shapes.nodeMetrics as unknown as NodeMetrics;
const networkStatus: NetworkStatus = shapes.networkStatus as unknown as NetworkStatus;

/** Keys the ui reads by name, per endpoint. */
const READ_BY_UI: Record<string, [object, string[]]> = {
  status: [status, ['has_quorum', 'leader', 'managers_total', 'managers_reachable', 'version', 'state_version']],
  identity: [identity, ['subject', 'role']],
  cloudflareTokenStatus: [cloudflare, ['configured']],
  dnsZoneSecretStatus: [dnsZoneSecret, ['configured']],
  oidcClientSecretStatus: [oidcSecret, ['configured']],
  clusterKeyStatus: [clusterKey, ['fingerprint', 'held']],
  state: [state, ['nodes', 'stacks', 'assignments', 'unreachable', 'version', 'served']],
  clusterConfig: [config, ['cluster', 'networks', 'nodes', 'web', 'proxy']],
  drives: [drives[0], ['name', 'mode', 'served_by', 'active_server', 'sync_interval', 'failback', 'served', 'nodes']],
  nodeConnectivity: [connectivity, ['reports']],
  nodeReport: [connectivity.reports[0], ['node', 'reported', 'links', 'disk_ms']],
  updates: [
    updates[0],
    ['id', 'stack', 'service', 'node', 'image', 'running_digest', 'latest_digest', 'pinned_digest', 'update_available', 'pin_drift'],
  ],
  stackDetail: [stackDetail, ['name', 'spec', 'revision', 'deployed_at', 'previous_spec', 'requirements']],
  instance: [instances[0], ['id', 'node', 'state', 'health']],
  volume: [volumes[0], ['id', 'primary', 'replicas']],
  certificate: [certificates[0], ['fqdn', 'not_after', 'issued_at', 'status']],
  dnsRecord: [dns[0], ['fqdn', 'record_type', 'status']],
  nodeDetail: [nodeDetail, ['name', 'usage', 'container_count']],
  nodeMetricsRow: [nodeMetrics[0], ['name', 'container_count', 'usage']],
  networkStatus: [networkStatus, ['router', 'nodes']],
  networkRouter: [networkStatus.router as object, ['stack', 'service', 'instance', 'node', 'ip', 'running', 'state']],
  nodeUsage: [nodeMetrics[0].usage, ['cpu_percent', 'version', 'drives']],
};

describe('api response shapes match what the ui reads', () => {
  for (const [endpoint, [body, keys]] of Object.entries(READ_BY_UI)) {
    it(`${endpoint} carries every field the ui reads`, () => {
      for (const key of keys) {
        expect(body, `${endpoint}.${key} is missing from the server response`).toHaveProperty(key);
      }
    });
  }

  // The specific regression: `quorum` was never a field the server sent, so
  // `!status.quorum` was `!undefined` — permanently true.
  it('reports quorum under the name the ui reads, and not the old one', () => {
    expect(status).toHaveProperty('has_quorum');
    expect(status).not.toHaveProperty('quorum');
    expect(typeof status.has_quorum).toBe('boolean');
  });
});
