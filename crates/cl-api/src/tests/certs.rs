use super::*;

#[tokio::test]
async fn renewing_a_certificate_keeps_the_held_one() {
    let h = harness().await;
    let fqdn = "app.example.com";
    h.state
        .cluster
        .submit(cl_raft::Request::StoreCertificate(
            cl_raft::CertificateState {
                fqdn: fqdn.into(),
                chain_pem: "chain".into(),
                key_pem: "key".into(),
                not_after: 2_000_000_000,
                issued_at: 1,
            },
        ))
        .await
        .expect("store");

    let resp = h
        .router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/certificates/{fqdn}/renew"))
                .header("authorization", format!("Bearer {}", h.admin_key))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let state = h.state.cluster.snapshot().await;
    assert_eq!(state.certificates[fqdn].chain_pem, "chain");
    assert_eq!(
        state.cert_status.get(fqdn),
        Some(&cl_raft::ReconcileStatus::Pending)
    );
}
