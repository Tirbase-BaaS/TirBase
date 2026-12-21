// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(all(feature = "native", feature = "test-hooks", feature = "failpoints"))]

use std::env;
use std::fs;
use std::path::PathBuf;

use serde_json::json;
use tirbase_core::api::{CoreHandle, DeploymentConfig, InitConfig};
use tirbase_core::contamination::incident::TaintSource;
use tirbase_core::crdt::dag::DagNode;

fn tmp_path(tag: &str) -> PathBuf {
    let mut p = env::temp_dir();
    p.push(format!("tirbase_cce_failclosed_{tag}.db"));
    p
}

fn cleanup(path: &PathBuf) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(format!("{}-wal", path.display()));
    let _ = fs::remove_file(format!("{}-shm", path.display()));
}

fn make_config(path: &PathBuf) -> InitConfig {
    InitConfig {
        storage_path: path.to_str().expect("utf8 path").to_string(),
        listen_addr: "/ip4/127.0.0.1/tcp/0".to_string(),
        deployment: DeploymentConfig::default(),
    }
}

#[tokio::test]
async fn tag_contamination_root_fails_closed_on_write_error() {
    let path = tmp_path("write");
    cleanup(&path);
    let handle = CoreHandle::init(make_config(&path)).await.expect("init");

    let first = handle
        .write("events", "evt-1", json!({"status": "initial"}))
        .await
        .expect("write");
    let root_delta_id = first.delta_id;

    {
        let mut cce = handle.test_cce().lock().expect("cce lock");
        cce.test_insert_dag_node(DagNode {
            delta_id: root_delta_id,
            payload: vec![],
            parent_ids: vec![],
            actor_id: b"actor".to_vec(),
            lamport: 1,
            schema_hash: [0u8; 32],
            compacted: false,
            delta_bytes: None,
            author_did: "did:key:z6MkTask".to_string(),
        })
        .expect("insert DAG node");

        // Inject a tag write failure.
        fail::cfg("fp_cce_tag_write", "return").unwrap();

        let res = cce.tag_contamination_root(
            root_delta_id,
            TaintSource::DeviceRevocation {
                revocation_delta_id: root_delta_id,
            },
        );
        assert!(res.is_err(), "injected write failure must return Err");

        // Remove injection.
        fail::remove("fp_cce_tag_write");

        // No partial tag state: dag node should have no Contaminated tag.
        let tags = cce.test_read_tags(root_delta_id);
        assert!(
            !tags
                .iter()
                .any(|t| matches!(t, tirbase_core::crdt::delta::DeltaTag::Contaminated { .. })),
            "no partial contaminated tag should remain after failed write"
        );
    }

    cleanup(&path);
}
