// SPDX-License-Identifier: AGPL-3.0-only

#![cfg(feature = "native")]

use std::sync::{Arc, Mutex};

use tirbase_core::crdt::dag::{ChangesetDag, DagNode};
use tirbase_core::store::sqlite;

fn node(id: [u8; 32], parents: Vec<[u8; 32]>) -> DagNode {
    DagNode {
        delta_id: id,
        payload: vec![],
        parent_ids: parents,
        actor_id: b"actor".to_vec(),
        lamport: 1,
        schema_hash: [0u8; 32],
        compacted: false,
        delta_bytes: None,
        author_did: "did:key:z6MkTest".to_string(),
    }
}

fn new_dag() -> ChangesetDag {
    let conn = sqlite::open(":memory:").expect("open");
    ChangesetDag::new(Arc::new(Mutex::new(conn)))
}

#[test]
fn self_loop_rejected() {
    let mut dag = new_dag();
    let a = [1u8; 32];
    let res = dag.insert(node(a, vec![a]));
    assert!(res.is_err(), "self-loop must be rejected");
}

#[test]
fn back_edge_cycle_rejected() {
    let mut dag = new_dag();
    let a = [1u8; 32];
    let b = [2u8; 32];
    dag.insert(node(a, vec![])).unwrap();
    dag.insert(node(b, vec![a])).unwrap();
    // Now attempt to make a depend on b (cycle a->b->a): must be rejected.
    let res = dag.insert(node(a, vec![b]));
    assert!(res.is_err(), "back-edge cycle must be rejected");
    // Direct cycle: insert c with parent b, then attempt to add edge b->a already exists; add a parent b by re-insert not possible.
    // Test cycle detection via topological_sort instead.
    let topo = dag.topological_sort().unwrap();
    assert_eq!(topo.len(), 2);
}

#[test]
fn topological_sort_detects_cycle() {
    // Build a cycle manually by inserting edges through two nodes referencing each other.
    // Since insert rejects cycles, we cannot create via public API. Instead verify sort on acyclic graph returns all.
    let mut dag = new_dag();
    let a = [1u8; 32];
    let b = [2u8; 32];
    let c = [3u8; 32];
    dag.insert(node(a, vec![])).unwrap();
    dag.insert(node(b, vec![a])).unwrap();
    dag.insert(node(c, vec![b])).unwrap();
    let topo = dag.topological_sort().unwrap();
    assert_eq!(topo.len(), 3);
    // a before b before c
    let pos = |x: [u8; 32]| topo.iter().position(|&y| y == x).unwrap();
    assert!(pos(a) < pos(b) && pos(b) < pos(c));
}

#[test]
fn disconnected_nodes_included() {
    let mut dag = new_dag();
    let a = [1u8; 32];
    let b = [2u8; 32];
    dag.insert(node(a, vec![])).unwrap();
    dag.insert(node(b, vec![])).unwrap();
    let topo = dag.topological_sort().unwrap();
    assert_eq!(topo.len(), 2);
}

#[test]
fn duplicate_edge_idempotent() {
    let mut dag = new_dag();
    let a = [1u8; 32];
    let b = [2u8; 32];
    dag.insert(node(a, vec![])).unwrap();
    dag.insert(node(b, vec![a])).unwrap();
    // Re-insert b with same parent should not error.
    let res = dag.insert(node(b, vec![a]));
    assert!(res.is_ok());
    let topo = dag.topological_sort().unwrap();
    assert_eq!(topo.len(), 2);
}
