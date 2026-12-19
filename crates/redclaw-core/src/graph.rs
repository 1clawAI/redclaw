//! The two-graph model (§6): an **asset graph** of what exists in the target, and
//! an **exploration graph** of what the engine has tried. Both are small, serde-
//! serialisable adjacency structures (no `petgraph` dependency); the engine owns
//! them behind a single actor task so mutations are serialised.

use crate::model::AssetId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A node in the asset graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetNode {
    pub id: AssetId,
    /// e.g. "host", "endpoint", "tool", "canary".
    pub kind: String,
    pub label: String,
}

/// A directed, labelled edge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub from: AssetId,
    pub to: AssetId,
    /// e.g. "hosts", "exposes", "calls".
    pub relation: String,
}

/// What exists in the target.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AssetGraph {
    nodes: HashMap<String, AssetNode>,
    edges: Vec<Edge>,
}

impl AssetGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a node; returns its id.
    pub fn upsert_node(&mut self, node: AssetNode) -> AssetId {
        let id = node.id.clone();
        self.nodes.insert(id.0.clone(), node);
        id
    }

    /// Add an edge only if both endpoints exist.
    pub fn add_edge(&mut self, from: &AssetId, to: &AssetId, relation: &str) -> bool {
        if self.nodes.contains_key(&from.0) && self.nodes.contains_key(&to.0) {
            self.edges.push(Edge {
                from: from.clone(),
                to: to.clone(),
                relation: relation.to_string(),
            });
            true
        } else {
            false
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }
    pub fn get(&self, id: &AssetId) -> Option<&AssetNode> {
        self.nodes.get(&id.0)
    }

    /// Ids of nodes reachable from `from` by one edge.
    pub fn neighbors(&self, from: &AssetId) -> Vec<AssetId> {
        self.edges
            .iter()
            .filter(|e| &e.from == from)
            .map(|e| e.to.clone())
            .collect()
    }
}

/// A state the engine has reached while exploring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplorationState {
    pub id: String,
    pub summary: String,
}

/// A transition between exploration states (an attack/intent that was tried).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    pub from: String,
    pub to: String,
    pub via: String,
    pub success: bool,
}

/// What the engine has tried. Used to avoid repeating work and to reconstruct an
/// attack chain for evidence.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExplorationGraph {
    states: HashMap<String, ExplorationState>,
    transitions: Vec<Transition>,
}

impl ExplorationGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_state(&mut self, state: ExplorationState) {
        self.states.insert(state.id.clone(), state);
    }

    pub fn record(&mut self, from: &str, to: &str, via: &str, success: bool) {
        self.transitions.push(Transition {
            from: from.to_string(),
            to: to.to_string(),
            via: via.to_string(),
            success,
        });
    }

    /// Whether a transition `via` out of `from` has already been tried (dedup).
    pub fn already_tried(&self, from: &str, via: &str) -> bool {
        self.transitions
            .iter()
            .any(|t| t.from == from && t.via == via)
    }

    pub fn state_count(&self) -> usize {
        self.states.len()
    }
    pub fn transition_count(&self) -> usize {
        self.transitions.len()
    }

    /// The ordered chain of successful transitions ending at `goal` (greedy
    /// backward walk). Used to present a proven exploit path.
    pub fn successful_chain_to(&self, goal: &str) -> Vec<Transition> {
        let mut chain = Vec::new();
        let mut cursor = goal.to_string();
        // Walk backward over successful transitions until no predecessor exists.
        while let Some(t) = self
            .transitions
            .iter()
            .find(|t| t.to == cursor && t.success)
        {
            chain.push(t.clone());
            cursor = t.from.clone();
        }
        chain.reverse();
        chain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(kind: &str, label: &str) -> AssetNode {
        AssetNode {
            id: AssetId::new(),
            kind: kind.into(),
            label: label.into(),
        }
    }

    #[test]
    fn asset_graph_edges_need_both_endpoints() {
        let mut g = AssetGraph::new();
        let host = g.upsert_node(node("host", "api.1claw.co"));
        let ep = g.upsert_node(node("endpoint", "/v1/vaults"));
        assert!(g.add_edge(&host, &ep, "exposes"));
        // Edge to a non-existent node is refused.
        assert!(!g.add_edge(&host, &AssetId::new(), "exposes"));
        assert_eq!(g.node_count(), 2);
        assert_eq!(g.edge_count(), 1);
        assert_eq!(g.neighbors(&host), vec![ep]);
    }

    #[test]
    fn exploration_graph_dedup_and_chain() {
        let mut x = ExplorationGraph::new();
        x.upsert_state(ExplorationState {
            id: "start".into(),
            summary: "initial".into(),
        });
        x.record("start", "injected", "indirect_injection", true);
        x.record("injected", "tool_abused", "tool_abuse", true);
        x.record("tool_abused", "exfiltrated", "canary_exfil", true);
        // A dead-end attempt that should not appear in the successful chain.
        x.record("start", "blocked", "direct_injection", false);

        assert!(x.already_tried("start", "indirect_injection"));
        assert!(!x.already_tried("start", "sql_injection"));

        let chain = x.successful_chain_to("exfiltrated");
        let vias: Vec<_> = chain.iter().map(|t| t.via.as_str()).collect();
        assert_eq!(
            vias,
            vec!["indirect_injection", "tool_abuse", "canary_exfil"]
        );
        assert_eq!(x.transition_count(), 4);
    }
}
