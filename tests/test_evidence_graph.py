"""
Tests for the Evidence Graph (Part 20 of the Intelligence Layer).
"""
from __future__ import annotations

import pytest

from webshield.core.confidence_framework import ConfidenceFramework, EvidenceType
from webshield.core.evidence_collection import EvidenceCollector
from webshield.core.evidence_graph import EdgeType, EvidenceGraph, NodeType


class TestNodeEdgeUpsert:
    def test_add_node_is_idempotent(self):
        g = EvidenceGraph()
        g.add_node("tech:wp", NodeType.TECHNOLOGY, "WordPress", version="6.1")
        g.add_node("tech:wp", NodeType.TECHNOLOGY, "WordPress", version="6.2")
        assert len(g.nodes_by_type(NodeType.TECHNOLOGY)) == 1
        assert g.get_node("tech:wp").attributes["version"] == "6.2"

    def test_add_edge_auto_creates_nodes(self):
        g = EvidenceGraph()
        g.add_edge("a", "b", EdgeType.DEPENDS_ON)
        assert g.has_node("a") and g.has_node("b")

    def test_duplicate_edges_merge_weight_and_note(self):
        g = EvidenceGraph()
        g.add_edge("a", "b", EdgeType.DEPENDS_ON, note="first", weight=0.5)
        g.add_edge("a", "b", EdgeType.DEPENDS_ON, note="second", weight=0.9)
        edges = g.edges_of("a", direction="out")
        assert len(edges) == 1
        assert edges[0].weight == 0.9
        assert "first" in edges[0].note and "second" in edges[0].note

    def test_undirected_edge_type_creates_reverse(self):
        g = EvidenceGraph()
        g.add_edge("asset:a", "asset:b", EdgeType.SAME_ORIGIN_AS)
        assert any(e.target_id == "asset:b" for e in g.edges_of("asset:a", direction="out"))
        assert any(e.target_id == "asset:a" for e in g.edges_of("asset:b", direction="out"))


class TestTypedConvenience:
    def test_endpoint_technology_finding_chain(self):
        g = EvidenceGraph()
        g.add_endpoint("https://t/admin", "GET", category="admin")
        g.add_technology("WordPress", category="cms", version="6.2")
        g.link_endpoint_to_technology("https://t/admin", "WordPress")
        g.add_finding("F1", "SQLi in admin search", severity="High")
        g.link_finding_to_endpoint("F1", "https://t/admin")

        endpoint_node = g.get_node("endpoint:GET:https://t/admin")
        assert endpoint_node is not None
        techs = g.neighbors("endpoint:GET:https://t/admin", type=EdgeType.USES_TECHNOLOGY)
        assert techs[0].label == "WordPress"

    def test_add_parameter_links_to_endpoint(self):
        g = EvidenceGraph()
        g.add_endpoint("https://t/search", "GET")
        g.add_parameter("https://t/search", "q", location="query", data_type="string")
        params = g.nodes_by_type(NodeType.PARAMETER)
        assert len(params) == 1
        assert params[0].label == "q"


class TestPathfinding:
    def setup_graph(self):
        g = EvidenceGraph()
        g.add_finding("F1", "SQLi", severity="High")
        g.add_endpoint("https://t/admin", "GET")
        g.add_asset("t.example.com")
        g.link_finding_to_endpoint("F1", "https://t/admin")
        g.link_endpoint_to_asset("https://t/admin", "t.example.com")
        return g

    def test_shortest_path_found(self):
        g = self.setup_graph()
        path = g.shortest_path("finding:F1", "asset:t.example.com")
        assert path is not None
        assert path.nodes[0] == "finding:F1"
        assert path.nodes[-1] == "asset:t.example.com"
        assert path.length == 2

    def test_shortest_path_none_when_unreachable(self):
        g = self.setup_graph()
        g.add_node("isolated", NodeType.ASSET, "isolated")
        assert g.shortest_path("finding:F1", "isolated") is None

    def test_find_paths_respects_max_depth(self):
        g = self.setup_graph()
        paths = g.find_paths("finding:F1", "asset:t.example.com", max_depth=1)
        assert paths == []  # 2 hops needed, depth capped at 1
        paths = g.find_paths("finding:F1", "asset:t.example.com", max_depth=5)
        assert len(paths) == 1

    def test_attack_step_chain(self):
        g = EvidenceGraph()
        g.add_node("step:recon", NodeType.ATTACK_STEP, "recon")
        g.add_node("step:auth_bypass", NodeType.ATTACK_STEP, "auth bypass")
        g.add_node("step:privesc", NodeType.ATTACK_STEP, "privilege escalation")
        g.link_attack_step("step:recon", "step:auth_bypass")
        g.link_attack_step("step:auth_bypass", "step:privesc")
        path = g.shortest_path("step:recon", "step:privesc", edge_types=[EdgeType.ENABLES])
        assert path.length == 2

    def test_connected_component(self):
        g = self.setup_graph()
        g.add_node("isolated", NodeType.ASSET, "isolated")
        component = g.connected_component("finding:F1")
        assert "asset:t.example.com" in component
        assert "isolated" not in component


class TestInference:
    def test_co_located_findings_get_corroborates_edge(self):
        g = EvidenceGraph()
        g.add_endpoint("https://t/admin", "GET")
        g.add_finding("F1", "SQLi", severity="High")
        g.add_finding("F2", "XSS", severity="Medium")
        g.link_finding_to_endpoint("F1", "https://t/admin")
        g.link_finding_to_endpoint("F2", "https://t/admin")
        added = g.infer_relationships()
        assert added == 1
        neighbors = g.neighbors("finding:F1", type=EdgeType.CORROBORATES, direction="both")
        assert any(n.id == "finding:F2" for n in neighbors)


class TestIngestion:
    def test_ingest_confidence_framework(self):
        cf = ConfidenceFramework()
        cf.add_evidence("F1", EvidenceType.REFLECTION, "reflected payload", strength=0.8)
        cf.add_evidence("F1", EvidenceType.ERROR_MESSAGE, "sql error leaked", strength=0.7)
        g = EvidenceGraph()
        added = g.ingest_confidence_framework(cf)
        assert added >= 2
        assert g.has_node("finding:F1")
        evidence_nodes = g.neighbors("finding:F1", type=EdgeType.SUPPORTED_BY)
        assert len(evidence_nodes) == 2

    def test_ingest_evidence_bundle(self):
        ec = EvidenceCollector()
        ec.capture_note("F1", "manual observation")
        ec.capture_log("F1", "scan started")
        bundle = ec.get_bundle("F1")
        g = EvidenceGraph()
        count = g.ingest_evidence_bundle(bundle)
        assert count == 2
        assert len(g.neighbors("finding:F1", type=EdgeType.SUPPORTED_BY)) == 2


class TestRankingAndExport:
    def test_most_connected_nodes(self):
        g = EvidenceGraph()
        g.add_endpoint("https://t/admin", "GET")
        for i in range(3):
            fid = f"F{i}"
            g.add_finding(fid, f"finding {i}")
            g.link_finding_to_endpoint(fid, "https://t/admin")
        hubs = g.most_connected_nodes(1, type=NodeType.ENDPOINT)
        assert hubs[0][0].label == "https://t/admin"
        assert hubs[0][1] == 3

    def test_to_dict_and_to_dot_roundtrip(self):
        g = EvidenceGraph()
        g.add_finding("F1", "SQLi")
        g.add_endpoint("https://t/x", "GET")
        g.link_finding_to_endpoint("F1", "https://t/x")
        d = g.to_dict()
        assert d["node_count"] == 2
        assert d["edge_count"] == 1
        dot = g.to_dot()
        assert dot.startswith("digraph EvidenceGraph {")
        assert "->" in dot

    def test_stats(self):
        g = EvidenceGraph()
        g.add_finding("F1", "SQLi")
        g.add_technology("nginx")
        stats = g.stats()
        assert stats["node_count"] == 2
        assert stats["nodes_by_type"]["finding"] == 1
        assert stats["nodes_by_type"]["technology"] == 1
