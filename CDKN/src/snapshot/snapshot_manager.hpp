// Lưu snapshot và so sánh thay đổi
#pragma once

#include <fstream>
#include <set>
#include "graph/knowledge_graph.hpp"

class SnapshotManager {
public:
    static void save_snapshot(const std::string& snapshot_path, const KnowledgeGraph& kg, bool incomplete = false) {
        json snap;
        snap["timestamp"] = Utils::now_iso();
        snap["incomplete"] = incomplete;
        snap["graph"] = kg.to_json();
        std::ofstream ofs(snapshot_path);
        ofs << snap.dump(2);
    }

    static bool is_incomplete_snapshot(const std::string& path) {
        std::ifstream ifs(path);
        if (!ifs.is_open()) return true;
        try {
            json j = json::parse(ifs);
            return !j.is_object() || !j.contains("graph") || j.value("incomplete", false);
        } catch (const std::exception&) {
            return true;
        }
    }

    // Giữ lại first_seen của các node và cạnh đã từng xuất hiện ở snapshot mốc
    static void preserve_first_seen(const std::string& old_path, KnowledgeGraph& kg) {
        std::ifstream ifs(old_path);
        if (!ifs.is_open()) return;
        try {
            json j_old = json::parse(ifs);
            if (!j_old.is_object() || !j_old.contains("graph") || !j_old["graph"].is_object()) return;
            if (j_old["graph"].contains("nodes") && j_old["graph"]["nodes"].is_array()) {
                for (const auto& n : j_old["graph"]["nodes"]) {
                    if (!n.is_object()) continue;
                    std::string id = n.value("id", "");
                    std::string fs = n.value("first_seen", "");
                    auto it = kg.nodes.find(id);
                    if (it != kg.nodes.end() && !fs.empty()) it->second.first_seen = fs;
                }
            }
            if (j_old["graph"].contains("edges") && j_old["graph"]["edges"].is_array()) {
                std::map<std::string, std::string> edge_fs;
                for (const auto& e : j_old["graph"]["edges"]) {
                    if (!e.is_object()) continue;
                    std::string key = e.value("from", "") + "->" + e.value("relation", "") + "->" + e.value("to", "");
                    std::string fs = e.value("first_seen", "");
                    if (!fs.empty()) edge_fs[key] = fs;
                }
                for (auto& e : kg.edges) {
                    std::string key = e.from + "->" + relation_type_to_string(e.relation) + "->" + e.to;
                    auto it = edge_fs.find(key);
                    if (it != edge_fs.end()) e.first_seen = it->second;
                }
            }
        } catch (const std::exception&) {
            // Snapshot cũ hỏng thì bỏ qua, không làm gián đoạn quá trình xuất báo cáo
        }
    }

    static json compute_diff_from_graph(const std::string& old_path, const json& new_graph) {
        std::ifstream f_old(old_path);
        json diff = {
            {"added_nodes", json::array()},
            {"removed_nodes", json::array()},
            {"risk_changes", json::array()},
            {"relationship_changes", json::array()}
        };
        if (!f_old.is_open()) {
            diff["note"] = "Missing previous snapshot for comparison.";
            return diff;
        }

        json j_old;
        try {
            j_old = json::parse(f_old);
            if (!j_old.is_object() || !j_old.contains("graph") ||
                !j_old["graph"].contains("nodes") || !j_old["graph"].contains("edges")) {
                diff["note"] = "Snapshot cũ không đúng định dạng, bỏ qua so sánh.";
                return diff;
            }
        } catch (const std::exception& ex) {
            diff["note"] = std::string("Snapshot cũ bị hỏng, bỏ qua so sánh: ") + ex.what();
            return diff;
        }

        if (j_old.value("incomplete", false)) {
            diff["note"] = "Snapshot mốc trước chưa đầy đủ dữ liệu; thay đổi có thể không chính xác.";
        }

        std::map<std::string, json> old_nodes, new_nodes;
        for (const auto& n : j_old["graph"]["nodes"]) old_nodes[n["id"].get<std::string>()] = n;
        for (const auto& n : new_graph["nodes"]) new_nodes[n["id"].get<std::string>()] = n;

        for (const auto& [id, n] : new_nodes) {
            if (!old_nodes.count(id)) {
                diff["added_nodes"].push_back({{"id", id}, {"type", n["type"]}, {"label", n["label"]}});
            } else {
                const auto& prev = old_nodes[id];
                if (prev.value("risk_level", "LOW") != n.value("risk_level", "LOW") ||
                    prev.value("risk_score", 0) != n.value("risk_score", 0)) {
                    diff["risk_changes"].push_back({
                        {"id", id},
                        {"label", n["label"]},
                        {"old_score", prev.value("risk_score", 0)},
                        {"new_score", n.value("risk_score", 0)},
                        {"old_level", prev.value("risk_level", "LOW")},
                        {"new_level", n.value("risk_level", "LOW")}
                    });
                }
            }
        }

        for (const auto& [id, n] : old_nodes) {
            if (!new_nodes.count(id)) {
                diff["removed_nodes"].push_back({{"id", id}, {"type", n["type"]}, {"label", n["label"]}});
            }
        }

        std::set<std::string> old_edges, new_edges;
        for (const auto& e : j_old["graph"]["edges"]) {
            old_edges.insert(e["from"].get<std::string>() + "->" + e["relation"].get<std::string>() + "->" + e["to"].get<std::string>());
        }
        for (const auto& e : new_graph["edges"]) {
            std::string ek = e["from"].get<std::string>() + "->" + e["relation"].get<std::string>() + "->" + e["to"].get<std::string>();
            new_edges.insert(ek);
            if (!old_edges.count(ek)) {
                diff["relationship_changes"].push_back({{"change", "ADDED"}, {"edge", ek}});
            }
        }
        for (const auto& ek : old_edges) {
            if (!new_edges.count(ek)) {
                diff["relationship_changes"].push_back({{"change", "REMOVED"}, {"edge", ek}});
            }
        }

        return diff;
    }

    static json compute_diff(const std::string& old_path, const std::string& new_path) {
        std::ifstream f_new(new_path);
        if (!f_new.is_open()) {
            return {
                {"added_nodes", json::array()},
                {"removed_nodes", json::array()},
                {"risk_changes", json::array()},
                {"relationship_changes", json::array()},
                {"note", "Missing current snapshot for comparison."}
            };
        }
        try {
            json j_new = json::parse(f_new);
            return compute_diff_from_graph(old_path, j_new.at("graph"));
        } catch (const std::exception& ex) {
            return {
                {"added_nodes", json::array()},
                {"removed_nodes", json::array()},
                {"risk_changes", json::array()},
                {"relationship_changes", json::array()},
                {"note", std::string("Snapshot hiện tại bị hỏng: ") + ex.what()}
            };
        }
    }
};
