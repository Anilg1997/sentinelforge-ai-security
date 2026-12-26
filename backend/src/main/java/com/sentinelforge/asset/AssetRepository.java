package com.sentinelforge.asset;

import com.sentinelforge.common.json.Json;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class AssetRepository {

    private final JdbcClient jdbc;

    public AssetRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    /** Inserts an asset, or refreshes last_seen when it already exists. */
    public UUID upsertAsset(UUID projectId, String type, String value, String source, Map<String, Object> metadata) {
        return jdbc.sql("""
                INSERT INTO asset (id, project_id, asset_type, value, source, metadata)
                VALUES (:id, :pid, :type, :value, :source, CAST(:meta AS jsonb))
                ON CONFLICT (project_id, asset_type, value)
                DO UPDATE SET last_seen = now(), source = EXCLUDED.source, metadata = EXCLUDED.metadata
                RETURNING id
                """)
                .param("id", UUID.randomUUID())
                .param("pid", projectId)
                .param("type", type)
                .param("value", value)
                .param("source", source)
                .param("meta", Json.write(metadata == null ? Map.of() : metadata))
                .query(UUID.class)
                .single();
    }

    public List<Map<String, Object>> listAssets(String projectId, String type) {
        String sql = """
                SELECT id, asset_type, value, source, metadata, first_seen, last_seen
                FROM asset WHERE project_id = CAST(:pid AS uuid)
                """ + (type == null || type.isBlank() ? "" : " AND asset_type = :type ")
                + " ORDER BY asset_type, value";
        var spec = jdbc.sql(sql).param("pid", projectId);
        if (type != null && !type.isBlank()) {
            spec = spec.param("type", type.toUpperCase());
        }
        return spec.query((rs, n) -> Map.<String, Object>of(
                "id", rs.getObject("id", UUID.class),
                "type", rs.getString("asset_type"),
                "value", rs.getString("value"),
                "source", rs.getString("source"),
                "metadata", Json.read(rs.getString("metadata"), Map.class),
                "firstSeen", rs.getObject("first_seen", java.time.OffsetDateTime.class),
                "lastSeen", rs.getObject("last_seen", java.time.OffsetDateTime.class))).list();
    }

    public UUID findAssetId(UUID projectId, String type, String value) {
        return jdbc.sql("""
                SELECT id FROM asset WHERE project_id = :pid AND asset_type = :type AND value = :value
                """)
                .param("pid", projectId).param("type", type).param("value", value)
                .query(UUID.class).optional().orElse(null);
    }

    public UUID upsertEndpoint(UUID projectId, UUID assetId, String method, String path, String summary,
                               boolean authRequired, String source) {
        return jdbc.sql("""
                INSERT INTO endpoint (id, project_id, asset_id, method, path, summary, auth_required, source)
                VALUES (:id, :pid, :assetId, :method, :path, :summary, :auth, :source)
                ON CONFLICT (project_id, method, path)
                DO UPDATE SET summary = EXCLUDED.summary, auth_required = EXCLUDED.auth_required,
                              asset_id = EXCLUDED.asset_id, source = EXCLUDED.source
                RETURNING id
                """)
                .param("id", UUID.randomUUID())
                .param("pid", projectId)
                .param("assetId", assetId)
                .param("method", method)
                .param("path", path)
                .param("summary", summary)
                .param("auth", authRequired)
                .param("source", source)
                .query(UUID.class)
                .single();
    }

    public List<Map<String, Object>> listEndpoints(String projectId) {
        return jdbc.sql("""
                SELECT e.id, e.method, e.path, e.summary, e.auth_required, e.source, e.asset_id, a.value AS asset_value
                FROM endpoint e LEFT JOIN asset a ON a.id = e.asset_id
                WHERE e.project_id = CAST(:pid AS uuid)
                ORDER BY e.path, e.method
                """)
                .param("pid", projectId)
                .query((rs, n) -> {
                    Map<String, Object> row = new java.util.LinkedHashMap<>();
                    row.put("id", rs.getObject("id", UUID.class));
                    row.put("method", rs.getString("method"));
                    row.put("path", rs.getString("path"));
                    row.put("summary", rs.getString("summary"));
                    row.put("authRequired", rs.getBoolean("auth_required"));
                    row.put("source", rs.getString("source"));
                    row.put("assetId", rs.getObject("asset_id", UUID.class));
                    row.put("assetValue", rs.getString("asset_value"));
                    return row;
                })
                .list();
    }

    public void addRelation(UUID projectId, UUID fromAssetId, UUID toAssetId, String relation, String source) {
        if (fromAssetId == null || toAssetId == null || fromAssetId.equals(toAssetId)) {
            return;
        }
        jdbc.sql("""
                INSERT INTO asset_relation (id, project_id, from_asset_id, to_asset_id, relation, source)
                VALUES (:id, :pid, :from, :to, :rel, :source)
                ON CONFLICT (project_id, from_asset_id, to_asset_id, relation) DO NOTHING
                """)
                .param("id", UUID.randomUUID()).param("pid", projectId)
                .param("from", fromAssetId).param("to", toAssetId)
                .param("rel", relation).param("source", source).update();
    }

    public List<Map<String, Object>> listRelations(String projectId) {
        return jdbc.sql("""
                SELECT r.relation, r.source, fa.value AS from_value, fa.asset_type AS from_type,
                       ta.value AS to_value, ta.asset_type AS to_type
                FROM asset_relation r
                JOIN asset fa ON fa.id = r.from_asset_id
                JOIN asset ta ON ta.id = r.to_asset_id
                WHERE r.project_id = CAST(:pid AS uuid)
                ORDER BY fa.value, r.relation
                """)
                .param("pid", projectId)
                .query((rs, n) -> Map.<String, Object>of(
                        "from", rs.getString("from_value"),
                        "fromType", rs.getString("from_type"),
                        "relation", rs.getString("relation"),
                        "to", rs.getString("to_value"),
                        "toType", rs.getString("to_type"),
                        "source", rs.getString("source"))).list();
    }
}
