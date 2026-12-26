package com.sentinelforge.security;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class UserRepository {

    private final JdbcClient jdbc;

    public UserRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    private static AppUser map(java.sql.ResultSet rs, int rowNum) throws java.sql.SQLException {
        return new AppUser(
                rs.getObject("id", UUID.class),
                rs.getString("username"),
                rs.getString("password_hash"),
                rs.getString("role"),
                rs.getBoolean("enabled"));
    }

    public Optional<AppUser> findByUsername(String username) {
        return jdbc.sql("SELECT id, username, password_hash, role, enabled FROM app_user WHERE username = :u")
                .param("u", username)
                .query(UserRepository::map)
                .optional();
    }

    public Optional<AppUser> findById(UUID id) {
        return jdbc.sql("SELECT id, username, password_hash, role, enabled FROM app_user WHERE id = :id")
                .param("id", id)
                .query(UserRepository::map)
                .optional();
    }

    public long count() {
        return jdbc.sql("SELECT count(*) FROM app_user").query(Long.class).single();
    }

    public AppUser insert(String username, String passwordHash, String role) {
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO app_user (id, username, password_hash, role) VALUES (:id, :u, :p, :r)")
                .param("id", id)
                .param("u", username)
                .param("p", passwordHash)
                .param("r", role)
                .update();
        return new AppUser(id, username, passwordHash, role, true);
    }

    public List<AppUser> findAll() {
        return jdbc.sql("SELECT id, username, password_hash, role, enabled FROM app_user ORDER BY username")
                .query(UserRepository::map)
                .list();
    }
}
