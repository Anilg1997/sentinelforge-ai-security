-- Runs once on first start of the PostgreSQL container (as the database owner).
-- pgvector is required for semantic retrieval in the AI/RAG module.
CREATE EXTENSION IF NOT EXISTS vector;
