CREATE TABLE IF NOT EXISTS alerts (
    id             BIGSERIAL PRIMARY KEY,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    window_start   TIMESTAMPTZ NOT NULL,
    src_ip         INET NOT NULL,
    dst_ip         INET NOT NULL,
    dst_port       INTEGER NOT NULL CHECK (dst_port BETWEEN 0 AND 65535),
    protocol       TEXT NOT NULL,
    verdict        TEXT NOT NULL,
    attack_type    TEXT NOT NULL,
    confidence     DOUBLE PRECISION NOT NULL CHECK (confidence BETWEEN 0 AND 1.000001),
    anomaly_score  DOUBLE PRECISION NOT NULL,
    action         TEXT NOT NULL,
    action_status  TEXT NOT NULL,
    UNIQUE (window_start, src_ip, dst_ip, dst_port, protocol)
);
CREATE INDEX IF NOT EXISTS alerts_src_time ON alerts (src_ip, window_start DESC);
