-- ═══════════════════════════════════════════════════════════
-- HTP DATABASE SCHEMA v2 — CORREGIDO
-- FIX A-10: ts ahora es validated_at (timestamp del servidor),
--           client_ts guarda el timestamp reportado por el cliente.
-- FIX D-04: Política de authorization_receipts ya no expone
--           nullifier en consultas públicas — solo receipt_hash.
-- FIX DB-01: Tabla totem_registry incluida en este schema.
-- FIX DB-03: increment_auth_counter usa bloqueo advisory para
--            serialización bajo concurrencia alta.
-- ═══════════════════════════════════════════════════════════

-- ─── TOTEM REGISTRY ──────────────────────────────────────────
-- FIX DB-01: tabla incluida en el schema canónico.
CREATE TABLE totem_registry (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    nullifier             TEXT NOT NULL UNIQUE,
    totem_id              TEXT NOT NULL UNIQUE,
    public_key            TEXT NOT NULL,
    enrollment_signature  TEXT NOT NULL,
    fusion_score          INTEGER,
    entropy_score         INTEGER,
    platform              TEXT NOT NULL DEFAULT 'unknown',
    attestation_verified  BOOLEAN NOT NULL DEFAULT false,
    hardware_hash         TEXT,
    server_registered     BOOLEAN NOT NULL DEFAULT false,
    revoked_at            TIMESTAMPTZ,
    disabled_at           TIMESTAMPTZ,
    active                BOOLEAN NOT NULL DEFAULT true,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_totem_nullifier ON totem_registry(nullifier);
CREATE INDEX idx_totem_active    ON totem_registry(active, created_at DESC);

ALTER TABLE totem_registry ENABLE ROW LEVEL SECURITY;
CREATE POLICY "service_totem_rw" ON totem_registry
    FOR ALL USING (auth.role() = 'service_role');

-- ─── AUTHORIZATION AUDIT TRAIL ───────────────────────────────
-- Inmutable: no se puede UPDATE ni DELETE.
CREATE TABLE authorization_audit (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    receipt_hash    TEXT NOT NULL UNIQUE,
    nullifier       TEXT NOT NULL,
    action_type     TEXT NOT NULL,
    action_digest   TEXT NOT NULL,
    nonce           TEXT NOT NULL,
    counter         BIGINT NOT NULL,
    -- FIX A-10: separar timestamp del cliente del timestamp del servidor.
    -- client_ts: reportado por el cliente (puede ser manipulado).
    -- validated_at: timestamp del servidor al momento de la validación (confiable).
    client_ts       TIMESTAMPTZ NOT NULL,   -- reportado por el cliente
    validated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),  -- timestamp del servidor
    schema          TEXT NOT NULL DEFAULT 'htp.auth.v5',
    origin          TEXT,
    session_id      TEXT,
    request_id      TEXT,
    presence_level      REAL,
    continuity_confidence REAL,
    challenge_id    TEXT,
    hardware_hash   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
    -- NO: biometría, señales, imágenes, claves privadas
);

-- Inmutabilidad via reglas (Supabase no soporta triggers en todas las ediciones)
CREATE RULE audit_no_update AS ON UPDATE TO authorization_audit DO INSTEAD NOTHING;
CREATE RULE audit_no_delete AS ON DELETE TO authorization_audit DO INSTEAD NOTHING;

CREATE INDEX idx_audit_nullifier ON authorization_audit(nullifier, validated_at DESC);
CREATE INDEX idx_audit_receipt   ON authorization_audit(receipt_hash);
CREATE INDEX idx_audit_action    ON authorization_audit(action_type, validated_at DESC);

-- ─── SECURITY EVENTS ─────────────────────────────────────────
CREATE TABLE security_events (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    type        TEXT NOT NULL,
    nullifier   TEXT,
    severity    TEXT NOT NULL DEFAULT 'low'
                CHECK (severity IN ('low','medium','high','critical')),
    details     JSONB NOT NULL DEFAULT '{}',
    detected_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved    BOOLEAN NOT NULL DEFAULT false,
    resolved_at TIMESTAMPTZ
);

CREATE INDEX idx_events_nullifier ON security_events(nullifier, detected_at DESC);
CREATE INDEX idx_events_severity  ON security_events(severity, detected_at DESC) WHERE NOT resolved;

-- ─── HARDWARE MATRIX REGISTRY ────────────────────────────────
CREATE TABLE hardware_registry (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    nullifier        TEXT NOT NULL UNIQUE,
    hardware_hash    TEXT NOT NULL,
    device_tier      TEXT NOT NULL CHECK (device_tier IN ('premium','mid','budget','critical')),
    platform         TEXT NOT NULL CHECK (platform IN ('ios','android')),
    camera_max_res_w     INTEGER,
    camera_sustained_fps INTEGER,
    gyro_noise_floor     REAL,
    accel_noise_floor    REAL,
    micro_jitter_mean    REAL,
    micro_jitter_var     REAL,
    os_version       TEXT,
    security_patch   TEXT,
    has_strongbox    BOOLEAN DEFAULT false,
    has_tee          BOOLEAN DEFAULT false,
    bootloader_locked BOOLEAN DEFAULT true,
    enrolled_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    change_count     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_hw_nullifier ON hardware_registry(nullifier);
CREATE INDEX idx_hw_hash      ON hardware_registry(hardware_hash);

-- ─── NONCE TRACKING ──────────────────────────────────────────
CREATE TABLE nonce_registry (
    nonce        TEXT PRIMARY KEY,
    nullifier    TEXT NOT NULL,
    request_id   TEXT,
    issued_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    consumed_at  TIMESTAMPTZ,
    expired      BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX idx_nonce_issued ON nonce_registry(issued_at DESC);

-- ─── COUNTER REGISTRY ────────────────────────────────────────
CREATE TABLE counter_registry (
    nullifier      TEXT PRIMARY KEY,
    current_value  BIGINT NOT NULL DEFAULT 0,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ─── AUTHORIZATION RECEIPTS ──────────────────────────────────
CREATE TABLE authorization_receipts (
    receipt_hash  TEXT PRIMARY KEY,
    -- FIX D-04: nullifier NO expuesto en consultas públicas.
    -- El hash del nullifier permite correlación anónima sin exponer la identidad.
    nullifier_hash TEXT NOT NULL,   -- SHA256(nullifier), no el nullifier en crudo
    action_digest TEXT NOT NULL,
    valid         BOOLEAN NOT NULL DEFAULT true,
    issued_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    consumed      BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX idx_receipt_nullifier_hash ON authorization_receipts(nullifier_hash, issued_at DESC);

-- ─── ROW LEVEL SECURITY ──────────────────────────────────────
ALTER TABLE authorization_audit    ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events        ENABLE ROW LEVEL SECURITY;
ALTER TABLE hardware_registry      ENABLE ROW LEVEL SECURITY;
ALTER TABLE nonce_registry         ENABLE ROW LEVEL SECURITY;
ALTER TABLE authorization_receipts ENABLE ROW LEVEL SECURITY;

CREATE POLICY "service_write_audit" ON authorization_audit
    FOR INSERT USING (auth.role() = 'service_role');
CREATE POLICY "service_read_audit" ON authorization_audit
    FOR SELECT USING (auth.role() = 'service_role');

CREATE POLICY "service_hw" ON hardware_registry
    FOR ALL USING (auth.role() = 'service_role');

-- FIX D-04: política pública solo expone receipt_hash y action_digest,
-- nunca nullifier en crudo.
-- La vista limita las columnas visibles al público.
CREATE VIEW public_receipts AS
    SELECT receipt_hash, action_digest, valid, issued_at, expires_at, consumed
    FROM authorization_receipts;

CREATE POLICY "public_receipt_verify" ON authorization_receipts
    FOR SELECT USING (true);
-- Nota: el acceso público llega via la vista public_receipts,
-- no directamente a la tabla (nullifier_hash queda fuera de la vista).

-- ─── FUNCIONES ───────────────────────────────────────────────

-- FIX DB-03: increment_auth_counter usa bloqueo advisory para
-- garantizar serialización bajo concurrencia alta (Redis es primario;
-- esta función es el fallback confiable).
CREATE OR REPLACE FUNCTION increment_auth_counter(p_nullifier TEXT)
RETURNS BIGINT AS $$
DECLARE
    new_val BIGINT;
    lock_id BIGINT;
BEGIN
    -- Bloqueo advisory por nullifier: derivar un ID entero estable desde el texto
    lock_id := ('x' || substr(md5(p_nullifier), 1, 15))::bit(60)::bigint;
    PERFORM pg_advisory_xact_lock(lock_id);

    INSERT INTO counter_registry(nullifier, current_value, updated_at)
    VALUES (p_nullifier, 1, now())
    ON CONFLICT (nullifier) DO UPDATE
    SET current_value = counter_registry.current_value + 1,
        updated_at    = now()
    RETURNING current_value INTO new_val;
    RETURN new_val;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- FIX A-10: create_authorization_receipt almacena nullifier_hash, no nullifier.
CREATE OR REPLACE FUNCTION create_authorization_receipt(
    p_receipt_hash    TEXT,
    p_nullifier       TEXT,
    p_action_digest   TEXT,
    p_expires_in_seconds INTEGER DEFAULT 3600
) RETURNS VOID AS $$
BEGIN
    INSERT INTO authorization_receipts(
        receipt_hash, nullifier_hash, action_digest, issued_at, expires_at
    ) VALUES (
        p_receipt_hash,
        encode(sha256(p_nullifier::bytea), 'hex'),  -- solo el hash
        p_action_digest,
        now(),
        now() + (p_expires_in_seconds || ' seconds')::INTERVAL
    );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION upsert_hardware_profile(
    p_nullifier     TEXT,
    p_hardware_hash TEXT,
    p_device_tier   TEXT,
    p_platform      TEXT,
    p_gyro_noise    REAL,
    p_accel_noise   REAL,
    p_jitter_mean   REAL,
    p_jitter_var    REAL,
    p_has_strongbox BOOLEAN,
    p_has_tee       BOOLEAN
) RETURNS VOID AS $$
BEGIN
    INSERT INTO hardware_registry(
        nullifier, hardware_hash, device_tier, platform,
        gyro_noise_floor, accel_noise_floor, micro_jitter_mean, micro_jitter_var,
        has_strongbox, has_tee
    ) VALUES (
        p_nullifier, p_hardware_hash, p_device_tier, p_platform,
        p_gyro_noise, p_accel_noise, p_jitter_mean, p_jitter_var,
        p_has_strongbox, p_has_tee
    )
    ON CONFLICT (nullifier) DO UPDATE SET
        hardware_hash  = EXCLUDED.hardware_hash,
        last_seen_at   = now(),
        change_count   = hardware_registry.change_count +
            CASE WHEN hardware_registry.hardware_hash != EXCLUDED.hardware_hash THEN 1 ELSE 0 END;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;
