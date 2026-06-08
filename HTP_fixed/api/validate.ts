import { createClient } from "@supabase/supabase-js";
import { Redis } from "@upstash/redis";
import { verifyEcdsaP256, sha256Hex, generateId } from "./_lib/crypto.js";
import { parseAndCanonicalize } from "./_lib/rfc8785.js";
import { jsonResponse } from "./_lib/security.js";

export const config = { runtime: "edge" };

const TIMESTAMP_DRIFT_MS = 30_000;

// FIX D-01: guard explícito sobre env vars críticas.
// Retorna 503 con mensaje genérico — no filtra nombres de variables al cliente.
function requireEnv(name: string): string {
  const val = process.env[name];
  if (!val) throw new Error("missing_env");
  return val;
}

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") return jsonResponse({ error: "method_not_allowed" }, 405);

  // FIX D-01: fail-fast en env vars antes de procesar el cuerpo
  let supabaseUrl: string, serviceRoleKey: string, redisUrl: string, redisToken: string;
  try {
    supabaseUrl    = requireEnv("SUPABASE_URL");
    serviceRoleKey = requireEnv("SUPABASE_SERVICE_ROLE_KEY");
    redisUrl       = requireEnv("UPSTASH_REDIS_REST_URL");
    redisToken     = requireEnv("UPSTASH_REDIS_REST_TOKEN");
  } catch {
    return jsonResponse({ error: "server_configuration_error" }, 503);
  }

  let body: any;
  try { body = await req.json(); } catch { return jsonResponse({ error: "invalid_json" }, 400); }

  const envelopeRaw = body?.envelope?.toString();
  const signature   = body?.signature?.toString();
  if (!envelopeRaw || !signature)
    return jsonResponse({ error: "envelope and signature required" }, 400);

  let canonical: string;
  try { canonical = parseAndCanonicalize(envelopeRaw); }
  catch { return jsonResponse({ error: "invalid_envelope" }, 400); }

  let envelope: any;
  try { envelope = JSON.parse(canonical); }
  catch { return jsonResponse({ error: "invalid_envelope" }, 400); }

  const {
    action, action_digest, counter, domain, nonce, nullifier,
    target, ts, hardware_hash, presence_level, continuity_confidence,
    origin, request_id, session_id,
  } = envelope;

  if (!action || !action_digest || counter === undefined ||
      !domain || !nonce || !nullifier || !target || !ts) {
    return jsonResponse({ error: "missing_required_envelope_fields" }, 400);
  }

  // FIX A-10: capturar el timestamp del servidor inmediatamente al procesar la solicitud.
  // Este valor se almacenará como validated_at en el audit trail — es confiable.
  // ts (del cliente) se almacena por separado como client_ts.
  const serverNow = Date.now();
  if (Math.abs(serverNow - ts) > TIMESTAMP_DRIFT_MS)
    return jsonResponse({ error: "timestamp_out_of_range" }, 400);

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const redis = new Redis({ url: redisUrl, token: redisToken });

  const nonceOwner = await redis.getdel(`nonce:${nonce}`);
  if (!nonceOwner) return jsonResponse({ error: "nonce_invalid_or_consumed" }, 403);
  if (nonceOwner !== nullifier) return jsonResponse({ error: "nonce_owner_mismatch" }, 403);

  // ── Counter verification (atomic INCR) ──────────────────────────
  // Verificación estricta (±0). Ver comentario extendido en validate.ts original.
  // Si hay race condition, el cliente debe re-solicitar nonce + counter y re-firmar.
  const serverCounter = await redis.incr(`counter:${nullifier}`);
  if (counter !== serverCounter) {
    await redis.decr(`counter:${nullifier}`);
    return jsonResponse(
      { error: "counter_mismatch", expected: serverCounter, received: counter },
      403,
    );
  }

  const { data: totem } = await supabase
    .from("totem_registry")
    .select("nullifier, public_key, revoked_at, disabled_at, active")
    .eq("nullifier", nullifier)
    .maybeSingle();

  if (!totem) return jsonResponse({ error: "nullifier_not_found" }, 404);
  if (totem.revoked_at || totem.disabled_at || totem.active === false)
    return jsonResponse({ error: "totem_inactive" }, 403);

  // Hardware hash change detection (no bloquea; registra evento de seguridad)
  if (hardware_hash) {
    const { data: hw } = await supabase
      .from("hardware_registry")
      .select("hardware_hash")
      .eq("nullifier", nullifier)
      .maybeSingle();
    if (hw && hw.hardware_hash !== hardware_hash) {
      await supabase.from("security_events").insert({
        id:         generateId(),
        type:       "hardware_hash_change",
        nullifier,
        severity:   "high",
        details:    { old: hw.hardware_hash, new: hardware_hash },
      }).catch(() => {});
    }
  }

  const sigValid = await verifyEcdsaP256(totem.public_key, canonical, signature);
  if (!sigValid) return jsonResponse({ error: "invalid_signature" }, 403);

  const receiptHash = sha256Hex(`${nullifier}:${nonce}:${counter}:${ts}:${signature}`);

  // FIX A-10: audit trail distingue client_ts (reportado por cliente)
  // de validated_at (timestamp del servidor al momento de la validación).
  // El schema v2 tiene ambas columnas; la columna validated_at tiene DEFAULT now()
  // pero se pasa explícitamente para mayor claridad.
  const { error: auditError } = await supabase.from("authorization_audit").insert({
    receipt_hash:            receiptHash,
    nullifier,
    action_type:             action,
    action_digest,
    nonce,
    counter,
    client_ts:               new Date(ts).toISOString(),       // del cliente
    validated_at:            new Date(serverNow).toISOString(), // del servidor
    origin:                  origin      ?? null,
    session_id:              session_id  ?? null,
    request_id:              request_id  ?? null,
    presence_level:          presence_level      ?? null,
    continuity_confidence:   continuity_confidence ?? null,
    hardware_hash:           hardware_hash ?? null,
  });

  if (auditError) return jsonResponse({ error: "audit_insert_failed" }, 500);

  // FIX D-04: la respuesta no expone el nullifier en crudo en contextos públicos.
  // Aquí sí se devuelve al cliente autenticado (que ya conoce su propio nullifier),
  // pero nunca debe incluirse en receipts/eventos públicos sin hash previo.
  return jsonResponse({ ok: true, receipt_hash: receiptHash, nullifier, counter });
}
