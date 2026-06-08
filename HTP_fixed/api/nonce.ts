// FIX A-05: El endpoint de nonce ahora verifica posesión del hardware key
// antes de emitir un nonce, y aplica rate limiting por nullifier.
//
// Flujo corregido:
//   1. Cliente solicita un "pre-nonce" challenge (GET /api/v1/nonce/challenge)
//   2. Servidor emite un challenge aleatorio de 32 bytes con TTL de 10 s
//   3. Cliente firma el challenge con su clave privada (StrongBox/SecureEnclave)
//   4. Cliente envía {nullifier, challengeId, challengeSignature} (POST /api/v1/nonce)
//   5. Servidor verifica la firma contra la clave pública registrada
//   6. Si válida, emite el nonce de autorización
//
// Sin posesión de la clave privada (que NUNCA sale del hardware), es imposible
// obtener un nonce válido para un nullifier ajeno.

import { createClient } from "@supabase/supabase-js";
import { Redis } from "@upstash/redis";
import { verifyEcdsaP256, sha256Hex, generateId } from "./_lib/crypto.js";
import { jsonResponse } from "./_lib/security.js";
import { webcrypto } from "crypto";

export const config = { runtime: "edge" };

const NONCE_TTL_SECONDS      = 60;
const CHALLENGE_TTL_SECONDS  = 15;
const MAX_NONCES_PER_MINUTE  = 5;   // Rate limit por nullifier

function requireEnv(name: string): string {
  const val = process.env[name];
  if (!val) throw new Error("missing_env");
  return val;
}

export default async function handler(req: Request): Promise<Response> {
  let supabaseUrl: string, serviceRoleKey: string, redisUrl: string, redisToken: string;
  try {
    supabaseUrl    = requireEnv("SUPABASE_URL");
    serviceRoleKey = requireEnv("SUPABASE_SERVICE_ROLE_KEY");
    redisUrl       = requireEnv("UPSTASH_REDIS_REST_URL");
    redisToken     = requireEnv("UPSTASH_REDIS_REST_TOKEN");
  } catch {
    return jsonResponse({ error: "server_configuration_error" }, 503);
  }

  const url    = new URL(req.url);
  const method = req.method.toUpperCase();

  // ── GET /api/v1/nonce/challenge — emite un challenge aleatorio ──────────────
  if (method === "GET" && url.pathname.endsWith("/challenge")) {
    const nullifier = url.searchParams.get("nullifier")?.trim() ?? "";
    if (!/^[0-9a-f]{64}$/.test(nullifier))
      return jsonResponse({ error: "nullifier must be 64 hex lowercase chars" }, 400);

    const redis = new Redis({ url: redisUrl, token: redisToken });

    // Rate limit: max MAX_NONCES_PER_MINUTE por nullifier por minuto
    const rlKey   = `nonce_rl:${nullifier}`;
    const rlCount = await redis.incr(rlKey);
    if (rlCount === 1) await redis.expire(rlKey, 60);
    if (rlCount > MAX_NONCES_PER_MINUTE)
      return jsonResponse({ error: "rate_limit_exceeded" }, 429);

    const challengeId    = generateId();
    const challengeBytes = new Uint8Array(32);
    webcrypto.getRandomValues(challengeBytes);
    const challengeHex   = Buffer.from(challengeBytes).toString("hex");

    // Guardar challenge en Redis con TTL corto
    await redis.setex(`nonce_challenge:${challengeId}`, CHALLENGE_TTL_SECONDS,
      JSON.stringify({ nullifier, challengeHex }));

    return jsonResponse({
      challengeId,
      challenge: challengeHex,
      ttlSeconds: CHALLENGE_TTL_SECONDS,
      expiresAt:  new Date(Date.now() + CHALLENGE_TTL_SECONDS * 1000).toISOString(),
    }, 201);
  }

  // ── POST /api/v1/nonce — verifica posesión y emite nonce de autorización ────
  if (method !== "POST")
    return jsonResponse({ error: "method_not_allowed" }, 405);

  let body: any;
  try { body = await req.json(); } catch { return jsonResponse({ error: "invalid_json" }, 400); }

  const { nullifier, challengeId, challengeSignature } = body;

  if (!nullifier || !/^[0-9a-f]{64}$/.test(nullifier))
    return jsonResponse({ error: "nullifier must be 64 hex lowercase chars" }, 400);
  if (!challengeId || !challengeSignature)
    return jsonResponse({ error: "challengeId and challengeSignature required" }, 400);

  const redis    = new Redis({ url: redisUrl, token: redisToken });
  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  // Recuperar y consumir el challenge (single-use)
  const challengeRaw = await redis.getdel(`nonce_challenge:${challengeId}`);
  if (!challengeRaw)
    return jsonResponse({ error: "challenge_invalid_or_expired" }, 403);

  let challengeData: { nullifier: string; challengeHex: string };
  try { challengeData = JSON.parse(challengeRaw as string); }
  catch { return jsonResponse({ error: "challenge_corrupt" }, 500); }

  if (challengeData.nullifier !== nullifier)
    return jsonResponse({ error: "challenge_nullifier_mismatch" }, 403);

  // Verificar que el nullifier está registrado y activo
  const { data: totem } = await supabase
    .from("totem_registry")
    .select("nullifier, public_key, revoked_at, active")
    .eq("nullifier", nullifier)
    .maybeSingle();

  if (!totem) return jsonResponse({ error: "nullifier_not_registered" }, 404);
  if (totem.revoked_at || totem.active === false)
    return jsonResponse({ error: "totem_inactive" }, 403);

  // FIX A-05: verificar que la firma del challenge corresponde a la clave registrada.
  // El cliente firma challengeHex con su clave privada de hardware (nunca la expone).
  // Esto prueba que quien solicita el nonce posee la clave privada del Totem.
  const challengeMessage = `HTP_NONCE_CHALLENGE:${challengeData.challengeHex}`;
  const sigValid = await verifyEcdsaP256(
    totem.public_key,
    challengeMessage,
    challengeSignature,
  );
  if (!sigValid)
    return jsonResponse({ error: "challenge_signature_invalid" }, 403);

  // Emitir nonce de autorización
  const nonce = generateId().replace(/-/g, "") + generateId().replace(/-/g, "");
  await redis.setex(`nonce:${nonce}`, NONCE_TTL_SECONDS, nullifier);

  return jsonResponse({
    nonce,
    ttlSeconds: NONCE_TTL_SECONDS,
    expiresAt:  new Date(Date.now() + NONCE_TTL_SECONDS * 1000).toISOString(),
  }, 201);
}
