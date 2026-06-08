import { createClient } from "@supabase/supabase-js";
import { verifyEcdsaP256, deriveNullifier, deriveTotemId, generateId } from "./_lib/crypto.js";
import { jsonResponse } from "./_lib/security.js";

export const config = { runtime: "edge" };

// FIX D-01: guards explícitos sobre env vars críticas antes de usarlas.
// Retorna 500 con mensaje genérico (sin filtrar nombres de variables).
function requireEnv(name: string): string {
  const val = process.env[name];
  if (!val) throw new Error(`Missing required environment variable`);
  return val;
}

export default async function handler(req: Request): Promise<Response> {
  if (req.method !== "POST") return jsonResponse({ error: "method_not_allowed" }, 405);

  // Guard de env vars al inicio del handler para fail-fast sin stack trace al cliente
  let supabaseUrl: string, serviceRoleKey: string;
  try {
    supabaseUrl     = requireEnv("SUPABASE_URL");
    serviceRoleKey  = requireEnv("SUPABASE_SERVICE_ROLE_KEY");
  } catch {
    return jsonResponse({ error: "server_configuration_error" }, 503);
  }

  let body: any;
  try { body = await req.json(); } catch { return jsonResponse({ error: "invalid_json" }, 400); }

  const {
    nullifier, totemId, publicKey, enrollmentPayload, enrollmentSignature,
    fusionScore, entropyScore, platform, attestationToken, attestationPlatform,
    hardwareHash, deviceTier, hasStrongbox, hasTee
  } = body;

  if (!nullifier || !totemId || !publicKey || !enrollmentPayload || !enrollmentSignature) {
    return jsonResponse({ error: "missing_required_fields" }, 400);
  }

  // Derivaciones deterministas
  const derivedNullifier = deriveNullifier(publicKey);
  if (derivedNullifier !== nullifier)
    return jsonResponse({ error: "nullifier_mismatch", code: "NULLIFIER_MISMATCH" }, 400);

  const derivedTotemId = deriveTotemId(nullifier);
  if (derivedTotemId !== totemId)
    return jsonResponse({ error: "totem_id_mismatch", code: "TOTEM_ID_MISMATCH" }, 400);

  // Verificación de firma ECDSA
  const sigValid = await verifyEcdsaP256(publicKey, enrollmentPayload, enrollmentSignature);
  if (!sigValid)
    return jsonResponse({ error: "invalid_enrollment_signature", code: "INVALID_SIGNATURE" }, 400);

  // FIX C-05: attestation_verified refleja el resultado real, no un hardcode.
  // Si no se proporciona token, se registra como no verificado.
  // La lógica de verificación de attestation (Play Integrity / DeviceCheck)
  // se delega a la función verifyAttestation — debe implementarse por plataforma.
  let attestationVerified = false;
  if (attestationToken && attestationPlatform) {
    attestationVerified = await verifyAttestation(
      attestationToken,
      attestationPlatform,
      nullifier
    );
  }

  const supabase = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false }
  });

  // Verificar duplicado
  const { data: existing } = await supabase
    .from("totem_registry")
    .select("nullifier")
    .eq("nullifier", nullifier)
    .maybeSingle();
  if (existing)
    return jsonResponse({ error: "nullifier_already_registered", code: "DUPLICATE_NULLIFIER" }, 409);

  // Registro principal
  const { error: insertError } = await supabase.from("totem_registry").insert({
    nullifier,
    totem_id:             totemId,
    public_key:           publicKey,
    enrollment_signature: enrollmentSignature,
    fusion_score:         fusionScore  ?? null,
    entropy_score:        entropyScore ?? null,
    platform:             platform     ?? "unknown",
    attestation_verified: attestationVerified,   // FIX C-05
    hardware_hash:        hardwareHash  ?? null,
    server_registered:    true,
  });

  if (insertError)
    return jsonResponse({ error: "registration_failed" }, 500);

  // FIX DB-02: error del insert de hardware_registry ya NO se descarta silenciosamente.
  if (hardwareHash) {
    const { error: hwError } = await supabase.from("hardware_registry").insert({
      nullifier,
      hardware_hash: hardwareHash,
      device_tier:   deviceTier  ?? "mid",
      platform:      platform    ?? "unknown",
      has_strongbox: hasStrongbox ?? false,
      has_tee:       hasTee       ?? false,
    });
    if (hwError) {
      // No fallar el registro completo, pero sí registrar el evento de seguridad
      await supabase.from("security_events").insert({
        type:        "hardware_registry_insert_failed",
        nullifier,
        severity:    "medium",
        details:     { error: hwError.message },
      }).catch(() => {});
    }
  }

  return jsonResponse({
    ok: true,
    nullifier,
    totemId,
    attestationVerified,
  }, 201);
}

// Stub de verificación de attestation por plataforma.
// Implementar con Google Play Integrity API (Android) y Apple DeviceCheck (iOS).
async function verifyAttestation(
  token: string,
  platform: string,
  nullifier: string
): Promise<boolean> {
  try {
    if (platform === "android") {
      // TODO: llamar a Play Integrity API
      // const verdict = await playIntegrityVerify(token, nullifier);
      // return verdict.requestDetails?.requestPackageName === "com.htp.humantrust"
      //   && verdict.appIntegrity?.appRecognitionVerdict === "PLAY_RECOGNIZED"
      //   && verdict.deviceIntegrity?.deviceRecognitionVerdict?.includes("MEETS_DEVICE_INTEGRITY");
      return false; // pendiente de implementación
    }
    if (platform === "ios") {
      // TODO: llamar a Apple DeviceCheck API
      // return await deviceCheckVerify(token);
      return false; // pendiente de implementación
    }
    return false;
  } catch {
    return false;
  }
}
