/**
 * Utilidades criptográficas para HTP — CORREGIDO.
 * Usa únicamente Node.js built-in crypto (sin dependencias externas).
 *
 * Principios de seguridad:
 * - Comparaciones de hashes con timingSafeEqual (no leakean longitud/prefijo)
 * - DER → raw con validación estricta de bounds (FIX A-06)
 * - ECDSA P-256 via WebCrypto (Node 24 built-in)
 * - deriveNullifier y deriveTotemId exportados para register.ts
 */

import { createHash, timingSafeEqual, webcrypto } from "crypto";
import { randomUUID } from "crypto";

const subtle = webcrypto.subtle;

// ─── SHA-256 ──────────────────────────────────────────────────────────────────

export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256")
    .update(typeof data === "string" ? Buffer.from(data, "utf8") : data)
    .digest("hex");
}

export function sha256Bytes(data: string | Buffer): Buffer {
  return createHash("sha256")
    .update(typeof data === "string" ? Buffer.from(data, "utf8") : data)
    .digest();
}

// ─── ID generation ───────────────────────────────────────────────────────────

export function generateId(): string {
  return randomUUID();
}

// ─── Derivaciones deterministas (Sybil / registro) ───────────────────────────

/**
 * Deriva el nullifier desde la clave pública P-256.
 * Debe coincidir exactamente con la derivación en totem_service.dart:
 *   nullifier = SHA256(publicKeyBytes).toString()
 */
export function deriveNullifier(publicKeyHex: string): string {
  return sha256Hex(Buffer.from(publicKeyHex, "hex"));
}

/**
 * Deriva el totemId desde el nullifier.
 * Formato: HTP5-XXXXXX-XXXX (12 hex chars del nullifier).
 */
export function deriveTotemId(nullifier: string): string {
  const prefix = nullifier.substring(0, 6).toUpperCase();
  const suffix = nullifier.substring(6, 10).toUpperCase();
  return `HTP5-${prefix}-${suffix}`;
}

// ─── Comparación en tiempo constante ─────────────────────────────────────────

/**
 * Compara dos strings en tiempo constante.
 * Retorna false si las longitudes difieren — para nonces/tokens de longitud fija
 * la diferencia de longitud ya es información pública y el comportamiento es correcto.
 */
export function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

// ─── DER → Raw (ECDSA P-256) ──────────────────────────────────────────────────

/**
 * FIX A-06: Convierte una firma ECDSA P-256 de DER a raw (r||s, 64 bytes).
 * Valida TODOS los bounds — no asume longitudes válidas.
 *
 * Estructura DER de ECDSA:
 *   SEQUENCE {
 *     INTEGER r
 *     INTEGER s
 *   }
 */
export function derToRaw(derHex: string): Buffer {
  if (!/^[0-9a-fA-F]+$/.test(derHex)) {
    throw new Error("DER: invalid hex string");
  }
  const der = Buffer.from(derHex, "hex");

  if (der.length < 8) throw new Error("DER: too short");
  if (der[0] !== 0x30) throw new Error("DER: expected SEQUENCE tag 0x30");

  let offset = 1;
  const seqLen = der[offset++];
  if (seqLen > 0x80) throw new Error("DER: long-form length not expected for P-256");
  if (offset + seqLen > der.length) throw new Error("DER: SEQUENCE truncated");

  // r INTEGER
  if (der[offset] !== 0x02) throw new Error("DER: expected INTEGER tag for r");
  offset++;
  const rLen = der[offset++];
  if (rLen < 1 || rLen > 33) throw new Error(`DER: invalid rLen ${rLen}`);
  if (offset + rLen > der.length) throw new Error("DER: r truncated");
  const rBytes = der.subarray(offset, offset + rLen);
  offset += rLen;

  // s INTEGER
  if (offset >= der.length || der[offset] !== 0x02)
    throw new Error("DER: expected INTEGER tag for s");
  offset++;
  if (offset >= der.length) throw new Error("DER: sLen missing");
  const sLen = der[offset++];
  if (sLen < 1 || sLen > 33) throw new Error(`DER: invalid sLen ${sLen}`);
  if (offset + sLen > der.length) throw new Error("DER: s truncated");
  const sBytes = der.subarray(offset, offset + sLen);

  // Eliminar byte de padding 0x00 (DER añade 0x00 a enteros positivos con MSB=1)
  const r = rBytes[0] === 0x00 ? rBytes.subarray(1) : rBytes;
  const s = sBytes[0] === 0x00 ? sBytes.subarray(1) : sBytes;

  if (r.length > 32 || s.length > 32) {
    throw new Error("DER: r or s exceeds 32 bytes for P-256");
  }

  const raw = Buffer.alloc(64, 0);
  r.copy(raw, 32 - r.length);
  s.copy(raw, 64 - s.length);
  return raw;
}

// ─── Raw public key → CryptoKey ───────────────────────────────────────────────

/**
 * Importa una clave pública P-256 desde representación raw (64 bytes hex = x||y).
 * No requiere el prefijo 0x04 — se añade internamente.
 */
async function importP256PublicKey(publicKeyHex: string): Promise<CryptoKey> {
  if (!/^[0-9a-fA-F]{128}$/.test(publicKeyHex)) {
    throw new Error(
      `Invalid P-256 public key: expected 128 hex chars (64 bytes), got ${publicKeyHex.length}`,
    );
  }
  const raw = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(publicKeyHex, "hex"),
  ]);

  return subtle.importKey(
    "raw",
    raw,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
}

// ─── ECDSA P-256 Verify ───────────────────────────────────────────────────────

/**
 * Verifica una firma ECDSA P-256.
 * @param publicKeyHex  Clave pública en hex (128 chars / 64 bytes / x||y sin prefijo)
 * @param message       Mensaje que fue firmado (string UTF-8 o DER hex del payload)
 * @param signatureHex  Firma DER en hex
 * @returns true si válida, false en cualquier otro caso (nunca lanza)
 */
export async function verifyEcdsaP256(
  publicKeyHex: string,
  message: string,
  signatureHex: string,
): Promise<boolean> {
  try {
    const pubKey = await importP256PublicKey(publicKeyHex);
    const rawSig = derToRaw(signatureHex);
    const msgBuf = Buffer.from(message, "utf8");

    return await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      rawSig,
      msgBuf,
    );
  } catch {
    return false;
  }
}
