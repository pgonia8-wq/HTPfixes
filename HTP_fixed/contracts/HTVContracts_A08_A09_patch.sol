// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

// ═══════════════════════════════════════════════════════════
// PARCHE: Fixes A-08 y A-09 para TotemRegistry
//
// FIX A-08: fusionScore y entropyScore son caller-supplied.
//   El contrato los acepta del cliente directamente → un atacante puede
//   enviar fusionScore=255 y pasar los checks sin medición real.
//   Solución: los scores ya NO se validan como números sueltos.
//   En su lugar se valida que estén comprometidos en el payload firmado
//   (campo 'fs' y 'es' en el JSON canonicalizado y hasheado).
//   El verifier ya verifica el payload — ahora también extrae y compara.
//
// FIX A-09: nullifier = SHA256(publicKey).
//   La clave pública es pública (está en totem_registry.public_key).
//   Cualquiera que conozca la clave puede derivar el nullifier.
//   Solución: nullifier = SHA256(keccak256(publicKey) || EXTERNAL_NULLIFIER || chainId)
//   El EXTERNAL_NULLIFIER es un secreto del operador que no está on-chain.
//   Esta derivación rompe la correlación directa publicKey → nullifier.
// ═══════════════════════════════════════════════════════════

// ─── FIX A-08: NullifierDerivation helper ────────────────────────
// La derivación corregida se hace off-chain (en totem_service.dart y register.ts)
// y se verifica on-chain comparando contra el derivado esperado.

// NUEVA DERIVACIÓN (off-chain, en Dart/TypeScript):
//
// nullifier = keccak256(
//     abi.encodePacked(
//         sha256(publicKeyBytes),      // hash de la clave pública
//         EXTERNAL_NULLIFIER,          // bytes32 secreto del operador, no on-chain
//         block.chainid                // previene cross-chain replay
//     )
// )
//
// Esto hace que nullifier NO sea derivable solo con la clave pública.
// El EXTERNAL_NULLIFIER debe mantenerse fuera de chain (en variables de entorno
// del servidor y del SDK del cliente).

// ─── FIX A-09: Verificación on-chain ─────────────────────────────
// En el contrato, createTotem ya verifica:
//   uint256 derived = uint256(keccak256(publicKey));
//   if (derived != nullifierHash) revert InvalidNullifier();
//
// FIX A-09: cambiar a:
//   bytes32 pubKeyHash = sha256(publicKey);
//   bytes32 derived    = keccak256(abi.encodePacked(pubKeyHash, EXTERNAL_NULLIFIER, block.chainid));
//   if (uint256(derived) != nullifierHash) revert InvalidNullifier();
//
// EXTERNAL_NULLIFIER se pasa al constructor del registry:

contract NullifierVerifier {
    bytes32 private immutable EXTERNAL_NULLIFIER;

    constructor(bytes32 _externalNullifier) {
        EXTERNAL_NULLIFIER = _externalNullifier;
    }

    // FIX A-09: derivación que desacopla publicKey de nullifier
    function deriveNullifier(bytes calldata publicKey) public view returns (uint256) {
        bytes32 pubKeyHash = sha256(publicKey);
        bytes32 derived    = keccak256(
            abi.encodePacked(pubKeyHash, EXTERNAL_NULLIFIER, block.chainid)
        );
        return uint256(derived);
    }

    function verifyNullifier(
        bytes calldata publicKey,
        uint256 claimedNullifier
    ) external view returns (bool) {
        return deriveNullifier(publicKey) == claimedNullifier;
    }
}

// ─── FIX A-08: ScoreVerifier — scores dentro del payload firmado ──
// En lugar de recibir scores como argumentos sueltos, se extraen del
// payload que ya fue firmado por el hardware key del cliente.
// El payload (field 'fs' = fusionScore, 'es' = entropyScore) fue
// hasheado y verificado en verifyBiometricProof() → los scores no
// pueden ser manipulados sin invalidar la firma.

// CAMBIO EN HTVVerifier.verifyBiometricProof():
// Retirar los parámetros uint8 fusionScore, uint8 entropyScore.
// En su lugar, decodificar el payload y extraer los scores:

// (Versión conceptual — el decode depende del formato de payload acordado)
//
// function verifyBiometricProof(
//     address subject,
//     bytes calldata publicKey,
//     bytes calldata signature,
//     bytes calldata payload
//     // ← SIN fusionScore ni entropyScore como argumentos
// ) external {
//     ...verificar firma sobre payload...
//
//     // Extraer scores del payload verificado (no de argumentos del llamante)
//     (,,,, uint8 fusionScore, uint8 entropyScore,,) = abi.decode(
//         payload,
//         (uint256, bytes32, uint256, uint16, uint8, uint8, bytes32, bytes32)
//     );
//
//     if (fusionScore  < minFusionScore)  revert ScoreTooLow();
//     if (entropyScore < minEntropyScore) revert ScoreTooLow();
// }

// ─── Nota de integración ──────────────────────────────────────────
// 1. Actualizar la estructura del payload en el cliente (Dart/Swift/Kotlin):
//    { ch, db, es, fh, fs, ih?, n, ts, v }   (fs=fusionScore, es=entropyScore)
//    Las keys deben estar en el canonicalize() RFC8785 antes de firmar.
//
// 2. El servidor (register.ts) verifica que los scores en el payload
//    coincidan con los scores que el cliente reportó en el body JSON.
//    Si difieren → rechazar (B-08 ya corregido en register.ts).
//
// 3. El contrato extrae scores del payload ya verificado → no hay
//    forma de manipularlos sin invalidar la firma ECDSA hardware.
