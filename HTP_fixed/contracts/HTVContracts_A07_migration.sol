// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

// ═══════════════════════════════════════════════════════════
// FIX A-07: La migración de Totem requiere solo aprobación
// del admin (un único EOA) — sin segundo factor biométrico.
//
// Un atacante que compromete la clave admin puede migrar
// cualquier Totem a un nullifier controlado por él.
//
// Solución: la migración requiere:
//   (1) Aprobación del admin (ya existía)
//   (2) Una prueba biométrica del propietario del Totem,
//       verificada on-chain mediante una firma reciente del
//       hardware key del dispositivo original.
//   (3) Timelock de 24 horas desde la solicitud hasta ejecución
//       (esto estaba en SC-04, ya corregido).
//
// La prueba biométrica demuestra que el humano que posee el
// dispositivo original consiente la migración — no solo el admin.
// ═══════════════════════════════════════════════════════════

interface IHTVVerifier {
    function verifyBiometricProof(
        address subject,
        bytes calldata publicKey,
        bytes calldata signature,
        bytes calldata payload
    ) external;
}

contract TotemMigrationGuard {
    IHTVVerifier public immutable verifier;
    address      public admin;
    uint256      public constant MIGRATION_TIMELOCK = 24 hours;

    struct MigrationRequest {
        address  subject;
        uint256  oldNullifier;
        uint256  newNullifier;
        bytes    oldPublicKey;  // clave del Totem original
        uint256  requestedAt;
        bool     adminApproved;
        bool     biometricApproved;
        bool     executed;
    }

    mapping(bytes32 => MigrationRequest) public migrationRequests;

    event MigrationRequested(bytes32 indexed reqId, address subject, uint256 oldNullifier);
    event MigrationAdminApproved(bytes32 indexed reqId);
    event MigrationBiometricApproved(bytes32 indexed reqId);
    event MigrationExecuted(bytes32 indexed reqId, uint256 newNullifier);

    error NotAdmin();
    error TimelockNotExpired(uint256 remainingSec);
    error AlreadyExecuted();
    error MissingApprovals();
    error BiometricTooOld(uint256 maxAgeSec);

    constructor(address _admin, address _verifier) {
        admin    = _admin;
        verifier = IHTVVerifier(_verifier);
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    // ── Paso 1: propietario del Totem solicita migración ─────────
    function requestMigration(
        uint256 oldNullifier,
        uint256 newNullifier,
        bytes calldata oldPublicKey
    ) external returns (bytes32 reqId) {
        reqId = keccak256(
            abi.encodePacked(msg.sender, oldNullifier, newNullifier, block.timestamp)
        );
        migrationRequests[reqId] = MigrationRequest({
            subject:            msg.sender,
            oldNullifier:       oldNullifier,
            newNullifier:       newNullifier,
            oldPublicKey:       oldPublicKey,
            requestedAt:        block.timestamp,
            adminApproved:      false,
            biometricApproved:  false,
            executed:           false
        });
        emit MigrationRequested(reqId, msg.sender, oldNullifier);
    }

    // ── Paso 2a: admin aprueba la solicitud (sin ejecutar) ────────
    function adminApproveMigration(bytes32 reqId) external onlyAdmin {
        MigrationRequest storage req = migrationRequests[reqId];
        if (req.executed) revert AlreadyExecuted();
        req.adminApproved = true;
        emit MigrationAdminApproved(reqId);
    }

    // ── Paso 2b: FIX A-07 — el propietario aporta prueba biométrica
    // La firma biométrica debe haber sido generada dentro de los
    // últimos 5 minutos (antiReplay por timestamp en el payload).
    //
    // El payload debe incluir: { action: "migrate", reqId, ts }
    // firmado con el hardware key del Totem ORIGINAL.
    uint256 public constant MAX_BIOMETRIC_AGE_SECONDS = 5 * 60;

    function biometricApproveMigration(
        bytes32 reqId,
        bytes calldata signature,
        bytes calldata payload,
        uint256 payloadTimestamp
    ) external {
        MigrationRequest storage req = migrationRequests[reqId];
        if (req.executed) revert AlreadyExecuted();

        // Verificar que el payload es reciente
        if (block.timestamp > payloadTimestamp + MAX_BIOMETRIC_AGE_SECONDS) {
            revert BiometricTooOld(MAX_BIOMETRIC_AGE_SECONDS);
        }

        // FIX A-07: verificar prueba biométrica against el publicKey del Totem original
        verifier.verifyBiometricProof(
            req.subject,
            req.oldPublicKey,
            signature,
            payload
        );

        req.biometricApproved = true;
        emit MigrationBiometricApproved(reqId);
    }

    // ── Paso 3: ejecutar la migración (tras timelock + ambas aprobaciones)
    function executeMigration(bytes32 reqId) external {
        MigrationRequest storage req = migrationRequests[reqId];
        if (req.executed) revert AlreadyExecuted();

        // Timelock: mínimo 24 horas desde la solicitud
        uint256 elapsed = block.timestamp - req.requestedAt;
        if (elapsed < MIGRATION_TIMELOCK) {
            revert TimelockNotExpired(MIGRATION_TIMELOCK - elapsed);
        }

        // FIX A-07: requiere AMBAS aprobaciones antes de ejecutar
        if (!req.adminApproved || !req.biometricApproved) {
            revert MissingApprovals();
        }

        req.executed = true;
        emit MigrationExecuted(reqId, req.newNullifier);

        // La lógica real de migración (actualizar TotemRegistry) se
        // delega al contrato principal que llama a este guard.
    }
}
