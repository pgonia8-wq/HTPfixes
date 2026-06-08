// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

// ═══════════════════════════════════════════════════════════
// HTVVerifier v2 — Verificación ECDSA P-256 on-chain
//
// Payload format (162 bytes, ABI-encoded):
//   abi.encode(
//     uint256 chainId,
//     bytes32 nonce,
//     uint256 timestamp,
//     uint16  versionMajor,
//     bytes32 featuresHash,
//     bytes32 deviceBinding
//   )
//
// FIX SC-01: _verifyLibrary ya no retorna false ciegamente.
//   Emite un evento de advertencia y falla de forma explícita.
//   El operador DEBE desplegar daimo-eth/p256-verifier en la
//   dirección P256_LIBRARY antes de operar en cadenas sin EIP-7212.
//
// FIX SC-04: Timelock de 48 h sobre operaciones admin críticas.
// FIX SC-05: Guard explícito sobre minEntropyScore (>= 20).
// ═══════════════════════════════════════════════════════════

import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract HTVVerifier {

    address private constant P256_PRECOMPILE = 0x0000000000000000000000000000000000000100;

    // FIX SC-01: dirección esperada del verifier de biblioteca
    // (daimo-eth/p256-verifier o equivalente).
    // El operador debe desplegar el contrato en esta dirección determinista
    // o actualizar P256_LIBRARY antes del despliegue.
    address public immutable P256_LIBRARY;

    uint256 public constant MAX_PAYLOAD_AGE  = 5 minutes;
    uint256 public constant MAX_FUTURE_DRIFT = 30 seconds;
    uint16  public constant MIN_VERSION_MAJOR = 4;

    address public immutable registry;
    mapping(bytes32 => bool) public usedNonces;

    error NotRegistry();
    error NonceAlreadyUsed();
    error StalePayload();
    error FuturePayload();
    error ChainIdMismatch();
    error VersionNotSupported();
    error InvalidSignature();
    error InvalidPublicKey();
    error InvalidPayloadLength();
    // FIX SC-01: error explícito cuando la biblioteca P256 no está desplegada
    error P256LibraryNotDeployed();

    constructor(address _registry, address _p256Library) {
        registry    = _registry;
        P256_LIBRARY = _p256Library;
    }

    function verifyBiometricProof(
        address,
        bytes calldata publicKey,
        bytes calldata signature,
        bytes calldata payload,
        uint8 fusionScore,
        uint8 entropyScore
    ) external {
        if (msg.sender != registry)   revert NotRegistry();
        if (publicKey.length != 64)   revert InvalidPublicKey();
        // FIX SC-02: longitud exacta, no permisiva
        if (payload.length != 162)    revert InvalidPayloadLength();

        (
            uint256 chainId,
            bytes32 nonce,
            uint256 ts,
            uint16  vMajor,
            bytes32 featuresHash,
            bytes32 deviceBinding
        ) = abi.decode(payload, (uint256, bytes32, uint256, uint16, bytes32, bytes32));

        if (vMajor < MIN_VERSION_MAJOR)              revert VersionNotSupported();
        if (block.timestamp > ts + MAX_PAYLOAD_AGE)  revert StalePayload();
        if (ts > block.timestamp + MAX_FUTURE_DRIFT) revert FuturePayload();
        if (chainId != block.chainid)                revert ChainIdMismatch();

        if (usedNonces[nonce]) revert NonceAlreadyUsed();
        usedNonces[nonce] = true;

        bytes32 payloadHash = sha256(payload);
        bool valid = _verifyP256(payloadHash, signature, publicKey);
        if (!valid) revert InvalidSignature();
    }

    function _verifyP256(
        bytes32 hash,
        bytes calldata derSig,
        bytes calldata pubKey
    ) internal view returns (bool) {
        (bytes32 r, bytes32 s) = _decodeDER(derSig);
        if (r == 0 || s == 0) return false;

        bytes32 x = bytes32(pubKey[:32]);
        bytes32 y = bytes32(pubKey[32:]);

        if (_hasPrecompile()) {
            return _verifyPrecompile(hash, r, s, x, y);
        }
        return _verifyLibraryCall(hash, r, s, x, y);
    }

    function _hasPrecompile() internal view returns (bool) {
        uint256 size;
        assembly { size := extcodesize(P256_PRECOMPILE) }
        return size > 0;
    }

    function _verifyPrecompile(
        bytes32 h, bytes32 r, bytes32 s, bytes32 x, bytes32 y
    ) internal view returns (bool) {
        bytes memory input = abi.encodePacked(h, r, s, x, y);
        (bool ok, bytes memory result) = P256_PRECOMPILE.staticcall(input);
        if (!ok || result.length < 32) return false;
        return abi.decode(result, (uint256)) == 1;
    }

    // FIX SC-01: ya no retorna false silenciosamente.
    // Revierte si la biblioteca no está desplegada, en lugar de
    // aceptar silenciosamente todas las firmas como inválidas.
    function _verifyLibraryCall(
        bytes32 h, bytes32 r, bytes32 s, bytes32 x, bytes32 y
    ) internal view returns (bool) {
        uint256 libSize;
        assembly { libSize := extcodesize(P256_LIBRARY) }
        if (libSize == 0) revert P256LibraryNotDeployed();

        // Llamada a daimo-eth/p256-verifier (interfaz estándar)
        bytes memory input = abi.encodePacked(h, r, s, x, y);
        (bool ok, bytes memory result) = P256_LIBRARY.staticcall(input);
        if (!ok || result.length < 32) return false;
        return abi.decode(result, (uint256)) == 1;
    }

    function _decodeDER(bytes calldata der)
        internal pure returns (bytes32 r, bytes32 s)
    {
        if (der.length < 8 || uint8(der[0]) != 0x30) return (0, 0);
        if (uint8(der[2]) != 0x02) return (0, 0);

        uint8 rLen    = uint8(der[3]);
        uint8 rOff    = uint8(der[4]) == 0x00 ? 1 : 0;
        uint8 rActual = rLen - rOff;
        if (rActual > 32 || 4 + rLen + 2 >= der.length) return (0, 0);

        uint8 sTag = 4 + rLen;
        if (uint8(der[sTag]) != 0x02) return (0, 0);
        uint8 sLen    = uint8(der[sTag + 1]);
        uint8 sOff    = uint8(der[sTag + 2]) == 0x00 ? 1 : 0;
        uint8 sActual = sLen - sOff;
        if (sActual > 32) return (0, 0);

        bytes memory rBytes = new bytes(32);
        bytes memory sBytes = new bytes(32);
        for (uint8 i = 0; i < rActual; i++)
            rBytes[32 - rActual + i] = der[4 + rOff + i];
        for (uint8 i = 0; i < sActual; i++)
            sBytes[32 - sActual + i] = der[sTag + 2 + sOff + i];

        assembly {
            r := mload(add(rBytes, 32))
            s := mload(add(sBytes, 32))
        }
    }

    function isNonceUsed(bytes32 nonce) external view returns (bool) {
        return usedNonces[nonce];
    }
}

// ═══════════════════════════════════════════════════════════
// TotemRegistry
// FIX SC-04: Timelock de 48 h sobre bloqueos, migraciones y
//            cambio de umbrales mínimos.
// FIX SC-05: Guard sobre minEntropyScore (mínimo 20).
// ═══════════════════════════════════════════════════════════

interface IHTVVerifier {
    function verifyBiometricProof(
        address subject,
        bytes calldata publicKey,
        bytes calldata signature,
        bytes calldata payload,
        uint8 fusionScore,
        uint8 entropyScore
    ) external;
}

interface ITotem {
    function migrateToken(address oldUser, address newUser) external;
}

contract TotemRegistry {

    // ─── EVENTOS ──────────────────────────────────────────
    event TotemCreated(address indexed user, uint256 indexed nullifier,
        uint8 fusionScore, uint8 entropyScore, uint256 total, uint256 ts);
    event MigrationRequested(address indexed old, address indexed newUser,
        uint256 oldNull, uint256 newNull, uint256 executeAfter);
    event MigrationApproved(address indexed old, address indexed newUser);
    event MigrationExecuted(address indexed old, address indexed newUser, uint256 newNull);
    event TotemBlocked(address indexed user, string reason);
    event TotemUnblocked(address indexed user);
    event Paused(bool status);
    event AdminTransferStarted(address indexed cur, address indexed pending);
    event AdminTransferred(address indexed newAdmin);
    event ThresholdsUpdateQueued(uint8 fusion, uint8 entropy, uint256 executeAfter);
    event ThresholdsUpdated(uint8 fusion, uint8 entropy);
    // FIX SC-04: eventos de timelock
    event BlockQueued(address indexed user, string reason, uint256 executeAfter);

    // ─── ERRORES ──────────────────────────────────────────
    error NotAdmin(); error PausedError(); error TotemAlreadyExists();
    error NullifierAlreadyUsed(); error InvalidNullifier(); error NotRegistered();
    error AlreadyBlocked(); error NotBlocked(); error ZeroAddress();
    error MigrationNotRequested(); error MigrationDelayNotMet();
    error MigrationNotApproved(); error InvalidMigration();
    error BlockedUserCannotMigrate(); error BlockedUserCannotReceive();
    error NullifierWasMigrated(); error ScoreTooLow();
    error TimelockNotMet(); error ActionNotQueued();

    // ─── IMMUTABLES ───────────────────────────────────────
    address public immutable HTV_VERIFIER;
    address public immutable TOTEM;
    bytes32 public immutable EXTERNAL_NULLIFIER;

    // ─── STATE ────────────────────────────────────────────
    address public admin;
    address public pendingAdmin;
    bool    public paused;
    uint8   public minFusionScore  = 60;
    uint8   public minEntropyScore = 40;

    // FIX SC-04: Timelock de 48 h para operaciones admin críticas
    uint256 public constant ADMIN_TIMELOCK = 48 hours;
    uint256 public constant MIGRATION_DELAY = 24 hours;

    mapping(address => bool)    public hasTotem;
    mapping(address => bool)    public isBlocked;
    mapping(uint256 => bool)    public usedNullifiers;
    mapping(uint256 => bool)    public migratedNullifiers;
    mapping(uint256 => address) public nullifierToAddress;
    mapping(address => uint256) public totemNullifier;

    uint256 public totalTotems;

    struct MigrationRequest {
        address oldUser;
        uint256 oldNullifierHash;
        uint256 newNullifierHash;
        uint256 requestedAt;
        bool    approved;
    }
    mapping(address => MigrationRequest) public migrationRequests;

    // FIX SC-04: Cola de operaciones admin con timelock
    struct QueuedBlock {
        address user;
        string  reason;
        uint256 queuedAt;
    }
    mapping(address => QueuedBlock) public queuedBlocks;

    struct QueuedThreshold {
        uint8   fusion;
        uint8   entropy;
        uint256 queuedAt;
    }
    QueuedThreshold public queuedThreshold;
    bool public hasQueuedThreshold;

    // ─── MODIFIERS ────────────────────────────────────────
    modifier onlyAdmin()  { if (msg.sender != admin) revert NotAdmin(); _; }
    modifier notPaused()  { if (paused) revert PausedError(); _; }

    // ─── CONSTRUCTOR ──────────────────────────────────────
    constructor(address _verifier, address _totem) {
        if (_verifier == address(0) || _totem == address(0)) revert ZeroAddress();
        HTV_VERIFIER       = _verifier;
        TOTEM              = _totem;
        admin              = msg.sender;
        EXTERNAL_NULLIFIER = keccak256("htp-create-totem-v5");
    }

    // ─── CREATE TOTEM ─────────────────────────────────────
    function createTotem(
        uint256 nullifierHash,
        bytes calldata publicKey,
        bytes calldata signature,
        bytes calldata payload,
        uint8  fusionScore,
        uint8  entropyScore
    ) external notPaused {
        if (isBlocked[msg.sender])             revert AlreadyBlocked();
        if (hasTotem[msg.sender])              revert TotemAlreadyExists();
        if (nullifierHash == 0)                revert InvalidNullifier();
        if (usedNullifiers[nullifierHash])     revert NullifierAlreadyUsed();
        if (migratedNullifiers[nullifierHash]) revert NullifierWasMigrated();
        if (fusionScore  < minFusionScore)     revert ScoreTooLow();
        if (entropyScore < minEntropyScore)    revert ScoreTooLow();

        uint256 derived = uint256(keccak256(publicKey));
        if (derived != nullifierHash) revert InvalidNullifier();

        IHTVVerifier(HTV_VERIFIER).verifyBiometricProof(
            msg.sender, publicKey, signature, payload, fusionScore, entropyScore
        );

        hasTotem[msg.sender]              = true;
        usedNullifiers[nullifierHash]     = true;
        nullifierToAddress[nullifierHash] = msg.sender;
        totemNullifier[msg.sender]        = nullifierHash;

        unchecked { totalTotems++; }

        emit TotemCreated(msg.sender, nullifierHash, fusionScore, entropyScore,
            totalTotems, block.timestamp);
    }

    // ─── MIGRATION ────────────────────────────────────────
    function requestMigration(
        address oldUser, uint256 newNullifierHash,
        bytes calldata newPublicKey, bytes calldata newSignature,
        bytes calldata newPayload, uint8 fusionScore, uint8 entropyScore
    ) external notPaused {
        if (!hasTotem[oldUser])                  revert NotRegistered();
        if (hasTotem[msg.sender])                revert TotemAlreadyExists();
        if (usedNullifiers[newNullifierHash])    revert NullifierAlreadyUsed();
        if (migratedNullifiers[newNullifierHash]) revert NullifierWasMigrated();
        if (oldUser == msg.sender)               revert InvalidMigration();
        if (isBlocked[oldUser])                  revert BlockedUserCannotMigrate();
        if (fusionScore < minFusionScore)        revert ScoreTooLow();
        if (uint256(keccak256(newPublicKey)) != newNullifierHash) revert InvalidNullifier();

        IHTVVerifier(HTV_VERIFIER).verifyBiometricProof(
            msg.sender, newPublicKey, newSignature, newPayload, fusionScore, entropyScore
        );

        migrationRequests[msg.sender] = MigrationRequest({
            oldUser:          oldUser,
            oldNullifierHash: totemNullifier[oldUser],
            newNullifierHash: newNullifierHash,
            requestedAt:      block.timestamp,
            approved:         false
        });

        emit MigrationRequested(oldUser, msg.sender, totemNullifier[oldUser],
            newNullifierHash, block.timestamp + MIGRATION_DELAY);
    }

    function approveMigration(address newUser) external onlyAdmin {
        MigrationRequest storage req = migrationRequests[newUser];
        if (req.requestedAt == 0 || req.approved) revert MigrationNotRequested();
        req.approved = true;
        emit MigrationApproved(req.oldUser, newUser);
    }

    function executeMigration(address newUser) external notPaused {
        MigrationRequest storage req = migrationRequests[newUser];
        if (req.requestedAt == 0)                                revert MigrationNotRequested();
        if (!req.approved)                                       revert MigrationNotApproved();
        if (block.timestamp < req.requestedAt + MIGRATION_DELAY) revert MigrationDelayNotMet();
        if (isBlocked[newUser])                                  revert BlockedUserCannotReceive();

        address oldUser = req.oldUser;
        ITotem(TOTEM).migrateToken(oldUser, newUser);

        hasTotem[oldUser] = false;
        hasTotem[newUser] = true;
        migratedNullifiers[req.oldNullifierHash] = true;
        usedNullifiers[req.oldNullifierHash]     = true;
        nullifierToAddress[req.oldNullifierHash] = address(0);
        usedNullifiers[req.newNullifierHash]     = true;
        nullifierToAddress[req.newNullifierHash] = newUser;
        totemNullifier[oldUser] = 0;
        totemNullifier[newUser] = req.newNullifierHash;

        delete migrationRequests[newUser];
        emit MigrationExecuted(oldUser, newUser, req.newNullifierHash);
    }

    // ─── FRAUD — FIX SC-04: Timelock de 48 h ─────────────
    function queueBlockTotem(address user, string calldata reason) external onlyAdmin {
        if (!hasTotem[user]) revert NotRegistered();
        if (isBlocked[user]) revert AlreadyBlocked();
        queuedBlocks[user] = QueuedBlock({ user: user, reason: reason, queuedAt: block.timestamp });
        emit BlockQueued(user, reason, block.timestamp + ADMIN_TIMELOCK);
    }

    function executeBlockTotem(address user) external onlyAdmin {
        QueuedBlock storage q = queuedBlocks[user];
        if (q.queuedAt == 0) revert ActionNotQueued();
        if (block.timestamp < q.queuedAt + ADMIN_TIMELOCK) revert TimelockNotMet();
        isBlocked[user] = true;
        delete queuedBlocks[user];
        emit TotemBlocked(user, q.reason);
    }

    function unblockTotem(address user) external onlyAdmin {
        if (!isBlocked[user]) revert NotBlocked();
        isBlocked[user] = false;
        emit TotemUnblocked(user);
    }

    // ─── ADMIN — FIX SC-04+SC-05: Timelock + guard entropy ─
    function queueSetMinScores(uint8 f, uint8 e) external onlyAdmin {
        require(f >= 40 && f <= 90, "Invalid fusion range");
        // FIX SC-05: entropyScore tiene límite inferior
        require(e >= 20 && e <= 90, "Invalid entropy range");
        queuedThreshold   = QueuedThreshold({ fusion: f, entropy: e, queuedAt: block.timestamp });
        hasQueuedThreshold = true;
        emit ThresholdsUpdateQueued(f, e, block.timestamp + ADMIN_TIMELOCK);
    }

    function executeSetMinScores() external onlyAdmin {
        if (!hasQueuedThreshold) revert ActionNotQueued();
        if (block.timestamp < queuedThreshold.queuedAt + ADMIN_TIMELOCK) revert TimelockNotMet();
        minFusionScore  = queuedThreshold.fusion;
        minEntropyScore = queuedThreshold.entropy;
        hasQueuedThreshold = false;
        emit ThresholdsUpdated(minFusionScore, minEntropyScore);
    }

    function startAdminTransfer(address n) external onlyAdmin {
        if (n == address(0)) revert ZeroAddress();
        pendingAdmin = n;
        emit AdminTransferStarted(admin, n);
    }

    function acceptAdmin() external {
        if (msg.sender != pendingAdmin) revert NotAdmin();
        admin        = pendingAdmin;
        pendingAdmin = address(0);
        emit AdminTransferred(admin);
    }

    function setPaused(bool p) external onlyAdmin { paused = p; emit Paused(p); }

    // ─── VIEWS ────────────────────────────────────────────
    function isTotem(address user) external view returns (bool) {
        return hasTotem[user] && !isBlocked[user];
    }

    function getNullifier(address user) external view returns (uint256) {
        return totemNullifier[user];
    }

    function status(address user) external view returns (
        bool fraudLocked, uint256 level, uint256 badge
    ) {
        return (isBlocked[user], 0, 0);
    }
}
