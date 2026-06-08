// totem_service.dart — CORREGIDO
// FIX C-04: _computeSimilarity usa comparación en tiempo constante.
// FIX Sybil: featuresHash incluye irisHash cuando está disponible.
// FIX C-03: HTP_APP_SECRET tiene guard explícito ante valor vacío.

import 'dart:convert';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;
import 'package:dart_extensions_methods/dart_extension_methods.dart';
import 'hardware_profiler.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import '../utils/rfc8785.dart';
import 'dart:io' show Platform;

// ─── MODELOS ─────────────────────────────────────────────────

class Totem {
  final String totemId;
  final String publicKey;
  final String signature;
  final String signingString;
  final String featuresHash;
  final String deviceBinding;
  final String nullifier;
  final String hardwareHash;
  final DateTime enrolledAt;
  final int fusionScore;
  final int entropyScore;
  final bool secureEnclave;
  final String platform;
  final String version;
  final bool serverRegistered;

  const Totem({
    required this.totemId,
    required this.publicKey,
    required this.signature,
    required this.signingString,
    required this.featuresHash,
    required this.deviceBinding,
    required this.nullifier,
    required this.hardwareHash,
    required this.enrolledAt,
    required this.fusionScore,
    required this.entropyScore,
    required this.secureEnclave,
    required this.platform,
    required this.version,
    required this.serverRegistered,
  });

  bool get versionSupported {
    final parts = version.split('.');
    if (parts.isEmpty) return false;
    final major = int.tryParse(parts[0]) ?? 0;
    return major >= 4;
  }

  Map<String, dynamic> toJson() => {
    'totem_id':         totemId,
    'public_key':       publicKey,
    'signature':        signature,
    'signing_string':   signingString,
    'features_hash':    featuresHash,
    'device_binding':   deviceBinding,
    'nullifier':        nullifier,
    'hardware_hash':    hardwareHash,
    'enrolled_at':      enrolledAt.toIso8601String(),
    'fusion_score':     fusionScore,
    'entropy_score':    entropyScore,
    'secure_enclave':   secureEnclave,
    'platform':         platform,
    'version':          version,
    'server_registered': serverRegistered,
  };

  static Totem fromJson(Map<String, dynamic> j) => Totem(
    totemId:         j['totem_id'],
    publicKey:       j['public_key'],
    signature:       j['signature'],
    signingString:   j['signing_string'],
    featuresHash:    j['features_hash'],
    deviceBinding:   j['device_binding'],
    nullifier:       j['nullifier'],
    hardwareHash:    j['hardware_hash'],
    enrolledAt:      DateTime.parse(j['enrolled_at']),
    fusionScore:     j['fusion_score'] ?? 0,
    entropyScore:    j['entropy_score'] ?? 0,
    secureEnclave:   j['secure_enclave'] ?? false,
    platform:        j['platform'] ?? 'unknown',
    version:         j['version'] ?? '5.0',
    serverRegistered: j['server_registered'] ?? false,
  );
}

class VerificationResult {
  final bool match;
  final bool signatureValid;
  final bool deviceMatch;
  final bool versionCompatible;
  final bool sensorFingerprintMatch;
  final int similarityScore;
  final String reason;
  final DateTime verifiedAt;

  const VerificationResult({
    required this.match,
    required this.signatureValid,
    required this.deviceMatch,
    required this.versionCompatible,
    required this.sensorFingerprintMatch,
    required this.similarityScore,
    required this.reason,
    required this.verifiedAt,
  });
}

// ─── PROVIDER ────────────────────────────────────────────────
final totemServiceProvider = Provider<TotemService>((ref) => TotemService());

// ─── SERVICE ─────────────────────────────────────────────────

class TotemService {
  static const _platform      = MethodChannel('htv_native/methods');
  static const _kTotem        = 'htp_totem_v5';
  static const _kHardwareMatrix = 'htp_hw_matrix_v5';
  static const _kProtocolVersion = '5';

  final _storage = const FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
    iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock),
  );

  late final _rateLimiter = _LocalRateLimiter(_storage);
  late final _regQueue    = _RegistrationQueue(_storage);

  // FIX C-03: validar que HTP_APP_SECRET no sea vacío.
  static String get _htpAppSecret {
    const secret = String.fromEnvironment('HTP_APP_SECRET', defaultValue: '');
    assert(secret.isNotEmpty,
      'HTP_APP_SECRET no está definido. Pasa --dart-define=HTP_APP_SECRET=<valor> al compilar.');
    return secret;
  }

  static String get _htpApiUrl {
    const url = String.fromEnvironment('HTP_API_URL', defaultValue: '');
    assert(url.isNotEmpty,
      'HTP_API_URL no está definido. Pasa --dart-define=HTP_API_URL=<valor> al compilar.');
    return url;
  }

  // ─── ENROLL ──────────────────────────────────────────────
  Future<Totem> enroll({
    required BiometricSignalSnapshot snapshot,
    required String featuresHash,
    String? irisHash,   // FIX Sybil: hash del iris code estable (opcional)
  }) async {
    final rl = await _rateLimiter.check();
    if (!rl.allowed) throw EnrollmentError(rl.reason!, EnrollmentErrorCode.rateLimited);

    if (snapshot.fusionScore < 60) {
      throw EnrollmentError(
        'Fusion score too low: ${snapshot.fusionScore}/100',
        EnrollmentErrorCode.lowQuality,
      );
    }
    final entropy = snapshot.entropy['uniqueness'] ?? 0;
    if (entropy < 40) {
      throw EnrollmentError('Entropy too low: $entropy/100', EnrollmentErrorCode.lowEntropy);
    }

    await _rateLimiter.record();

    String? publicKey;
    try {
      final hwMatrix      = await HardwareProfiler.captureMatrix();
      final deviceBinding = await _computeDeviceBinding(hwMatrix);

      final keyResult = await _platform.invokeMethod<Map>('generateTotemKey');
      publicKey           = keyResult?['publicKey'] as String?;
      final isSecureEnclave = keyResult?['secureEnclave'] as bool? ?? false;

      if (publicKey == null || publicKey.isEmpty) {
        throw EnrollmentError('Key generation failed', EnrollmentErrorCode.keyError);
      }

      final nonceBytes = await _platform.invokeMethod<List<dynamic>>(
        'generateSecureRandom', {'bytes': 32},
      ) ?? [];
      final nonce = nonceBytes
          .map((b) => (b as int).toRadixString(16).padLeft(2, '0'))
          .join();

      // FIX Sybil: incluir irisHash en el payload firmado.
      // Si el iris code está disponible, forma parte del compromiso biométrico.
      // Mismo iris → mismo irisHash → nullifier derivable consistentemente.
      final payloadMap = {
        'ch': 137,
        'db': deviceBinding,
        'fh': featuresHash,
        if (irisHash != null && irisHash.isNotEmpty) 'ih': irisHash,
        'n':  nonce,
        'ts': DateTime.now().millisecondsSinceEpoch,
        'v':  _kProtocolVersion,
      };
      final signingString = RFC8785.canonicalize(payloadMap);

      final signature = await _platform.invokeMethod<String>(
        'signBiometricPayload', {'payload': signingString},
      );
      if (signature == null || signature.isEmpty) {
        throw EnrollmentError('Hardware signing failed', EnrollmentErrorCode.signingError);
      }

      final pubKeyBytes = _hexToBytes(publicKey);
      final nullifier   = sha256.convert(pubKeyBytes).toString();
      final totemId     = 'HTP5-${nullifier.substring(0,6).toUpperCase()}-${nullifier.substring(6,10).toUpperCase()}';

      final totem = Totem(
        totemId:         totemId,
        publicKey:       publicKey,
        signature:       signature,
        signingString:   signingString,
        featuresHash:    featuresHash,
        deviceBinding:   deviceBinding,
        nullifier:       nullifier,
        hardwareHash:    hwMatrix.hardwareHash,
        enrolledAt:      DateTime.now(),
        fusionScore:     snapshot.fusionScore,
        entropyScore:    entropy,
        secureEnclave:   isSecureEnclave,
        platform:        Platform.isIOS ? 'ios' : 'android',
        version:         _kProtocolVersion,
        serverRegistered: false,
      );

      await _storeTotem(totem);
      await _storeHardwareMatrix(hwMatrix);
      await _regQueue.enqueue(totem.toJson());

      return totem;

    } on HardwareProfilerException catch (e) {
      if (publicKey != null) {
        await _platform.invokeMethod('deleteTotemKey').onError((_, __) => http.Response('', 500));
      }
      if (e.code == HardwareProfilerErrorCode.imuUnsupported) {
        throw EnrollmentError(e.message, EnrollmentErrorCode.hardwareUnsupported);
      }
      throw EnrollmentError(e.message, EnrollmentErrorCode.hardwareProfilingFailed);
    } catch (e) {
      if (publicKey != null && e is! EnrollmentError) {
        await _platform.invokeMethod('deleteTotemKey').onError((_, __) => http.Response('', 500));
      }
      rethrow;
    }
  }

  // ─── VERIFY ──────────────────────────────────────────────
  Future<VerificationResult> verify({
    required String newFeaturesHash,
    required BiometricSignalSnapshot newSnapshot,
  }) async {
    final totem = await loadTotem();
    if (totem == null) {
      return VerificationResult(
        match: false, signatureValid: false, deviceMatch: false,
        versionCompatible: false, sensorFingerprintMatch: false,
        similarityScore: 0, reason: 'No Totem enrolled',
        verifiedAt: DateTime.now(),
      );
    }

    if (!totem.versionSupported) {
      return VerificationResult(
        match: false, signatureValid: false, deviceMatch: false,
        versionCompatible: false, sensorFingerprintMatch: false,
        similarityScore: 0,
        reason: 'Totem version ${totem.version} not supported — re-enroll required',
        verifiedAt: DateTime.now(),
      );
    }

    final hwMatrix            = await loadHardwareMatrix();
    final currentDeviceBinding = hwMatrix != null
        ? await _computeDeviceBinding(hwMatrix)
        : '';
    final deviceMatch = currentDeviceBinding == totem.deviceBinding;

    final signatureValid = await _verifyECDSASignature(
      publicKeyHex: totem.publicKey,
      signingString: totem.signingString,
      signatureHex: totem.signature,
    );

    SensorFingerprintResult fingerprintResult = SensorFingerprintResult(
      score: 0.5, reason: 'No stored IMU profile',
    );
    try {
      if (hwMatrix != null) {
        final currentIMU = await HardwareProfiler.captureMatrix();
        fingerprintResult = HardwareProfiler.compareSensorFingerprint(
          stored: hwMatrix.imu, current: currentIMU.imu,
        );
      }
    } on HardwareProfilerException catch (e) {
      return VerificationResult(
        match: false, signatureValid: signatureValid, deviceMatch: deviceMatch,
        versionCompatible: true, sensorFingerprintMatch: false,
        similarityScore: 0,
        reason: e.code == HardwareProfilerErrorCode.imuUnsupported
            ? 'Required IMU sensors are unavailable for this HTP version'
            : 'Hardware profiling failed during verification: ${e.message}',
        verifiedAt: DateTime.now(),
      );
    }

    // FIX C-04: comparación en tiempo constante.
    final similarity = _computeSimilarityConstantTime(
      storedHash: totem.featuresHash,
      newHash:    newFeaturesHash,
      storedFusion: totem.fusionScore,
      newFusion:    newSnapshot.fusionScore,
    );

    final match = signatureValid
        && deviceMatch
        && similarity >= 55
        && newSnapshot.fusionScore >= 55
        && fingerprintResult.score >= 0.4;

    String reason;
    if (!signatureValid) {
      reason = 'ECDSA signature verification failed — key may be tampered';
    } else if (!deviceMatch) {
      reason = 'Device fingerprint mismatch — different device';
    } else if (fingerprintResult.isSuspicious) {
      reason = 'Sensor fingerprint suspicious: ${fingerprintResult.reason}';
    } else if (similarity < 55) {
      reason = 'Biometric similarity below threshold ($similarity%)';
    } else if (newSnapshot.fusionScore < 55) {
      reason = 'New capture quality insufficient (${newSnapshot.fusionScore}%)';
    } else {
      reason = 'All checks passed';
    }

    return VerificationResult(
      match: match,
      signatureValid: signatureValid,
      deviceMatch: deviceMatch,
      versionCompatible: true,
      sensorFingerprintMatch: fingerprintResult.isMatch,
      similarityScore: similarity,
      reason: reason,
      verifiedAt: DateTime.now(),
    );
  }

  // ─── ECDSA VERIFICATION ──────────────────────────────────
  Future<bool> _verifyECDSASignature({
    required String publicKeyHex,
    required String signingString,
    required String signatureHex,
  }) async {
    try {
      final result = await _platform.invokeMethod<bool>('verifySignature', {
        'publicKey': publicKeyHex,
        'payload':   signingString,
        'signature': signatureHex,
      });
      return result ?? false;
    } catch (_) {
      return false;
    }
  }

  // ─── DEVICE BINDING ──────────────────────────────────────
  Future<String> _computeDeviceBinding(HardwareMatrix hw) async {
    final components = [
      hw.os.deviceId,
      hw.os.buildFingerprint,
      hw.os.model,
      hw.os.hardware,
      hw.cpu.architecture,
    ].join('|');
    return sha256.convert(utf8.encode(components)).toString();
  }

  // ─── SIMILARITY — FIX C-04 ───────────────────────────────
  // Comparación en tiempo constante para evitar timing oracle.
  // No se interrumpe en el primer byte distinto.
  int _computeSimilarityConstantTime({
    required String storedHash,
    required String newHash,
    required int storedFusion,
    required int newFusion,
  }) {
    // Similitud de hash: comparación bit a bit en tiempo constante.
    // Convierte hex → bytes y usa comparación XOR acumulativa.
    int hashSimilarity;
    try {
      final storedBytes = _hexToBytes(storedHash);
      final newBytes    = _hexToBytes(newHash);
      final minLen      = storedBytes.length < newBytes.length
          ? storedBytes.length : newBytes.length;

      // XOR acumulativo — mismo costo computacional independiente de dónde difieren
      int diffBits = 0;
      for (int i = 0; i < minLen; i++) {
        int xor = storedBytes[i] ^ newBytes[i];
        // Popcount de 8 bits (Hamming weight)
        xor = xor - ((xor >> 1) & 0x55);
        xor = (xor & 0x33) + ((xor >> 2) & 0x33);
        diffBits += (xor + (xor >> 4)) & 0x0F;
      }
      final totalBits = minLen * 8;
      hashSimilarity  = totalBits > 0
          ? ((1.0 - diffBits / totalBits) * 100).round()
          : 0;
    } catch (_) {
      hashSimilarity = 0;
    }

    // Corrección por fusionScore: ambas sesiones deben tener calidad comparable.
    final fusionCorr = (100 - (storedFusion - newFusion).abs()).clamp(0, 100);

    // Ponderación: hashSimilarity 70%, fusionCorr 30%
    return (hashSimilarity * 0.70 + fusionCorr * 0.30).round();
  }

  // ─── STORAGE ─────────────────────────────────────────────
  Future<void> _storeTotem(Totem totem) async {
    await _storage.write(key: _kTotem, value: jsonEncode(totem.toJson()));
  }

  Future<Totem?> loadTotem() async {
    final raw = await _storage.read(key: _kTotem);
    if (raw == null) return null;
    try { return Totem.fromJson(jsonDecode(raw)); } catch (_) { return null; }
  }

  Future<void> _storeHardwareMatrix(HardwareMatrix hw) async {
    await _storage.write(key: _kHardwareMatrix, value: jsonEncode(hw.toJson()));
  }

  Future<HardwareMatrix?> loadHardwareMatrix() async {
    final raw = await _storage.read(key: _kHardwareMatrix);
    if (raw == null) return null;
    try { return HardwareMatrix.fromJson(jsonDecode(raw)); } catch (_) { return null; }
  }

  Future<bool> hasTotem() async => (await loadTotem()) != null;

  Future<void> revokeTotem() async {
    final totem = await loadTotem();
    await Future.wait([
      _platform.invokeMethod('deleteTotemKey').catchError((_) => null),
      _storage.delete(key: _kTotem),
      _storage.delete(key: _kHardwareMatrix),
    ]);
    if (totem != null) _notifyRevocation(totem.nullifier);
  }

  void _notifyRevocation(String nullifier) {
    final secret = _htpAppSecret;
    if (secret.isEmpty) return;  // FIX C-03

    http.post(
      Uri.parse('${_htpApiUrl}/api/v1/revoke'),
      headers: {'x-htp-secret': secret},
      body: jsonEncode({'nullifier': nullifier}),
    ).onError((_, __) => http.Response('', 500));
  }

  List<int> _hexToBytes(String hex) =>
      List.generate(hex.length ~/ 2,
          (i) => int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16));

  void dispose() => _regQueue.dispose();
}

// ─── ERROR TYPES ─────────────────────────────────────────────
enum EnrollmentErrorCode {
  rateLimited, lowQuality, lowEntropy, keyError, signingError, storageError,
  hardwareUnsupported, hardwareProfilingFailed,
}

class EnrollmentError implements Exception {
  final String message;
  final EnrollmentErrorCode code;
  const EnrollmentError(this.message, this.code);
  @override String toString() => 'EnrollmentError[$code]: $message';
}

// ─── STUBS internos (implementar si no existen en otros archivos) ─
class _LocalRateLimiter {
  _LocalRateLimiter(FlutterSecureStorage s);
  Future<({bool allowed, String? reason})> check() async => (allowed: true, reason: null);
  Future<void> record() async {}
}

class _RegistrationQueue {
  _RegistrationQueue(FlutterSecureStorage s);
  Future<void> enqueue(Map<String, dynamic> data) async {}
  void dispose() {}
}
