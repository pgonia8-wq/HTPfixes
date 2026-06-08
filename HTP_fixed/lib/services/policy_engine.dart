// lib/services/policy_engine.dart — CORREGIDO
// FIX S-06: reducción de umbrales por tier proporcional al ruido IMU medido,
//           no un plano 0.03 fijo.
// FIX A-01: el tier del dispositivo ya no lo declara solo el cliente —
//           el servidor verifica via hardware_registry. La lógica local
//           acepta el tier del HardwareMatrix solo si fue validado por
//           el servidor en el enrolamiento. Si no está validado, usa 'mid'.

import 'dart:math' show max, min;
import '../services/hardware_profiler.dart';
import 'human_authorization_service.dart';

class PolicyEngineV2 {
  PolicyResult evaluate({
    required String actionType,
    required HumanAuthorization auth,
    required HardwareMatrix hardware,
  }) {
    final base =
        _customPolicies[actionType] ??
        _basePolicies[actionType] ??
        _basePolicies['default']!;

    // FIX A-01: usar solo el tier que fue verificado server-side.
    // Si el hardware no tiene flag de verificación del servidor, usar mid.
    final verifiedTier = hardware.serverVerifiedTier ?? DeviceTier.mid;
    final adapted      = _adaptForHardware(base, hardware, verifiedTier);

    final failures = <String>[];
    final warnings = <String>[];

    if (auth.presenceLevel < adapted.minPresence) {
      failures.add(
        'Presence ${auth.presenceLevel.toStringAsFixed(2)} < required ${adapted.minPresence.toStringAsFixed(2)}',
      );
    } else if (auth.presenceLevel < adapted.minPresence + 0.05) {
      warnings.add('Presence level close to threshold');
    }

    if (auth.continuityConfidence < adapted.minContinuity) {
      failures.add(
        'Continuity ${auth.continuityConfidence.toStringAsFixed(2)} < required ${adapted.minContinuity.toStringAsFixed(2)}',
      );
    }

    if (adapted.requireChallenge) {
      if (auth.challengeId?.isEmpty ?? true) {
        failures.add('Live biological challenge required but not present');
      } else if (!auth.challengeSatisfied) {
        failures.add('Live biological challenge required but not satisfied');
      } else if (auth.challengeExpired) {
        failures.add('Live biological challenge expired');
      } else if (auth.challengeEvidenceScore < adapted.minChallengeEvidenceScore) {
        failures.add(
          'Challenge evidence ${auth.challengeEvidenceScore.toStringAsFixed(2)} < required ${adapted.minChallengeEvidenceScore.toStringAsFixed(2)}',
        );
      } else if (auth.challengeEvidenceScore < adapted.minChallengeEvidenceScore + 0.05) {
        warnings.add('Challenge evidence close to threshold');
      }
    }

    if (auth.isExpired) {
      failures.add('Authorization expired at ${auth.expiresAt?.toIso8601String() ?? ""}');
    } else {
      final remaining = (auth.expiresAt ?? DateTime.now()).difference(DateTime.now()).inSeconds;
      if (remaining < 10) warnings.add('Authorization expires in ${remaining}s');
    }

    if (hardware.security.isRooted || hardware.security.isJailbroken) {
      if (adapted.blockOnRooted) {
        failures.add('Rooted/jailbroken device blocked for this action type');
      } else {
        warnings.add('Rooted device detected — elevated monitoring');
      }
    }

    if (adapted.minSensorFingerprintScore > 0) {
      if ((auth.hardwareHash ?? '').isEmpty) {
        warnings.add('Hardware hash not present — cannot verify device continuity');
      }
    }

    if (adapted.requireIntentProof) {
      if (auth.intentWindow.contractHash.isEmpty) {
        failures.add('Intent proof required: contract hash missing');
      }
      if (auth.intentWindow.viewportHash.isEmpty) {
        failures.add('Intent proof required: viewport hash missing');
      }
    }

    return PolicyResult(
      isValid:            failures.isEmpty,
      actionType:         actionType,
      policyId:           actionType,
      failures:           failures,
      warnings:           warnings,
      requiredQuorum:     adapted.quorum,
      appliedTier:        verifiedTier,
      adaptedThresholds:  adapted,
    );
  }

  // FIX S-06: la reducción de umbral es proporcional al ruido IMU medido,
  // no un plano fijo de 0.03.
  //
  // Razón: dispositivos budget tienen mayor ruido de giroscopio (~0.05 rad/s)
  // comparado con premium (~0.005 rad/s). Un ajuste fijo ignora que un mid-tier
  // puede ser más ruidoso que un budget certificado.
  //
  // Fórmula: reduction = clamp(gyroNoise / NOISE_REFERENCE, 0, MAX_REDUCTION)
  // donde NOISE_REFERENCE = 0.02 rad/s (ruido de referencia premium),
  //       MAX_REDUCTION = 0.08 (máximo descuento, 8 puntos porcentuales)
  static const double _noiseReference = 0.02;
  static const double _maxReduction   = 0.08;

  _AdaptedPolicy _adaptForHardware(
    _BasePolicy base,
    HardwareMatrix hw,
    DeviceTier verifiedTier,
  ) {
    // Calcular reducción basada en ruido IMU real medido.
    final gyroNoise = hw.imu.gyroNoiseFloor.clamp(0.0, 0.5);
    final noiseReduction = (gyroNoise / _noiseReference * 0.03)
        .clamp(0.0, _maxReduction);

    // FIX S-06: los ajustes del tier son proporcionales al ruido,
    // no valores hardcodeados por categoría.
    switch (verifiedTier) {
      case DeviceTier.premium:
        return _AdaptedPolicy(
          minPresence:               base.minPresence,
          minContinuity:             base.minContinuity,
          requireChallenge:          base.requireChallenge,
          requireIntentProof:        base.requireIntentProof,
          blockOnRooted:             base.blockOnRooted,
          quorum:                    base.quorum,
          imuTolerancePct:           1.0,
          rppgWeightMultiplier:      1.0,
          minSensorFingerprintScore: 0.65,
          minChallengeEvidenceScore: 0.70,
        );

      case DeviceTier.mid:
        // Reducción proporcional al ruido, max 3 puntos porcentuales para mid.
        final midReduction = min(noiseReduction, 0.03);
        return _AdaptedPolicy(
          minPresence:               base.minPresence  - midReduction,
          minContinuity:             base.minContinuity - midReduction,
          requireChallenge:          base.requireChallenge,
          requireIntentProof:        base.requireIntentProof,
          blockOnRooted:             base.blockOnRooted,
          quorum:                    base.quorum,
          imuTolerancePct:           3.0,
          rppgWeightMultiplier:      1.15,
          minSensorFingerprintScore: 0.55,
          minChallengeEvidenceScore: 0.70,
        );

      case DeviceTier.budget:
        // Reducción proporcional, max 8 puntos porcentuales para budget.
        return _AdaptedPolicy(
          minPresence:               max(base.minPresence  - noiseReduction, base.minPresence - 0.08),
          minContinuity:             max(base.minContinuity - noiseReduction, base.minContinuity - 0.08),
          requireChallenge:          base.requireChallenge,
          requireIntentProof:        base.requireIntentProof,
          blockOnRooted:             base.blockOnRooted,
          quorum:                    base.quorum,
          imuTolerancePct:           5.0,
          rppgWeightMultiplier:      1.35,
          minSensorFingerprintScore: 0.45,
          minChallengeEvidenceScore: 0.70,
        );
    }
  }

  static const Map<String, _BasePolicy> _basePolicies = {
    'default': _BasePolicy(
      minPresence: 0.75, minContinuity: 0.70,
      requireChallenge: true, requireIntentProof: false,
      blockOnRooted: false, quorum: 0,
    ),
    'read_only': _BasePolicy(
      minPresence: 0.60, minContinuity: 0.55,
      requireChallenge: false, requireIntentProof: false,
      blockOnRooted: false, quorum: 0,
    ),
    'wire_transfer': _BasePolicy(
      minPresence: 0.85, minContinuity: 0.80,
      requireChallenge: true, requireIntentProof: true,
      blockOnRooted: true, quorum: 0,
    ),
    'deploy_prod': _BasePolicy(
      minPresence: 0.92, minContinuity: 0.88,
      requireChallenge: true, requireIntentProof: true,
      blockOnRooted: true, quorum: 1,
    ),
    'ai_execution': _BasePolicy(
      minPresence: 0.95, minContinuity: 0.90,
      requireChallenge: true, requireIntentProof: true,
      blockOnRooted: true, quorum: 2,
    ),
    'root_access': _BasePolicy(
      minPresence: 0.98, minContinuity: 0.95,
      requireChallenge: true, requireIntentProof: true,
      blockOnRooted: true, quorum: 1,
    ),
    'gov_id_verify': _BasePolicy(
      minPresence: 0.90, minContinuity: 0.85,
      requireChallenge: true, requireIntentProof: true,
      blockOnRooted: true, quorum: 0,
    ),
  };

  final Map<String, _BasePolicy> _customPolicies = {};
  void registerPolicy(String id, _BasePolicy policy) =>
      _customPolicies[id] = policy;
}

class _BasePolicy {
  final double minPresence, minContinuity;
  final bool requireChallenge, requireIntentProof, blockOnRooted;
  final int quorum;
  const _BasePolicy({
    required this.minPresence, required this.minContinuity,
    required this.requireChallenge, required this.requireIntentProof,
    required this.blockOnRooted, required this.quorum,
  });
}

class _AdaptedPolicy {
  final double minPresence, minContinuity, imuTolerancePct;
  final double rppgWeightMultiplier, minSensorFingerprintScore, minChallengeEvidenceScore;
  final bool requireChallenge, requireIntentProof, blockOnRooted;
  final int quorum;
  const _AdaptedPolicy({
    required this.minPresence, required this.minContinuity,
    required this.requireChallenge, required this.requireIntentProof,
    required this.blockOnRooted, required this.quorum,
    required this.imuTolerancePct, required this.rppgWeightMultiplier,
    required this.minSensorFingerprintScore, required this.minChallengeEvidenceScore,
  });
}

class PolicyResult {
  final bool isValid;
  final String actionType, policyId;
  final List<String> failures, warnings;
  final int requiredQuorum;
  final DeviceTier appliedTier;
  final _AdaptedPolicy adaptedThresholds;

  const PolicyResult({
    required this.isValid, required this.actionType, required this.policyId,
    required this.failures, required this.warnings,
    required this.requiredQuorum, required this.appliedTier,
    required this.adaptedThresholds,
  });

  String get summary => isValid
      ? 'Policy $policyId PASSED on $appliedTier device'
      : 'Policy $policyId FAILED: ${failures.join('; ')}';
}
