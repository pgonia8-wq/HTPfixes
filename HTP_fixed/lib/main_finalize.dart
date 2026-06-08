// ═══════════════════════════════════════════════════════════
// PARCHE: función _finalize() para EnrollmentScreen en main.dart
//
// FIX Sybil: solicitar irisHash al plugin nativo antes de
//            llamar a enroll(). El iris code estable (256 bytes)
//            se ha capturado durante la sesión de la cámara.
//
// Sustituye la función _finalize() completa en main.dart.
// Las demás funciones del archivo no cambian.
// ═══════════════════════════════════════════════════════════

// INSTRUCCIÓN DE INTEGRACIÓN:
// 1. Asegúrate de que HTVNativePlugin expone el canal 'getIrisHash'
//    que retorna un String (64 hex chars de SHA-256 del iris code estable),
//    o null si el iris code aún no está estable.
// 2. Reemplaza la función _finalize() existente en main.dart por la siguiente.

  Future<void> _finalize() async {
    _frameSub?.cancel();
    setState(() => _phase = 'processing');
    try {
      await _platform.invokeMethod('stopCapture');
      final snap = _snapshot;
      if (snap == null) throw Exception('No signal captured');

      // FIX Sybil: solicitar el hash del iris code estable al plugin nativo.
      // El plugin C++ habrá acumulado suficientes frames durante la sesión de 14s
      // para producir un código estable (STABILITY_FRAMES = 10 frames consecutivos).
      // Si el iris code no es estable (e.g. poca iluminación), irisHash es null
      // y el enrolamiento continúa sin él — el nullifier seguirá siendo de clave pública.
      String? irisHash;
      try {
        irisHash = await _platform.invokeMethod<String>('getIrisHash');
        // getIrisHash retorna '' si no está listo — normalizar a null
        if (irisHash != null && irisHash.isEmpty) irisHash = null;
      } catch (_) {
        irisHash = null;
      }

      // featuresHash: compromiso biométrico canónico.
      // Incluye scores (calidad de señal), bpm, frames, entropy,
      // y el irisHash cuando está disponible (ancla biométrica estable).
      final featuresInputMap = {
        'scores':  snap.scores,
        'bpm':     snap.bpm,
        'frames':  snap.frameCount,
        'entropy': snap.entropy,
        if (irisHash != null) 'ih': irisHash,  // FIX Sybil
      };
      final featuresInput = RFC8785.canonicalize(featuresInputMap);
      final featuresHash  = sha256.convert(utf8.encode(featuresInput)).toString();

      await ref.read(totemServiceProvider).enroll(
        snapshot:     snap,
        featuresHash: featuresHash,
        irisHash:     irisHash,    // FIX Sybil: pasado a enroll() para el payload firmado
      );
      setState(() => _phase = 'done');
      await Future.delayed(const Duration(seconds: 2));
      if (mounted) context.go('/identity');

    } on EnrollmentError catch (e) {
      setState(() {
        _phase    = 'idle';
        _errorMsg = e.message;
      });
    } catch (e) {
      setState(() {
        _phase    = 'error';
        _errorMsg = e.toString();
      });
    }
  }

// ═══════════════════════════════════════════════════════════
// CANAL NATIVO REQUERIDO: 'getIrisHash'
//
// Android (HTVNativePlugin.kt) — agregar en el when(call.method):
//   "getIrisHash" -> result.success(irisEngine?.getIrisHashHex() ?: "")
//
// iOS (HTVNativePlugin_v2.swift) — agregar en el switch case:
//   case "getIrisHash":
//       result(irisEngine?.getIrisHashHex() ?? "")
//
// C++ (iris_code.cpp) — ya corregido en HTP_fixed/native/src/layers/iris_code.cpp.
//   getIrisHash(char out_hex[65]) usa SHA-256 real vía htp::sha256_bytes().
// ═══════════════════════════════════════════════════════════
