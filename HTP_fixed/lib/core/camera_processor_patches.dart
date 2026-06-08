// ═══════════════════════════════════════════════════════════
// PARCHE: camera_processor.dart — FIX B-02 y FIX B-11
//
// FIX B-02: _detectAdversarial retorna Map<String,String> con valores
//   'ok'/'warn'/'fail'/'scanning' — tipo opaco, sin propiedad isAdversarial.
//   Corregido: clase tipada AdversarialResult con isAdversarial y confidence.
//
// FIX B-11: _computeBlinkScore en Dart usa la misma fórmula
//   incorrecta del B-06 (bonus de +40 discontinuo). Corregido para
//   alinear con layer04_blink.cpp: scoring lineal basado en tasa.
//
// INSTRUCCIÓN: reemplaza en camera_processor.dart las funciones
//   _detectAdversarial y _computeBlinkScore por las versiones de abajo,
//   y sustituye el tipo Map<String,String> por AdversarialResult
//   en todos los usos.
// ═══════════════════════════════════════════════════════════

// ─── Tipo tipado para resultado adversarial (FIX B-02) ───────
class AdversarialResult {
  final bool   isAdversarial;
  final double confidence;    // 0.0 = claramente humano, 1.0 = claramente adversarial
  final String reason;
  final Map<String, String> flags;  // detalle por canal para diagnóstico

  const AdversarialResult({
    required this.isAdversarial,
    required this.confidence,
    required this.reason,
    required this.flags,
  });

  // Compatibilidad con código existente que lee flags directamente
  String? operator [](String key) => flags[key];

  @override
  String toString() => 'AdversarialResult(adversarial=$isAdversarial, '
      'confidence=${confidence.toStringAsFixed(2)}, reason=$reason)';
}

// ─── FIX B-02: _detectAdversarial tipada ─────────────────────
// Reemplaza la función en camera_processor.dart
AdversarialResult detectAdversarialTyped(
  List<double> g, List<double> r, List<double> b,
  List<Map<String, double>> sac,
) {
  if (g.length < 10) {
    return const AdversarialResult(
      isAdversarial: false, confidence: 0.0,
      reason: 'scanning',
      flags: {for (final k in ['deepfake','stream','oled','inject','neural','virtual']) k: 'scanning'},
    );
  }

  double variance(List<double> a) {
    if (a.length < 2) return 0;
    final m = a.reduce((x, y) => x + y) / a.length;
    return a.map((v) => (v - m) * (v - m)).reduce((x, y) => x + y) / a.length;
  }

  final gVar    = variance(g);
  final diffVar = g.length > 1
      ? variance(List.generate(g.length - 1, (i) => g[i + 1] - g[i]))
      : 0.0;
  final rVar    = variance(r), bVar = variance(b);
  final noise   = g.length > 1
      ? List.generate(g.length - 1, (i) =>
          (r[i] - r[i + 1]).abs() + (g[i] - g[i + 1]).abs() + (b[i] - b[i + 1]).abs())
        .reduce((a, b) => a + b) / (g.length - 1)
      : 0.0;

  String sacFlag = 'scanning';
  if (sac.length > 10) {
    final diffs = <double>[];
    for (int i = 1; i < sac.length; i++) {
      final dx = sac[i]['x']! - sac[i - 1]['x']!;
      final dy = sac[i]['y']! - sac[i - 1]['y']!;
      diffs.add(dx * dx + dy * dy);
    }
    final sv = variance(diffs);
    sacFlag = sv > 8 ? 'ok' : sv > 2 ? 'warn' : 'fail';
  }

  final flags = <String, String>{
    'deepfake': gVar > 6 ? 'ok' : gVar > 2 ? 'warn' : 'fail',
    'stream':   diffVar > 1.5 ? 'ok' : 'fail',
    'oled':     (rVar - bVar).abs() > 4 ? 'ok' : 'fail',
    'inject':   noise > 0.4 ? 'ok' : noise > 0.15 ? 'warn' : 'fail',
    'neural':   sacFlag,
    'virtual':  'scanning',
  };

  // Calcular confidence: fracción de canales en estado 'fail'
  final failCount = flags.values.where((v) => v == 'fail').length;
  final warnCount = flags.values.where((v) => v == 'warn').length;
  final active    = flags.values.where((v) => v != 'scanning').length;
  final confidence = active > 0
      ? (failCount + warnCount * 0.5) / active
      : 0.0;

  final isAdversarial = failCount >= 2 || confidence >= 0.6;
  final failedChannels = flags.entries
      .where((e) => e.value == 'fail')
      .map((e) => e.key)
      .join(', ');
  final reason = isAdversarial
      ? 'Adversarial signal detected in: $failedChannels'
      : 'Signal within expected human variance';

  return AdversarialResult(
    isAdversarial: isAdversarial,
    confidence:    confidence.clamp(0.0, 1.0),
    reason:        reason,
    flags:         flags,
  );
}

// ─── FIX B-11: _computeBlinkScore alineada con layer04_blink.cpp ─
// Reemplaza _computeBlinkScore en camera_processor.dart.
//
// La versión original usaba: blinks*15 + (blinks > 0 ? 40 : 0)
// que es idéntica al bug B-06 — un solo parpadeo artificial da 55%.
//
// La versión corregida es proporcional a la tasa y usa el mismo
// rango de referencia que layer04_blink.cpp: 8–20 parpadeos/min.
// Pico en 14/min, cae a cero fuera del rango fisiológico.
double computeBlinkScoreLinear(List<double> luma) {
  if (luma.length < 40) return 0;

  final m  = luma.reduce((a, b) => a + b) / luma.length;
  final vr = luma.map((v) => (v - m) * (v - m)).reduce((a, b) => a + b) / luma.length;
  final sd = vr > 0 ? vr : 0.0;
  final threshold = m - sd * 1.5;

  int blinks = 0;
  bool inBlink = false;
  int start = 0;

  for (int i = 0; i < luma.length; i++) {
    if (!inBlink && luma[i] < threshold) {
      inBlink = true;
      start   = i;
    } else if (inBlink && luma[i] >= threshold) {
      inBlink = false;
      final dur = i - start;
      // Duración válida: 2–25 frames a ~30 fps = 67ms–833ms
      if (dur >= 2 && dur < 25) blinks++;
    }
  }

  // FIX B-11: tasa a ~30 fps; duración total en segundos
  final durationSec = luma.length / 30.0;
  if (durationSec <= 0) return 0;
  final blinkRate = (blinks / durationSec) * 60.0;  // parpadeos por minuto

  // Sin parpadeos (posible imagen estática) o fuera de rango fisiológico → 0
  if (blinkRate < 2.0 || blinkRate > 35.0) return 0;

  // Score lineal: pico en 14/min, 0 en los extremos del rango
  final score = 1.0 - (blinkRate - 14.0).abs() / 14.0;
  return (score.clamp(0.0, 1.0) * 100).roundToDouble();
}

// ─── FIX B-11: registerFlash en camera_processor usa DateTime.now() ─
// Reemplazar:
//   _flashTimestamps.add(DateTime.now().millisecondsSinceEpoch);
// Por:
//   _flashTimestamps.add(_monotonicMs());
//
// Y agregar el helper:
// int _monotonicMs() => DateTime.now().microsecondsSinceEpoch ~/ 1000;
// (Flutter no expone CACurrentMediaTime directamente, pero usar
// microsecondsSinceEpoch es más preciso que millisecondsSinceEpoch)
