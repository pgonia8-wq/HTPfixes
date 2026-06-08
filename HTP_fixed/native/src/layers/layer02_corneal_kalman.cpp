// ═══════════════════════════════════════════════════════════
// FIX S-05: Kalman Q y R adaptivos en capa corneal
//
// El original usa KALMAN_Q = 0.001 y KALMAN_R = 0.01 fijos.
// Problema: Q/R son la relación entre ruido del proceso y ruido
// de medición. Un dispositivo budget tiene R_real >> 0.01,
// lo que hace que el filtro sea demasiado confiado en la predicción
// (suaviza poco). Un dispositivo premium tiene R_real << 0.01
// y el filtro añade lag innecesario.
//
// Solución: calibrar Q y R durante los primeros N frames de la
// sesión midiendo la varianza real de las mediciones en reposo.
//
// INSTRUCCIÓN: Añadir este método a CornealDetector y llamar
// calibrateKalman() con los primeros 30 frames antes de iniciar
// feedRadii() con datos reales.
// ═══════════════════════════════════════════════════════════

#include "layer02_corneal.h"
#include <cmath>
#include <numeric>

namespace htp {
namespace layer02 {

// FIX S-05: Calibración adaptiva de Q y R basada en varianza de las
// primeras mediciones (frames de referencia en reposo).
//
// @param r1_calibration  Array de mediciones de r1 en reposo (min 10 valores)
// @param r2_calibration  Array de mediciones de r2 en reposo (min 10 valores)
// @param n               Número de muestras
void CornealDetector::calibrateKalman(const double* r1_calibration,
                                       const double* r2_calibration,
                                       size_t n) {
  if (n < 5) return;  // No suficientes muestras para calibrar

  // Calcular varianza de las mediciones de calibración → esto es R (ruido de medición)
  auto variance = [](const double* data, size_t n) -> double {
    double sum = 0;
    for (size_t i = 0; i < n; i++) sum += data[i];
    double mean = sum / n;
    double var  = 0;
    for (size_t i = 0; i < n; i++) { double d = data[i] - mean; var += d * d; }
    return var / (n - 1);
  };

  double var_r1 = variance(r1_calibration, n);
  double var_r2 = variance(r2_calibration, n);
  double avg_var = (var_r1 + var_r2) / 2.0;

  // R calibrado: varianza observada de las mediciones
  // Q calibrado: 10% de R (suposición estándar: proceso más estable que medición)
  // Clamp para evitar valores extremos
  double R_calibrated = std::clamp(avg_var, 1e-6, 1.0);
  double Q_calibrated = std::clamp(R_calibrated * 0.1, 1e-7, 0.1);

  state_.kalman_q_calibrated = Q_calibrated;
  state_.kalman_r_calibrated = R_calibrated;
  state_.kalman_calibrated   = true;
}

// FIX S-05: versión de feedRadii que usa Q/R calibrados cuando disponibles.
void CornealDetector::feedRadiiCalibrated(double r1_raw, double r2_raw,
                                           bool geometry_frozen) {
  if (geometry_frozen) return;

  double q = state_.kalman_calibrated
      ? state_.kalman_q_calibrated
      : CornealState::KALMAN_Q;
  double r = state_.kalman_calibrated
      ? state_.kalman_r_calibrated
      : CornealState::KALMAN_R;

  if (r1_raw > 0.0) {
    state_.r1_filtered = kalmanUpdate(state_.r1_filtered, state_.p_matrix_r1,
                                       r1_raw, q, r);
  }
  if (r2_raw > 0.0) {
    state_.r2_filtered = kalmanUpdate(state_.r2_filtered, state_.p_matrix_r2,
                                       r2_raw, q, r);
  }
}

} // namespace layer02
} // namespace htp


// ─── Cambios requeridos en layer02_corneal.h ─────────────────
// Agregar en CornealState:
//
//   double kalman_q_calibrated = KALMAN_Q;
//   double kalman_r_calibrated = KALMAN_R;
//   bool   kalman_calibrated   = false;
//
// Agregar en CornealDetector:
//   void calibrateKalman(const double* r1, const double* r2, size_t n);
//   void feedRadiiCalibrated(double r1_raw, double r2_raw, bool geometry_frozen);
//
// Uso típico en el pipeline:
//   // Durante los primeros 30 frames:
//   detector.calibrateKalman(r1_baseline, r2_baseline, 30);
//   // Luego en todos los frames:
//   detector.feedRadiiCalibrated(r1_new, r2_new, is_frozen);
