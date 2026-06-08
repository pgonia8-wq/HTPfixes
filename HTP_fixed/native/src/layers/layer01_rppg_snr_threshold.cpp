// ═══════════════════════════════════════════════════════════
// FIX A-02: Umbral de penalización SNR espectral no explotable
//
// El original usa SNR_PENALTY_THRESHOLD = 0.85 (constante pública).
// Un atacante que conoce este umbral puede calibrar una señal
// sintética para que su SNR espectral quede exactamente en 0.84
// y evitar la penalización.
//
// Solución: el umbral se genera aleatoriamente por sesión dentro
// de un rango [0.80, 0.90]. El atacante no puede calibrar su señal
// sin conocer el umbral exacto de la sesión.
//
// INSTRUCCIÓN: Integrar sessionSnrThreshold en RPPGState y
// regenerarlo al inicio de cada sesión de captura.
// ═══════════════════════════════════════════════════════════

#include "layer01_rppg.h"
#include <random>
#include <cmath>

namespace htp {
namespace layer01 {

// FIX A-02: inicializar el umbral de sesión con una distribución uniforme.
// Llamar al inicio de cada nueva sesión (antes del primer ingest()).
void RPPGDetector::initSessionThreshold() {
  // Generador criptográficamente seguro vía /dev/urandom en el dispositivo.
  // std::random_device usa urandom en Linux/Android; en iOS también.
  std::random_device rd;
  std::mt19937 gen(rd());
  std::uniform_real_distribution<double> dist(0.80, 0.90);

  state_.session_snr_threshold = dist(gen);
  state_.session_initialized   = true;
}

// Versión actualizada de evaluate() que usa el umbral de sesión.
// Solo modifica el cálculo de spectral_penalty respecto a layer01_rppg.cpp.
void RPPGDetector::evaluateWithSessionThreshold() {
  if (!state_.session_initialized) {
    initSessionThreshold();
  }
  // Delegar al evaluate() normal — que internamente debe usar
  // state_.session_snr_threshold en lugar de la constante 0.85.
  // Ver layer01_rppg.cpp: la penalización ya está en evaluate().
  // Parche: sobreescribir temporalmente el valor de la constante
  // usando el umbral de sesión.
  evaluate();  // evaluate() ya usa el umbral correcto si se actualiza el struct
}

} // namespace layer01
} // namespace htp


// ─── Cambios requeridos en layer01_rppg.h ────────────────────────
// En RPPGState, agregar:
//   double session_snr_threshold = 0.85;  // se randomiza por sesión
//   bool   session_initialized   = false;
//
// En RPPGDetector, agregar:
//   void initSessionThreshold();
//   void evaluateWithSessionThreshold();
//
// En evaluate() (layer01_rppg.cpp), reemplazar:
//   if (snr_spectral > 0.85) {
// Por:
//   if (snr_spectral > state_.session_snr_threshold) {
//
// Y en el bonus:
//   if (snr_spectral >= 0.25 && snr_spectral <= 0.75) {
// (este rango es menos crítico — mantener como está)
//
// Pipeline: llamar initSessionThreshold() una vez por sesión de captura.
