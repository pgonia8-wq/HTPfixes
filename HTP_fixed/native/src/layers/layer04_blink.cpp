#include "layer04_blink.h"
#include <numeric>
#include <cmath>

namespace htp {
namespace layer04 {

void BlinkDetector::ingest(double luma, uint64_t timestamp_us) {
  state_.luma_buffer[state_.head] = luma;
  state_.ts_buffer[state_.head] = timestamp_us;
  state_.head = (state_.head + 1) % BlinkState::MAX_SAMPLES;
  if (state_.count < BlinkState::MAX_SAMPLES) state_.count++;
  state_.dirty = true;
}

void BlinkDetector::evaluate() {
  if (!state_.dirty) return;
  if (state_.count < BlinkState::MIN_SAMPLES) {
    state_.blink_score = 0.0;
    state_.blink_count = 0;
    state_.mean_luma = 0.0;
    state_.std_luma = 0.0;
    state_.dirty = false;
    return;
  }

  const size_t n = state_.count;
  std::vector<double> luma(n);
  std::vector<uint64_t> ts(n);
  for (size_t i = 0; i < n; i++) {
    size_t idx = (state_.head - n + i + BlinkState::MAX_SAMPLES) % BlinkState::MAX_SAMPLES;
    luma[i] = state_.luma_buffer[idx];
    ts[i]   = state_.ts_buffer[idx];
  }

  // FIX B-12: usar desviación estándar muestral (÷ n-1) para
  // no subestimar la varianza en ventanas cortas.
  double mean = computeMean(luma.data(), n);
  double sd   = computeSampleStdDev(luma.data(), n, mean);
  state_.mean_luma = mean;
  state_.std_luma  = sd;

  double threshold = mean - sd * BlinkState::BLINK_THRESHOLD_SD;

  int blinks = 0;
  bool in_blink = false;
  int blink_start = 0;

  for (size_t i = 0; i < n; i++) {
    if (!in_blink && luma[i] < threshold) {
      in_blink    = true;
      blink_start = static_cast<int>(i);
    } else if (in_blink && luma[i] >= threshold) {
      in_blink = false;
      int duration = static_cast<int>(i) - blink_start;
      if (duration >= BlinkState::MIN_BLINK_DURATION &&
          duration <= BlinkState::MAX_BLINK_DURATION) {
        blinks++;
      }
    }
  }

  state_.blink_count = blinks;

  // FIX B-06: Score lineal basado en tasa de parpadeo normalizada.
  // Humanos parpadean 8–20 veces/min; máxima puntuación a ~14/min.
  // Eliminado el bonus discontinuo de +40 que permitía 0.55 con un solo
  // parpadeo artificial.
  //
  // Tasa real derivada desde timestamps para ser FPS-independiente.
  double duration_sec = (n >= 2)
    ? static_cast<double>(ts[n-1] - ts[0]) / 1'000'000.0
    : 1.0;
  if (duration_sec <= 0.0) duration_sec = 1.0;

  double blink_rate_per_min = (static_cast<double>(blinks) / duration_sec) * 60.0;

  // Función de puntuación: 0 en 0 parpadeos/min, pico en 14/min, cae en extremos.
  //   score = 1 - |rate - 14| / 14   → clamp [0, 1]
  // Por debajo de 2/min (podría ser imagen estática) → 0.
  // Por encima de 35/min (nerviosismo extremo) → 0.
  double score = 0.0;
  if (blink_rate_per_min >= 2.0 && blink_rate_per_min <= 35.0) {
    score = 1.0 - std::abs(blink_rate_per_min - 14.0) / 14.0;
    score = std::clamp(score, 0.0, 1.0);
  }

  state_.blink_score = score;
  state_.dirty = false;
}

void BlinkDetector::reset() {
  state_ = BlinkState{};
}

double BlinkDetector::computeMean(const double* data, size_t n) {
  if (n == 0) return 0.0;
  return std::accumulate(data, data + n, 0.0) / static_cast<double>(n);
}

// FIX B-12: desviación estándar muestral (denominador n-1).
double BlinkDetector::computeSampleStdDev(const double* data, size_t n, double mean) {
  if (n < 2) return 0.0;
  double sum = 0.0;
  for (size_t i = 0; i < n; i++) {
    double diff = data[i] - mean;
    sum += diff * diff;
  }
  return std::sqrt(sum / static_cast<double>(n - 1));  // n-1 (muestral)
}

} // namespace layer04
} // namespace htp
