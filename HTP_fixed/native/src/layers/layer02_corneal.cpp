#include "layer02_corneal.h"
#include <numeric>
#include <cmath>
#include <algorithm>

namespace htp {
namespace layer02 {

void CornealDetector::ingest(double centroid_x, double centroid_y,
                              uint64_t timestamp_us) {
  state_.center_x_history[state_.head] = centroid_x;
  state_.center_y_history[state_.head] = centroid_y;
  state_.ts_history[state_.head]        = timestamp_us;
  state_.head = (state_.head + 1) % state_.history_size;
  if (state_.count < state_.history_size) state_.count++;
  state_.dirty = true;
}

void CornealDetector::feedRadii(double r1_raw, double r2_raw, bool geometry_frozen) {
  if (geometry_frozen) return;
  if (r1_raw > 0.0) {
    state_.r1_filtered = kalmanUpdate(state_.r1_filtered, state_.p_matrix_r1,
                                       r1_raw, CornealState::KALMAN_Q, CornealState::KALMAN_R);
  }
  if (r2_raw > 0.0) {
    state_.r2_filtered = kalmanUpdate(state_.r2_filtered, state_.p_matrix_r2,
                                       r2_raw, CornealState::KALMAN_Q, CornealState::KALMAN_R);
  }
}

void CornealDetector::evaluate() {
  if (!state_.dirty) return;
  if (state_.count < 10) {
    state_.saccade_score = 0.0;
    state_.blink_score   = 0.0;
    state_.dirty = false;
    return;
  }

  const size_t n = state_.count;
  std::vector<double> xs(n), ys(n);
  std::vector<uint64_t> ts(n);
  for (size_t i = 0; i < n; i++) {
    size_t idx = (state_.head - n + i + state_.history_size) % state_.history_size;
    xs[i] = state_.center_x_history[idx];
    ys[i] = state_.center_y_history[idx];
    ts[i] = state_.ts_history[idx];
  }

  // FIX B-03: updateAdaptiveBufferSize ya NO reinicia head/count.
  // Solo actualiza el tamaño máximo — los datos existentes se conservan.
  updateAdaptiveBufferSize(ts.data(), n);

  // ── Motion detection ───────────────────────────────────────
  if (n >= 2) {
    double dx = xs[n-1] - xs[n-2];
    double dy = ys[n-1] - ys[n-2];
    double velocity = std::sqrt(dx * dx + dy * dy);

    if (velocity > CornealState::SACCADE_THRESHOLD_PX) {
      state_.motion_lock_active = true;
      state_.motion_state       = MotionState::Locked;
      state_.last_saccade_ts    = ts[n-1];
    } else if (state_.motion_lock_active) {
      uint64_t elapsed = ts[n-1] - state_.last_saccade_ts;
      if (elapsed > CornealState::LOCK_DURATION_US) {
        state_.motion_lock_active = false;
        state_.motion_state       = MotionState::Stable;
      }
    }
  }

  // ── Micro-saccade score ────────────────────────────────────
  double mean_x = computeMean(xs.data(), n);
  double mean_y = computeMean(ys.data(), n);
  double std_x  = computeStdDev(xs.data(), n, mean_x);
  double std_y  = computeStdDev(ys.data(), n, mean_y);
  double spatial_std = std::sqrt(std_x * std_x + std_y * std_y);

  if (state_.motion_lock_active) {
    // Durante lock de movimiento: suspender score, no asignar piso falso.
    // FIX A-03: El original daba 0.1 de piso durante lock, lo que
    // permitía mantener score con movimiento inducido artificialmente.
    state_.saccade_score = 0.0;
  } else if (spatial_std < 0.01) {
    state_.saccade_score = 0.0;
  } else if (spatial_std >= 0.5 && spatial_std <= 2.5) {
    double centered = 1.0 - std::abs(spatial_std - 1.5) / 1.0;
    state_.saccade_score = std::clamp(centered, 0.0, 1.0);
  } else if (spatial_std < 0.5) {
    state_.saccade_score = spatial_std / 0.5 * 0.6;
  } else {
    state_.saccade_score = std::clamp(1.0 - (spatial_std - 2.5) / 5.0, 0.0, 0.6);
  }

  // ── Blink dynamics ─────────────────────────────────────────
  if (state_.r2_filtered > 0.0 && state_.r1_filtered > 0.0) {
    double ratio = state_.r1_filtered / state_.r2_filtered;
    if (ratio < 0.25) {
      state_.blink_score = 0.95;
    } else {
      state_.blink_score *= 0.9;
      if (state_.blink_score < 0.01) state_.blink_score = 0.0;
    }
  }

  state_.dirty = false;
}

void CornealDetector::reset() {
  state_ = CornealState{};
}

double CornealDetector::kalmanUpdate(double& estimate, double& p_matrix,
                                      double measurement, double q, double r) {
  double p_pred = p_matrix + q;
  double k_gain = p_pred / (p_pred + r);
  estimate  = estimate + k_gain * (measurement - estimate);
  p_matrix  = (1.0 - k_gain) * p_pred;
  return estimate;
}

double CornealDetector::computeStdDev(const double* data, size_t n, double mean) {
  if (n < 2) return 0.0;
  double sum = 0.0;
  for (size_t i = 0; i < n; i++) {
    double diff = data[i] - mean;
    sum += diff * diff;
  }
  return std::sqrt(sum / static_cast<double>(n - 1));  // muestral
}

double CornealDetector::computeMean(const double* data, size_t n) {
  if (n == 0) return 0.0;
  return std::accumulate(data, data + n, 0.0) / static_cast<double>(n);
}

// FIX B-03: Ya no reinicia head/count al cambiar el tamaño.
// Actualiza history_size solamente; los datos existentes son válidos.
// El buffer circular seguirá siendo indexado correctamente mientras
// count <= nueva history_size. Si count > nueva_history_size se recorta
// lógicamente sin perder los datos más recientes.
void CornealDetector::updateAdaptiveBufferSize(const uint64_t* ts, size_t n) {
  if (n < 10) return;

  double duration_sec = static_cast<double>(ts[n-1] - ts[0]) / 1'000'000.0;
  if (duration_sec <= 0.0) return;

  double real_fps = static_cast<double>(n - 1) / duration_sec;
  state_.smoothed_fps = state_.smoothed_fps * 0.9 + real_fps * 0.1;

  size_t new_size = static_cast<size_t>(std::round(state_.smoothed_fps * 3.0));
  new_size = std::clamp(new_size, CornealState::MIN_HISTORY, CornealState::MAX_HISTORY);

  size_t old_size = state_.history_size;
  if (std::abs(static_cast<int>(new_size) - static_cast<int>(old_size)) <=
      static_cast<int>(old_size * 0.05)) {
    return;  // Cambio insignificante (<5%), no hacer nada
  }

  // Solo actualizar el tamaño máximo.
  // Si count > new_size, la siguiente vuelta del buffer circular
  // sobreescribirá los datos más antiguos automáticamente.
  state_.history_size = new_size;
  if (state_.count > new_size) {
    // Ajustar count para reflejar ventana válida sin resetear head
    state_.count = new_size;
  }
  // NO se toca state_.head ni state_.count = 0
}

} // namespace layer02
} // namespace htp
