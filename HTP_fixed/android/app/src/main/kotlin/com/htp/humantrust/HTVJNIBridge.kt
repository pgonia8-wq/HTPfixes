package com.htp.humantrust

// FIX B-01: HTVJNIBridge y HTVNativePlugin cargaban "htp_engine" cada uno,
// y HTVJNIBridge además cargaba "htp_engine_shared" (librería que no existe
// en CMakeLists.txt — sería un crash en runtime si se intentara cargar).
// Solución: una sola carga de la librería real, en un companion object
// compartido a través de un singleton thread-safe.
// HTVNativePlugin ya no hace System.loadLibrary — solo referencia NativeLib.
object NativeLib {
    val loaded: Boolean by lazy {
        System.loadLibrary("htp_engine")
        true
    }
}

import android.hardware.Sensor
import android.hardware.SensorEvent
import android.media.Image
import java.nio.ByteBuffer

class HTVJNIBridge {

    companion object {
        init {
            // Un único punto de carga. NativeLib.loaded es lazy + thread-safe.
            NativeLib.loaded
        }

        private const val SNAPSHOT_LEN        = 32
        private const val FEATURE_HASH_HEX_LEN = 64
    }

    external fun htp_init(): Int
    external fun htp_reset()
    external fun htp_process_yuv_frame(
        yPlane: ByteArray, yLen: Int,
        uvPlane: ByteArray, uvLen: Int,
        width: Int, height: Int,
        yStride: Int, uvStride: Int,
        timestampMs: Long
    )
    external fun htp_imu_push_gyro(x: Float, y: Float, z: Float, timestampMs: Long)
    external fun htp_imu_push_accel(x: Float, y: Float, z: Float, timestampMs: Long)
    external fun htp_compute_snapshot(out: FloatArray, outLen: Int): Int
    external fun htp_compute_feature_hash(
        snapshot: FloatArray, snapshotLen: Int,
        irisSectors: IntArray, irisLen: Int
    ): String
    external fun htp_sensor_fingerprint_score(): Float
    external fun htp_detect_adversarial(snapshot: FloatArray, snapshotLen: Int): Int
    external fun htp_get_iris_hash(): String   // FIX Sybil: SHA-256 del iris code estable

    fun initialize() {
        val rc = htp_init()
        require(rc == 0) { "htp_init failed with code=$rc" }
    }

    fun reset() = htp_reset()

    fun pushCameraImage(image: Image) {
        require(image.format == android.graphics.ImageFormat.YUV_420_888) {
            "Unsupported image format: ${image.format}"
        }
        val planes = image.planes
        require(planes.size >= 3) { "YUV image must expose 3 planes" }

        val yPlane  = planes[0]
        val uPlane  = planes[1]
        val vPlane  = planes[2]
        val yBytes  = extractPlaneBytes(yPlane.buffer)
        val uvBytes = interleaveUV(uPlane.buffer, vPlane.buffer)

        htp_process_yuv_frame(
            yBytes, yBytes.size, uvBytes, uvBytes.size,
            image.width, image.height,
            yPlane.rowStride, uPlane.rowStride,
            image.timestamp / 1_000_000L
        )
    }

    fun pushSensorEvent(event: SensorEvent) {
        val tsMs = event.timestamp / 1_000_000L
        when (event.sensor.type) {
            Sensor.TYPE_GYROSCOPE -> {
                if (event.values.size >= 3)
                    htp_imu_push_gyro(event.values[0], event.values[1], event.values[2], tsMs)
            }
            Sensor.TYPE_ACCELEROMETER -> {
                if (event.values.size >= 3)
                    htp_imu_push_accel(event.values[0], event.values[1], event.values[2], tsMs)
            }
        }
    }

    fun computeSnapshotMap(): Map<String, Any> {
        val out = FloatArray(SNAPSHOT_LEN)
        val rc  = htp_compute_snapshot(out, out.size)
        require(rc == 0) { "htp_compute_snapshot failed with code=$rc" }

        val fingerprint      = htp_sensor_fingerprint_score()
        require(!fingerprint.isNaN()) { "Invalid fingerprint score" }

        val adversarialFlags = htp_detect_adversarial(out, out.size)
        require(adversarialFlags >= 0) { "htp_detect_adversarial failed" }

        return mapOf(
            "snapshot"               to out.toList(),
            "sensorFingerprintScore" to fingerprint.toDouble(),
            "adversarial"            to (adversarialFlags != 0),
            "adversarialFlags"       to adversarialFlags,
            "blocked"                to (fingerprint < 0.4f || adversarialFlags != 0)
        )
    }

    fun computeFeatureHash(snapshot: FloatArray, irisSectors: IntArray): String {
        require(snapshot.size == SNAPSHOT_LEN) { "snapshot length must be $SNAPSHOT_LEN" }
        val hex = htp_compute_feature_hash(snapshot, snapshot.size, irisSectors, irisSectors.size)
        require(hex.length == FEATURE_HASH_HEX_LEN) { "feature hash length invalid: ${hex.length}" }
        require(hex.matches(Regex("^[0-9a-f]{64}$")))  { "feature hash malformed" }
        return hex
    }

    // FIX Sybil: expone el iris hash SHA-256 del iris code estable para
    // que Flutter lo incluya en featuresHash y en el payload firmado.
    fun getIrisHash(): String? {
        return try {
            val h = htp_get_iris_hash()
            if (h.length == 64) h else null
        } catch (_: Exception) { null }
    }

    private fun extractPlaneBytes(buffer: ByteBuffer): ByteArray {
        val dup = buffer.duplicate()
        val out = ByteArray(dup.remaining())
        dup.get(out)
        return out
    }

    private fun interleaveUV(uBuffer: ByteBuffer, vBuffer: ByteBuffer): ByteArray {
        val u  = uBuffer.duplicate(); val v = vBuffer.duplicate()
        val ub = ByteArray(u.remaining()); val vb = ByteArray(v.remaining())
        u.get(ub); v.get(vb)
        val minLen = minOf(ub.size, vb.size)
        val out = ByteArray(minLen * 2)
        var j = 0
        for (i in 0 until minLen) { out[j++] = ub[i]; out[j++] = vb[i] }
        return out
    }
}
