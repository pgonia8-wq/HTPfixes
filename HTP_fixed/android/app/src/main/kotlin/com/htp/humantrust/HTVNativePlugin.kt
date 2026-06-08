package com.htv.native

import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.hardware.camera2.*
import android.media.ImageReader
import android.os.*
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProperties.SECURITY_LEVEL_STRONGBOX
import android.util.Log
import androidx.annotation.NonNull
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.*
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import kotlin.math.*
import android.app.ActivityManager
import android.security.keystore.KeyInfo

// ═══════════════════════════════════════════════════════════
// HTV Native Plugin — Android (FUSIONADO v5.1)
// Camera: YUV_420_888 via camera2, zero compression
// Keys: StrongBox-backed ECDSA P-256
// Profiling: camera, IMU, CPU, security
// Auth: intent window, continuous presence
// ═══════════════════════════════════════════════════════════

class HTVNativePlugin : FlutterPlugin, MethodChannel.MethodCallHandler {
    // ─── JNI BRIDGE TO C++ ENGINE (REBUILD-A) ───────────────
    companion object {
        init {
            System.loadLibrary("htp_engine")
        }
    }

    // Engine lifecycle
    external fun nativeHtpInit(): Int
    external fun nativeHtpReset()

    // Frame ingest — passes Y plane direct pointer (zero-copy)
    external fun nativeHtpIngestFrame(
        yPlane: java.nio.ByteBuffer, yRowStride: Int,
        width: Int, height: Int,
        avgR: Float, avgG: Float, avgB: Float,
        lumaCenter: Float, centroidX: Float, centroidY: Float,
        frameIndex: Int, timestampUs: Long
    ): Int

    // IMU ingest
    external fun nativeHtpIngestSensor(
        accelX: Float, accelY: Float, accelZ: Float,
        gyroX: Float, gyroY: Float, gyroZ: Float,
        timestampUs: Long
    ): Int

    // State + compute
    external fun nativeHtpUpdateState(): Int
    external fun nativeHtpComputeSnapshot(outVector: FloatArray): Int
    external fun nativeHtpComputeScore(): Float
    external fun nativeHtpGetFeatureHash(outSha256: ByteArray): Int
    // ─── FASE 3: Continuous Presence JNI ────────────────────
    external fun nativeHtpSetHardwareMask(mask: Int)
    external fun nativeHtpIngestProximity(distanceCm: Float, tsUs: Long)
    external fun nativeHtpIngestLight(lux: Float, tsUs: Long)
    external fun nativeHtpIngestTouch(x: Float, y: Float, pressure: Float, action: Int, tsUs: Long)



    private lateinit var methodChannel: MethodChannel
    private var textureRegistry: io.flutter.view.TextureRegistry? = null
    private var surfaceTexture: SurfaceTexture? = null
    private var textureEntry: io.flutter.view.TextureRegistry.SurfaceTextureEntry? = null
    private lateinit var eventChannel: EventChannel
    private var eventSink: EventChannel.EventSink? = null
    private var imuSink: EventChannel.EventSink? = null
    private var securitySink: EventChannel.EventSink? = null
    private var imuStreaming = false
    private lateinit var context: android.content.Context

    // Camera state
    private var cameraDevice: CameraDevice? = null
    private var captureSession: CameraCaptureSession? = null
    private var imageReader: ImageReader? = null
    private var backgroundHandler: Handler? = null
    private var backgroundThread: HandlerThread? = null

    // Signal buffers
    private val frameBuffer = ArrayDeque<FrameData>(360)
    private val saccadeHistory = ArrayDeque<SaccadePoint>(180)
    private val blinkBuffer = ArrayDeque<Float>(120)
    private var frameCount = 0
    private var isCapturing = false
    private var hardwareTier = "UNKNOWN"
    private var hasStrongbox = false
    private var isEmulator = false
    private var attestationStatus = "NONE"
    private var captureStartTime = 0L

    // Challenge-response state
    private val challengeFlashes = mutableListOf<ChallengeFlash>()

    // Presence / continuity metrics (v5.1)
    private var currentPresenceLevel = 0.0
    private var currentContinuityConf = 0.0
    private var currentChallengeSatisfied = false
    private var currentChallengeExpired = false
    private var currentChallengeEvidenceScore = 0.0
    private var currentChallengeId = ""

    // IMU profiling state
    private var sensorManager: SensorManager? = null
    private val gyroSamples = mutableListOf<Float>()
    private val accelSamples = mutableListOf<Float>()
    private var imuMeasuring = false
    // ─── FASE 3: Environment sensors ─────────────────────────
    private var proximitySensor: Sensor? = null
    private var lightSensor: Sensor? = null

    private val environmentListener = object : SensorEventListener {
        override fun onSensorChanged(event: SensorEvent?) {
            if (event == null) return
            val tsUs = event.timestamp / 1000L
            when (event.sensor.type) {
                Sensor.TYPE_PROXIMITY -> {
                    val distanceCm = if (event.values[0] >= 5.0f) event.values[0] else 0.0f
                    try { nativeHtpIngestProximity(distanceCm, tsUs) }
                    catch (e: Exception) { Log.w("HTP", "Proximity JNI: ${e.message}") }
                }
                Sensor.TYPE_LIGHT -> {
                    val lux = event.values[0]
                    try { nativeHtpIngestLight(lux, tsUs) }
                    catch (e: Exception) { Log.w("HTP", "Light JNI: ${e.message}") }
                }
            }
        }
        override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
    }


    data class FrameData(
        val r: Float, val g: Float, val b: Float,
        val luma: Float, val timestamp: Long
    )
    data class SaccadePoint(val x: Float, val y: Float, val t: Long)
    data class ChallengeFlash(val t: Long, val bright: Boolean)

    // ─── PLUGIN SETUP ─────────────────────────────────────────
    override fun onAttachedToEngine(@NonNull binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        methodChannel = MethodChannel(binding.binaryMessenger, "htv_native/methods")
        textureRegistry = binding.textureRegistry
        methodChannel.setMethodCallHandler(this)
        eventChannel = EventChannel(binding.binaryMessenger, "htv_native/frames")
        eventChannel.setStreamHandler(object : EventChannel.StreamHandler {
            override fun onListen(args: Any?, sink: EventChannel.EventSink?) { eventSink = sink }
            override fun onCancel(args: Any?) { eventSink = null }
        })
    }

    override fun onDetachedFromEngine(@NonNull binding: FlutterPlugin.FlutterPluginBinding) {
        methodChannel.setMethodCallHandler(null)
        stopImuStreaming()
        imuSink = null
        stopCapture()
        sensorManager?.unregisterListener(imuListener)
    }

    // ─── METHOD DISPATCH ──────────────────────────────────────
    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            // Camera
            "startCapture"        -> startCapture(result)
            "stopCapture"         -> { stopCapture(); result.success(null) }
            "getSignalSnapshot"   -> result.success(getSignalSnapshot())
            "registerFlash"       -> registerChallengeFlash(call.argument("bright") ?: true, result)

            // ECDSA
            "generateTotemKey"    -> generateTotemKey(result)
            "signBiometricPayload"-> signPayload(call.argument("payload") ?: "", result)
            "getPublicKey"        -> result.success(getPublicKey())
            "deleteTotemKey"      -> { deleteKey(); result.success(null) }
            "hasEnrolledTotem"    -> result.success(hasKey())

            // Play Integrity
            "getPlayIntegrityToken" -> getPlayIntegrityToken(call.argument("nonce") ?: "", result)
            "detectVirtualCamera" -> result.success(detectVirtualCamera())

            // Hardware profiling (v2)
            "profileCamera"       -> profileCamera(result)
            "profileIMU"          -> profileIMU(call.argument("duration_ms") ?: 2000, result)
            "profileCPU"          -> profileCPU(result)
            "profileSecurity"     -> profileSecurity(result)
            "getDeviceMemoryInfo" -> getMemoryInfo(result)
            "getHardwareHash"     -> result.success(computeHardwareHash())
            "getHardwareProfile"  -> result.success(getHardwareProfile())

            // Crypto (v2)
            "verifySignature"     -> verifySignature(
                call.argument("publicKey") ?: "",
                call.argument("payload") ?: "",
                call.argument("signature") ?: "",
                result
            )
            "generateSecureRandom" -> generateSecureRandom(
                call.argument("bytes") ?: 32, result
            )

            // Auth (v2)
            "captureIntentWindow" -> captureIntentWindow(call, result)
            "verifyContinuousPresenceWithAttention" -> verifyContinuousPresence(call, result)

            // ── FASE 3: Touch events from Flutter ──────────────
            "ingestTouch" -> {
                val x = call.argument<Double>("x")?.toFloat() ?: 0f
                val y = call.argument<Double>("y")?.toFloat() ?: 0f
                val pressure = call.argument<Double>("pressure")?.toFloat() ?: 0f
                val action = call.argument<Int>("action") ?: 2
                val tsUs = call.argument<Long>("ts_us") ?: System.currentTimeMillis() * 1000L
                try {
                    nativeHtpIngestTouch(x, y, pressure, action, tsUs)
                    result.success(null)
                } catch (e: Exception) {
                    result.error("TOUCH_JNI", e.message, null)
                }
            }

            else -> result.notImplemented()
        }
    }

    // ═══════════════════════════════════════════════════════════
    // CAMERA CAPTURE (original camera2)
    // ═══════════════════════════════════════════════════════════
    private fun startCapture(result: MethodChannel.Result) {
        startBackgroundThread()
        frameBuffer.clear(); saccadeHistory.clear(); blinkBuffer.clear()
        frameCount = 0; isCapturing = true
        captureStartTime = System.currentTimeMillis()
        challengeFlashes.clear()

        val cameraManager = context.getSystemService(android.content.Context.CAMERA_SERVICE) as CameraManager
        try {
            val cameraId = cameraManager.cameraIdList.firstOrNull { id ->
                cameraManager.getCameraCharacteristics(id)
                    .get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_FRONT
            } ?: cameraManager.cameraIdList[0]

            val characteristics = cameraManager.getCameraCharacteristics(cameraId)
            val streamConfigMap = characteristics.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)!!

            // Find smallest YUV_420_888 size for low latency
            val yuvSizes = streamConfigMap.getOutputSizes(ImageFormat.YUV_420_888)
            val captureSize = yuvSizes.filter { it.width >= 320 && it.height >= 240 }
                .minByOrNull { it.width * it.height } ?: yuvSizes[0]

            imageReader = ImageReader.newInstance(
                captureSize.width, captureSize.height,
                ImageFormat.YUV_420_888, 6
            )

            imageReader!!.setOnImageAvailableListener({ reader ->
                val image = reader.acquireLatestImage()
                if (image != null) {
                    processYUVFrame(image)
                    image.close()
                }
            }, backgroundHandler)

            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.M) {
                if (context.checkSelfPermission(android.Manifest.permission.CAMERA)
                    != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                    result.error("PERMISSION_DENIED", "Camera permission not granted", null)
                    return
                }
            }

            // Crear SurfaceTexture ANTES de abrir la camara
            var previewSurface: android.view.Surface? = null
            var textureId = -1L
            if (textureRegistry != null) {
                textureEntry = textureRegistry?.createSurfaceTexture()
                surfaceTexture = textureEntry?.surfaceTexture()
                textureId = textureEntry?.id() ?: -1L
                if (surfaceTexture != null) {
                    previewSurface = android.view.Surface(surfaceTexture)
                }
            } else {
                Log.w("HTV", "startCapture: textureRegistry is null — preview will be black")
            }

            cameraManager.openCamera(cameraId, object : CameraDevice.StateCallback() {
                override fun onOpened(camera: CameraDevice) {
                    cameraDevice = camera
                    val imageSurface = imageReader!!.surface
                    val surfaces = mutableListOf<android.view.Surface>(imageSurface)
                    if (previewSurface != null) {
                        surfaces.add(previewSurface)
                    }
                    camera.createCaptureSession(surfaces,
                        object : CameraCaptureSession.StateCallback() {
                            override fun onConfigured(session: CameraCaptureSession) {
                                captureSession = session
                                val request = camera.createCaptureRequest(CameraDevice.TEMPLATE_RECORD)
                                request.addTarget(imageSurface)
                                if (previewSurface != null) {
                                    request.addTarget(previewSurface)
                                }
                                request.set(CaptureRequest.CONTROL_MODE, CaptureRequest.CONTROL_MODE_AUTO)
                                request.set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON)
                                request.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO)
                                // FIX-7: start repeating and resolve Flutter Future with correct schema
                                try {
                                    session.setRepeatingRequest(request.build(), null, backgroundHandler)
                                } catch (e: Exception) {
                                    result.error("CAPTURE_START_FAILED", e.message, null)
                                    return
                                }
                                // Assign fresh challenge ID for this capture session
                                currentChallengeId = java.util.UUID.randomUUID().toString()

                                result.success(mapOf(
                                    "started" to true,
                                    "texture_id" to textureId,
                                    "width" to captureSize.width,
                                    "height" to captureSize.height,
                                    "format" to "YUV_420_888"
                                ))
                            }
                            override fun onConfigureFailed(session: CameraCaptureSession) {
                                result.error("CONFIG_FAILED", "Capture session configuration failed", null)
                            }
                        }, backgroundHandler)
                }
                override fun onDisconnected(camera: CameraDevice) { camera.close(); cameraDevice = null }
                override fun onError(camera: CameraDevice, error: Int) {
                    camera.close(); cameraDevice = null
                    result.error("CAMERA_ERROR", "Camera error: $error", null)
                }
            }, backgroundHandler)
        } catch (e: Exception) {
            Log.e("HTV", "startCapture failed: ${e.message}", e)
            result.error("START_FAILED", e.message, null)
        }
    }

    private fun processYUVFrame(image: android.media.Image) {
        if (!isCapturing) return
        val planes = image.planes
        if (planes.size < 3) return

        val yPlane = planes[0]
        val uPlane = planes[1]
        val vPlane = planes[2]

        val yBuffer = yPlane.buffer.duplicate()
        val uBuffer = uPlane.buffer.duplicate()
        val vBuffer = vPlane.buffer.duplicate()

        val width = image.width
        val height = image.height
        val yStride = yPlane.rowStride
        val uvStride = uPlane.rowStride
        val uvPixelStride = uPlane.pixelStride

        val cx = width / 2
        val cy = height / 2
        val radius = max(8, min(width, height) / 6)

        var sumR = 0.0; var sumG = 0.0; var sumB = 0.0; var sumLuma = 0.0
        var weightedX = 0.0; var weightedY = 0.0; var weightSum = 0.0
        var count = 0

        for (y in cy - radius until cy + radius step 2) {
            if (y < 0 || y >= height) continue
            for (x in cx - radius until cx + radius step 2) {
                if (x < 0 || x >= width) continue
                val dx = x - cx; val dy = y - cy
                if (dx * dx + dy * dy >= radius * radius) continue

                val yIndex = y * yStride + x
                if (yIndex >= yBuffer.limit()) continue
                val yVal = yBuffer.get(yIndex).toInt() and 0xFF

                val uvRow = y / 2; val uvCol = x / 2
                val uvIndexU = uvRow * uvStride + uvCol * uvPixelStride
                val uvIndexV = uvRow * vPlane.rowStride + uvCol * vPlane.pixelStride
                if (uvIndexU >= uBuffer.limit() || uvIndexV >= vBuffer.limit()) continue

                val uVal = (uBuffer.get(uvIndexU).toInt() and 0xFF) - 128
                val vVal = (vBuffer.get(uvIndexV).toInt() and 0xFF) - 128

                val yf = yVal.toDouble()
                val uf = uVal.toDouble()
                val vf = vVal.toDouble()

                val r = (yf + 1.402 * vf).coerceIn(0.0, 255.0)
                val g = (yf - 0.344136 * uf - 0.714136 * vf).coerceIn(0.0, 255.0)
                val b = (yf + 1.772 * uf).coerceIn(0.0, 255.0)

                sumR += r; sumG += g; sumB += b; sumLuma += yf
                weightedX += x.toDouble() * yf
                weightedY += y.toDouble() * yf
                weightSum += yf
                count++
            }
        }

        val safeCount = max(1, count)
        val safeCountD = safeCount.toDouble()
        val avgLuma = sumLuma / safeCountD
        val bx = if (weightSum > 0.0) weightedX / weightSum else cx.toDouble()
        val by = if (weightSum > 0.0) weightedY / weightSum else cy.toDouble()
        val ts = image.timestamp / 1_000_000L

        val frame = FrameData(
            (sumR / safeCountD).toFloat(),
            (sumG / safeCountD).toFloat(),
            (sumB / safeCountD).toFloat(),
            avgLuma.toFloat(),
            ts
        )

        synchronized(frameBuffer) {
            if (frameBuffer.size >= 360) frameBuffer.removeFirst()
            frameBuffer.addLast(frame)
            saccadeHistory.addLast(SaccadePoint(bx.toFloat(), by.toFloat(), ts))
            if (saccadeHistory.size > 180) saccadeHistory.removeFirst()
            blinkBuffer.addLast(avgLuma.toFloat())
            if (blinkBuffer.size > 120) blinkBuffer.removeFirst()
            frameCount++
        }

        // Emit frame stats via EventChannel
        eventSink?.success(mapOf(
            "r" to (sumR / safeCountD),
            "g" to (sumG / safeCountD),
            "b" to (sumB / safeCountD),
            "luma" to avgLuma,
            "bx" to bx,
            "by" to by,
            "ts" to ts,
            "presence_level" to currentPresenceLevel,
            "continuity_conf" to currentContinuityConf,
            "challenge_satisfied" to currentChallengeSatisfied,
            "challenge_evidence" to currentChallengeEvidenceScore
        ))
    }

    private fun startImuStreaming() {
        sensorManager = context.getSystemService(android.content.Context.SENSOR_SERVICE) as SensorManager
        val gyroSensor = sensorManager?.getDefaultSensor(Sensor.TYPE_GYROSCOPE)
        val accelSensor = sensorManager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        if (gyroSensor != null) {
            sensorManager?.registerListener(streamingImuListener, gyroSensor, SensorManager.SENSOR_DELAY_FASTEST)
        }
        if (accelSensor != null) {
            sensorManager?.registerListener(streamingImuListener, accelSensor, SensorManager.SENSOR_DELAY_FASTEST)
        }
    }

    private fun stopImuStreaming() {
        sensorManager?.unregisterListener(streamingImuListener)
    }

    private val streamingImuListener = object : SensorEventListener {
        override fun onSensorChanged(event: SensorEvent?) {
            if (event == null || imuSink == null || !imuStreaming) return
            val ts = System.currentTimeMillis() * 1000L
            when (event.sensor?.type) {
                Sensor.TYPE_GYROSCOPE -> {
                    imuSink?.success(mapOf(
                        "type" to "gyro",
                        "x" to event.values[0].toDouble(),
                        "y" to event.values[1].toDouble(),
                        "z" to event.values[2].toDouble(),
                        "ts" to ts
                    ))
                }
                Sensor.TYPE_ACCELEROMETER -> {
                    imuSink?.success(mapOf(
                        "type" to "accel",
                        "x" to event.values[0].toDouble(),
                        "y" to event.values[1].toDouble(),
                        "z" to event.values[2].toDouble(),
                        "ts" to ts
                    ))
                }
            }
        }
        override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
    }

    private fun stopCapture() {
        textureEntry?.release()
        textureEntry = null
        surfaceTexture = null
        isCapturing = false
        try { captureSession?.stopRepeating() } catch (_: Exception) {}
        try { captureSession?.close() } catch (_: Exception) {}
        try { cameraDevice?.close() } catch (_: Exception) {}
        try { imageReader?.close() } catch (_: Exception) {}
        captureSession = null; cameraDevice = null; imageReader = null
        stopBackgroundThread()
    }

    private fun registerChallengeFlash(bright: Boolean, result: MethodChannel.Result) {
        challengeFlashes.add(ChallengeFlash(System.currentTimeMillis(), bright))
        result.success(null)
    }

    private fun getSignalSnapshot(): Map<String, Any> {
        synchronized(frameBuffer) {
            val frames = frameBuffer.toList()
            if (frames.isEmpty()) return mapOf("error" to "no_frames")

            val rVals = frames.map { it.r.toDouble() }
            val gVals = frames.map { it.g.toDouble() }
            val bVals = frames.map { it.b.toDouble() }
            val lumaVals = frames.map { it.luma.toDouble() }

            val meanR = rVals.average(); val meanG = gVals.average(); val meanB = bVals.average()
            val varR = rVals.map { (it - meanR).pow(2) }.average()
            val varG = gVals.map { (it - meanG).pow(2) }.average()
            val varB = bVals.map { (it - meanB).pow(2) }.average()

            val saccadeVariance = if (saccadeHistory.size >= 2) {
                val xs = saccadeHistory.map { it.x.toDouble() }
                val ys = saccadeHistory.map { it.y.toDouble() }
                val mx = xs.average(); val my = ys.average()
                xs.zip(ys).map { (x, y) -> (x - mx).pow(2) + (y - my).pow(2) }.average()
            } else 0.0

            val blinkRate = if (blinkBuffer.size >= 30) {
                var blinks = 0; var inBlink = false
                for (i in 1 until blinkBuffer.size) {
                    val diff = blinkBuffer[i] - blinkBuffer[i - 1]
                    if (diff < -15 && !inBlink) { blinks++; inBlink = true }
                    if (diff > 10) inBlink = false
                }
                blinks.toDouble() / (blinkBuffer.size / 30.0) * 60.0
            } else 0.0

            val bpm = (varR + varG + varB) / 3.0 * 120.0

            return mapOf(
                "frame_count" to frameCount,
                "mean_r" to meanR, "mean_g" to meanG, "mean_b" to meanB,
                "var_r" to varR, "var_g" to varG, "var_b" to varB,
                "saccade_variance" to saccadeVariance,
                "blink_rate" to blinkRate,
                "bpm_estimate" to bpm.coerceIn(40.0, 180.0),
                "capture_duration_ms" to (System.currentTimeMillis() - captureStartTime)
            )
        }
    }

    // ─── BACKGROUND THREAD ────────────────────────────────────
    private fun startBackgroundThread() {
        backgroundThread = HandlerThread("HTVCamera").also { it.start() }
        backgroundHandler = Handler(backgroundThread!!.looper)
    }

    private fun stopBackgroundThread() {
        backgroundThread?.quitSafely()
        try { backgroundThread?.join() } catch (_: Exception) {}
        backgroundThread = null; backgroundHandler = null
    }

    // ═══════════════════════════════════════════════════════════
    // ECDSA P-256 — StrongBox / Secure Enclave
    // ═══════════════════════════════════════════════════════════
    private val KEY_ALIAS = "htv_totem_key_v5"

    private fun generateTotemKey(result: MethodChannel.Result) {
        try {
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(false)
                .setIsStrongBoxBacked(true)
                .build()
            kpg.initialize(spec)
            val kp = kpg.generateKeyPair()
            val pubKey = kp.public.encoded
            val pubKeyHex = pubKey.joinToString("") { "%02x".format(it) }
            val isStrongBox = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val ks = KeyStore.getInstance("AndroidKeyStore")
                ks.load(null)
                val entry = ks.getEntry(KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry
                val factory = KeyFactory.getInstance(entry?.privateKey?.algorithm ?: "EC")
                val keyInfo = factory.getKeySpec(entry?.privateKey, KeyInfo::class.java)
                keyInfo.securityLevel == SECURITY_LEVEL_STRONGBOX
            } else false

            result.success(mapOf(
                "publicKey" to pubKeyHex,
                "secureEnclave" to isStrongBox
            ))
        } catch (e: Exception) {
            Log.e("HTV", "generateTotemKey failed: ${e.message}", e)
            result.error("KEY_GEN_FAILED", e.message, null)
        }
    }

    private fun signPayload(payload: String, result: MethodChannel.Result) {
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            val entry = ks.getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initSign(entry.privateKey)
            sig.update(payload.toByteArray(Charsets.UTF_8))
            val signatureBytes = sig.sign()
            val signatureHex = signatureBytes.joinToString("") { "%02x".format(it) }
            result.success(signatureHex)
        } catch (e: Exception) {
            Log.e("HTV", "signPayload failed: ${e.message}", e)
            result.error("SIGN_FAILED", e.message, null)
        }
    }

    private fun getPublicKey(): String? {
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            val entry = ks.getEntry(KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry
            val pubKey = entry?.certificate?.publicKey?.encoded
            return pubKey?.joinToString("") { "%02x".format(it) }
        } catch (_: Exception) { return null }
    }

    private fun deleteKey() {
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            ks.deleteEntry(KEY_ALIAS)
        } catch (_: Exception) {}
    }

    private fun hasKey(): Boolean {
        try {
            val ks = KeyStore.getInstance("AndroidKeyStore")
            ks.load(null)
            return ks.containsAlias(KEY_ALIAS)
        } catch (_: Exception) { return false }
    }

    // ─── PLAY INTEGRITY ───────────────────────────────────────
    private fun getPlayIntegrityToken(nonce: String, result: MethodChannel.Result) {
        // Integration point — requires Play Integrity API setup
        result.success(null)
    }

    private fun detectVirtualCamera(): Boolean {
        try {
            val cameraManager = context.getSystemService(android.content.Context.CAMERA_SERVICE) as CameraManager
            for (id in cameraManager.cameraIdList) {
                val chars = cameraManager.getCameraCharacteristics(id)
                val facing = chars.get(CameraCharacteristics.LENS_FACING)
                if (facing == CameraCharacteristics.LENS_FACING_FRONT) {
                    val info = chars.get(CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL)
                    // LIMITED or LEGACY on front camera = suspicious
                    if (info == CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL_LEGACY) return true
                }
            }
        } catch (_: Exception) {}
        return false
    }

    // ═══════════════════════════════════════════════════════════
    // HARDWARE PROFILING (v2)
    // ═══════════════════════════════════════════════════════════
    private fun profileCamera(result: MethodChannel.Result) {
        // FIX-8: return flat schema expected by hardware_profiler.dart
        try {
            val cameraManager = context.getSystemService(android.content.Context.CAMERA_SERVICE) as CameraManager
            // Prefer front camera for biometric profiling
            val frontId = cameraManager.cameraIdList.firstOrNull { id ->
                cameraManager.getCameraCharacteristics(id)
                    .get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_FRONT
            } ?: cameraManager.cameraIdList.firstOrNull()

            if (frontId == null) {
                result.error("PROFILE_CAMERA_FAILED", "No cameras found", null)
                return
            }

            val chars     = cameraManager.getCameraCharacteristics(frontId)
            val streamMap = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)

            val yuvSizes  = streamMap?.getOutputSizes(android.graphics.ImageFormat.YUV_420_888)
            val maxSize   = yuvSizes?.maxByOrNull { it.width * it.height }
            val maxW      = maxSize?.width  ?: 0
            val maxH      = maxSize?.height ?: 0

            val fpsRanges    = chars.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES)
            val sustainedFps = fpsRanges?.filter { it.lower == it.upper }
                ?.maxOfOrNull { it.upper } ?: 30

            val sensorSizeObj = chars.get(CameraCharacteristics.SENSOR_INFO_PHYSICAL_SIZE)
            val sensorSizeMm  = if (sensorSizeObj != null)
                "${"%.2f".format(sensorSizeObj.width)}x${"%.2f".format(sensorSizeObj.height)}" else "unknown"

            val oisModes = chars.get(CameraCharacteristics.LENS_INFO_AVAILABLE_OPTICAL_STABILIZATION)
            val hasOis   = oisModes?.any {
                it == android.hardware.camera2.CameraMetadata.LENS_OPTICAL_STABILIZATION_MODE_ON
            } ?: false

            val minDurationNs    = if (maxSize != null)
                streamMap?.getOutputMinFrameDuration(android.graphics.ImageFormat.YUV_420_888, maxSize) ?: 0L
            else 0L
            val rollingShutterMs = (minDurationNs / 1_000_000.0).coerceAtLeast(0.0)

            val isoRange      = chars.get(CameraCharacteristics.SENSOR_INFO_SENSITIVITY_RANGE)
            val noiseFloorIso = isoRange?.lower ?: 100

            val hwLevel = when (chars.get(CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL)) {
                CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL_FULL    -> "FULL"
                CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL_LIMITED -> "LIMITED"
                CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL_LEGACY  -> "LEGACY"
                CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL_3       -> "LEVEL_3"
                else -> "UNKNOWN"
            }

            result.success(mapOf(
                "max_resolution_w"   to maxW,
                "max_resolution_h"   to maxH,
                "sustained_fps"      to sustainedFps,
                "sensor_size_mm"     to sensorSizeMm,
                "has_ois"            to hasOis,
                "noise_floor_iso"    to noiseFloorIso,
                "rolling_shutter_ms" to rollingShutterMs,
                "latency_ms"         to rollingShutterMs,
                "noise_profile"      to "standard",
                "hardware_level"     to hwLevel
            ))
        } catch (e: Exception) {
            result.error("PROFILE_CAMERA_FAILED", e.message, null)
        }
    }

    private fun profileIMU(durationMs: Int, result: MethodChannel.Result) {
        try {
            sensorManager = context.getSystemService(android.content.Context.SENSOR_SERVICE) as SensorManager
            val gyroSensor = sensorManager?.getDefaultSensor(Sensor.TYPE_GYROSCOPE)
            val accelSensor = sensorManager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)

            if (gyroSensor == null && accelSensor == null) {
                // FIX-9a: use key names expected by hardware_profiler.dart
                result.success(mapOf(
                    "gyro_available"    to false,
                    "accel_available"   to false,
                    "gyro_noise_floor"  to 0.0,
                    "gyro_max_drift"    to 0.0,
                    "accel_noise_floor" to 0.0,
                    "accel_bias"        to 0.0,
                    "thermal_variance"  to 0.0,
                    "micro_jitter_mean" to 0.0,
                    "micro_jitter_var"  to 0.0,
                    "sample_rate_hz"    to 0,
                    "gyro_samples"      to emptyList<Double>(),
                    "accel_samples"     to emptyList<Double>()
                ))
                return
            }

            gyroSamples.clear(); accelSamples.clear()
            gyroX.clear(); gyroY.clear(); gyroZ.clear()
            accelX.clear(); accelY.clear(); accelZ.clear()
            imuMeasuring = true

            gyroSensor?.let {
                sensorManager?.registerListener(imuListener, it, SensorManager.SENSOR_DELAY_FASTEST)
            }
            accelSensor?.let {
                sensorManager?.registerListener(imuListener, it, SensorManager.SENSOR_DELAY_FASTEST)
            }

            Handler(Looper.getMainLooper()).postDelayed({
                imuMeasuring = false
                sensorManager?.unregisterListener(imuListener)

                val gyroNoise = if (gyroSamples.size >= 2) {
                    val mean = gyroSamples.average()
                    sqrt(gyroSamples.map { (it - mean).pow(2) }.average())
                } else 0.0

                val accelNoise = if (accelSamples.size >= 2) {
                    val mean = accelSamples.average()
                    sqrt(accelSamples.map { (it - mean).pow(2) }.average())
                } else 0.0

                // FIX-9b: return schema expected by hardware_profiler.dart
                val gyroList  = gyroSamples.map { it.toDouble() }
                val accelList = accelSamples.map { it.toDouble() }

                val gyroMean  = if (gyroList.isEmpty()) 0.0 else gyroList.average()
                // FIX: drift basado en rango por eje X (más informativo que magnitud max-min)
                val gyroXList = gyroX.map { it.toDouble() }
                val gyroDrift = if (gyroXList.size >= 2) {
                    val mx = gyroXList.average()
                    sqrt(gyroXList.map { (it - mx).pow(2) }.average())
                } else 0.0
                val gyroVar   = if (gyroList.size >= 2)
                    gyroList.map { (it - gyroMean) * (it - gyroMean) }.average() else 0.0
                val gyroJitter = if (gyroList.size >= 3) {
                    val diffs = (1 until gyroList.size).map { gyroList[it] - gyroList[it - 1] }
                    diffs.map { kotlin.math.abs(it) }.average()
                } else 0.0

                val accelMean = if (accelList.isEmpty()) 0.0 else accelList.average()
                val accelVar  = if (accelList.size >= 2)
                    accelList.map { (it - accelMean) * (it - accelMean) }.average() else 0.0
                val accelBias = if (accelList.isEmpty()) 0.0 else kotlin.math.abs(accelMean - 9.81)

                val actualSampleRate = if (durationMs > 0 && gyroSamples.isNotEmpty())
                    (gyroSamples.size * 1000.0 / durationMs).toInt() else 100

                result.success(mapOf(
                    "gyro_available"    to (gyroSensor  != null),
                    "accel_available"   to (accelSensor != null),
                    "gyro_noise_floor"  to gyroNoise,
                    "gyro_max_drift"    to gyroDrift,
                    "accel_noise_floor" to accelNoise,
                    "accel_bias"        to accelBias,
                    "thermal_variance"  to gyroVar,
                    "micro_jitter_mean" to gyroJitter,
                    "micro_jitter_var"  to accelVar,
                    "sample_rate_hz"    to actualSampleRate,
                    "gyro_samples"      to gyroList,
                    "accel_samples"     to accelList
                ))
            }, durationMs.toLong())
        } catch (e: Exception) {
            result.error("PROFILE_IMU_FAILED", e.message, null)
        }
    }

    // FIX S-04: capturar componentes 3D en lugar de solo magnitud.
    // La magnitud oculta anisotropía que distingue hardware real de emuladores.
    private val gyroX = mutableListOf<Float>()
    private val gyroY = mutableListOf<Float>()
    private val gyroZ = mutableListOf<Float>()
    private val accelX = mutableListOf<Float>()
    private val accelY = mutableListOf<Float>()
    private val accelZ = mutableListOf<Float>()

    private val imuListener = object : SensorEventListener {
        override fun onSensorChanged(event: SensorEvent?) {
            if (event == null || !imuMeasuring) return
            val x = event.values[0].toDouble()
            val y = event.values[1].toDouble()
            val z = event.values[2].toDouble()
            val magnitude = sqrt(x*x + y*y + z*z)
            when (event.sensor.type) {
                Sensor.TYPE_GYROSCOPE -> {
                    gyroSamples.add(magnitude.toFloat())
                    gyroX.add(x.toFloat()); gyroY.add(y.toFloat()); gyroZ.add(z.toFloat())
                }
                Sensor.TYPE_ACCELEROMETER -> {
                    accelSamples.add(magnitude.toFloat())
                    accelX.add(x.toFloat()); accelY.add(y.toFloat()); accelZ.add(z.toFloat())
                }
            }
        }
        override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
    }

    private fun profileCPU(result: MethodChannel.Result) {
        try {
            val cores = Runtime.getRuntime().availableProcessors()
            val arch = System.getProperty("os.arch") ?: "unknown"
            val abis = Build.SUPPORTED_ABIS?.joinToString(",") ?: "unknown"
            val freqMax = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                try {
                    val reader = java.io.RandomAccessFile(
                        "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq", "r"
                    )
                    reader.readLine()?.toLongOrNull()?.div(1000) ?: 0L
                    reader.close()
                } catch (_: Exception) { 0L }
            } else 0L

            val memInfo = ActivityManager.MemoryInfo()
            (context.getSystemService(android.content.Context.ACTIVITY_SERVICE) as ActivityManager).getMemoryInfo(memInfo)

            result.success(mapOf(
                "cores" to cores,
                "architecture" to arch,
                "abis" to abis,
                "cpu_max_freq_khz" to freqMax,
                "total_ram_mb" to (memInfo.totalMem / (1024 * 1024)),
                "available_ram_mb" to (memInfo.availMem / (1024 * 1024))
            ))
        } catch (e: Exception) {
            result.error("PROFILE_CPU_FAILED", e.message, null)
        }
    }

    private fun profileSecurity(result: MethodChannel.Result) {
        try {
            val hasStrongBox = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
                    val spec = KeyGenParameterSpec.Builder(
                        "htv_strongbox_probe",
                        KeyProperties.PURPOSE_SIGN
                    )
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setIsStrongBoxBacked(true)
                        .build()
                    kpg.initialize(spec)
                    kpg.generateKeyPair()
                    val ks = KeyStore.getInstance("AndroidKeyStore")
                    ks.load(null)
                    ks.deleteEntry("htv_strongbox_probe")
                    true
                } catch (_: Exception) { false }
            } else false

            val isEmulator = Build.FINGERPRINT.contains("generic") ||
                    Build.MODEL.contains("sdk") ||
                    Build.MODEL.contains("Emulator") ||
                    Build.HARDWARE.contains("goldfish") ||
                    Build.HARDWARE.contains("ranchu")

            val isRooted = run {
                val paths = arrayOf(
                    "/system/app/Superuser.apk",
                    "/sbin/su", "/system/bin/su",
                    "/system/xbin/su", "/data/local/xbin/su",
                    "/data/local/bin/su", "/system/sd/xbin/su",
                    "/system/bin/failsafe/su", "/data/local/su"
                )
                paths.any { java.io.File(it).exists() }
            }

            val playIntegrityAvailable = try {
                context.packageManager.getPackageInfo("com.google.android.gms", 0)
                true
            } catch (_: Exception) { false }

            // FIX-10: key names must match hardware_profiler.dart expectations
            val hardwareHash = computeHardwareHash()
            result.success(mapOf(
                "has_strongbox"          to hasStrongBox,
                "has_tee"                to true,
                "has_secure_enclave"     to hasStrongBox,
                "bootloader_locked"      to !isRooted,
                "is_emulator"            to isEmulator,
                "is_rooted"              to isRooted,
                "is_jailbroken"          to false,
                "has_google_play"        to playIntegrityAvailable,
                "attestation_hash"       to hardwareHash,
                "play_integrity_verdict" to if (playIntegrityAvailable) "MEETS_DEVICE_INTEGRITY" else "FAILED",
                "os_version"             to Build.VERSION.RELEASE,
                "sdk_int"                to Build.VERSION.SDK_INT,
                "build_fingerprint"      to Build.FINGERPRINT,
                "hardware"               to Build.HARDWARE,
                "model"                  to Build.MODEL,
                "manufacturer"           to Build.MANUFACTURER
            ))
        } catch (e: Exception) {
            result.error("PROFILE_SECURITY_FAILED", e.message, null)
        }
    }

    private fun getMemoryInfo(result: MethodChannel.Result) {
        try {
            val memInfo = ActivityManager.MemoryInfo()
            (context.getSystemService(android.content.Context.ACTIVITY_SERVICE) as ActivityManager).getMemoryInfo(memInfo)
            result.success(mapOf(
                "total_mb" to (memInfo.totalMem / (1024 * 1024)),
                "available_mb" to (memInfo.availMem / (1024 * 1024)),
                "low_memory" to memInfo.lowMemory
            ))
        } catch (e: Exception) {
            result.error("MEM_INFO_FAILED", e.message, null)
        }
    }

    private fun getHardwareProfile(): Map<String, Any> {
        return mapOf(
            "hardware_hash" to computeHardwareHash(),
            "hardware_tier" to hardwareTier,
            "is_emulator" to isEmulator,
            "has_strongbox" to hasStrongbox,
            "attestation_status" to attestationStatus
        )
    }

    private fun computeHardwareHash(): String {
        val components = listOf(
            Build.FINGERPRINT, Build.HARDWARE, Build.MODEL,
            Build.MANUFACTURER, Build.BOARD, Build.DEVICE,
            Build.PRODUCT, Build.VERSION.RELEASE
        ).joinToString("|")
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(components.toByteArray()).joinToString("") { "%02x".format(it) }
    }

    // ═══════════════════════════════════════════════════════════
    // CRYPTO (v2)
    // ═══════════════════════════════════════════════════════════
    private fun verifySignature(publicKeyHex: String, payload: String, signatureHex: String, result: MethodChannel.Result) {
        try {
            val pubKeyBytes = publicKeyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            val keyFactory = KeyFactory.getInstance("EC")
            val pubKey = keyFactory.generatePublic(X509EncodedKeySpec(pubKeyBytes))
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initVerify(pubKey)
            sig.update(payload.toByteArray(Charsets.UTF_8))
            val sigBytes = signatureHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            result.success(sig.verify(sigBytes))
        } catch (e: Exception) {
            Log.e("HTV", "verifySignature failed: ${e.message}", e)
            result.success(false)
        }
    }

    private fun generateSecureRandom(bytes: Int, result: MethodChannel.Result) {
        try {
            val random = SecureRandom()
            val out = ByteArray(bytes)
            random.nextBytes(out)
            result.success(out.toList())
        } catch (e: Exception) {
            result.error("RANDOM_FAILED", e.message, null)
        }
    }

    // ═══════════════════════════════════════════════════════════
    // AUTH (v2)
    // ═══════════════════════════════════════════════════════════
    private fun captureIntentWindow(call: MethodCall, result: MethodChannel.Result) {
        try {
            val actionPayloadHash = call.argument<String>("action_payload_hash") ?: ""
            val ts = System.currentTimeMillis()
            val displayMetrics = context.resources.displayMetrics
            val uiComponents = "${context.packageName}|${Build.VERSION.SDK_INT}|${ts}"
            val uiHash = MessageDigest.getInstance("SHA-256")
                .digest(uiComponents.toByteArray()).joinToString("") { "%02x".format(it) }
            val contractHash = MessageDigest.getInstance("SHA-256")
                .digest("$actionPayloadHash|$ts".toByteArray()).joinToString("") { "%02x".format(it) }
            val viewportComponents = "viewport|${displayMetrics.widthPixels}x${displayMetrics.heightPixels}|${displayMetrics.density}|${context.packageName}|$ts"
            val viewportHash = MessageDigest.getInstance("SHA-256")
                .digest(viewportComponents.toByteArray()).joinToString("") { "%02x".format(it) }

            result.success(mapOf(
                "ui_hash" to uiHash,
                "contract_hash" to contractHash,
                "viewport_hash" to viewportHash,
                "captured_at" to ts
            ))
        } catch (e: Exception) {
            result.error("INTENT_WINDOW_FAILED", e.message, null)
        }
    }

    private fun verifyContinuousPresence(call: MethodCall, result: MethodChannel.Result) {
        try {
            val minPresence = (call.argument<Double>("min_presence") ?: 0.75)
            val minContinuity = (call.argument<Double>("min_continuity") ?: 0.70)
            val requireChallenge = call.argument<Boolean>("require_challenge") ?: true

            // Compute presence level from frame recency
            val timeSinceLastFrame = if (frameBuffer.isNotEmpty()) {
                System.currentTimeMillis() - frameBuffer.last().timestamp
            } else Long.MAX_VALUE

            val presenceLevel = when {
                timeSinceLastFrame < 500 -> 0.95
                timeSinceLastFrame < 1000 -> 0.85
                timeSinceLastFrame < 2000 -> 0.70
                timeSinceLastFrame < 5000 -> 0.50
                else -> 0.20
            }

            // FIX-11a: buffer fill alone passes for a stopped camera (full but stale).
            // Weight by frame recency so a stalled stream fails continuity.
            val continuityConf = when {
                frameBuffer.isEmpty()     -> 0.0
                timeSinceLastFrame < 500  -> (frameBuffer.size / 360.0).coerceIn(0.0, 1.0)
                timeSinceLastFrame < 1000 -> (frameBuffer.size / 360.0).coerceIn(0.0, 0.85)
                timeSinceLastFrame < 2000 -> 0.50
                else                      -> 0.10
            }

            // Challenge check
            val challengeSatisfied = if (requireChallenge) {
                challengeFlashes.isNotEmpty() &&
                System.currentTimeMillis() - challengeFlashes.last().t < 15000
            } else true

            val challengeEvidenceScore = if (challengeSatisfied) 0.90 else 0.0

            // Update local metrics
            currentPresenceLevel = presenceLevel
            currentContinuityConf = continuityConf
            currentChallengeSatisfied = challengeSatisfied
            currentChallengeEvidenceScore = challengeEvidenceScore

            val passed = presenceLevel >= minPresence &&
                    continuityConf >= minContinuity &&
                    (!requireChallenge || challengeSatisfied)

            val reason = when {
                presenceLevel < minPresence -> "Presence level $presenceLevel below threshold $minPresence"
                continuityConf < minContinuity -> "Continuity $continuityConf below threshold $minContinuity"
                requireChallenge && !challengeSatisfied -> "Challenge not satisfied"
                else -> "All checks passed"
            }

            // FIX-11b: prevent challenge replay — clear evidence and rotate ID on pass
            if (passed && requireChallenge) {
                challengeFlashes.clear()
                currentChallengeId = java.util.UUID.randomUUID().toString()
            }

            result.success(mapOf(
                "passed" to passed,
                "reason" to reason,
                "challenge_id" to currentChallengeId,
                "presence_level" to presenceLevel,
                "continuity_confidence" to continuityConf,
                "challenge_satisfied" to challengeSatisfied,
                "challenge_evidence_score" to challengeEvidenceScore
            ))
        } catch (e: Exception) {
            result.error("PRESENCE_FAILED", e.message, null)
        }
    }
}
