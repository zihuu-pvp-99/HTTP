package com.sable.ffcapture

import android.app.*
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.io.File

class CaptureVpnService : VpnService() {

    companion object {
        const val CHANNEL_ID = "sable_capture"
        const val NOTIF_ID = 1337
        const val PROXY_PORT = 8080
        @Volatile var isRunning = false
    }

    private var tun: ParcelFileDescriptor? = null
    private var proxy: MitmProxy? = null
    private var tun2socks: Process? = null

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (isRunning) return START_NOT_STICKY
        isRunning = true

        val notif = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIF_ID, notif,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID, notif)
        }

        // 1) CA setup
        val (p12File, _) = CertManager.ensureCa(this)

        // 2) proxy
        proxy = MitmProxy(PROXY_PORT, p12File).also { it.start() }

        // 3) extract tun2socks binary
        val binFile = extractTun2socks()

        // 4) VPN TUN
        val builder = VpnService.Builder()
            .setSession("SableFFCapture")
            .addAddress("10.0.0.2", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("10.0.0.1")
            .setBlocking(false)
        tun = builder.establish()

        val tunFd = tun?.fd
        if (tunFd == null || binFile == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        tun2socks = try {
            ProcessBuilder(
                binFile.absolutePath,
                "-device", "fd://$tunFd",
                "-proxy", "http://127.0.0.1:$PROXY_PORT",
                "-loglevel", "info"
            ).redirectErrorStream(true).start()
        } catch (e: Exception) {
            e.printStackTrace()
            null
        }

        return START_STICKY
    }

    private fun extractTun2socks(): File? {
        val dest = File(filesDir, "tun2socks")
        if (dest.exists() && dest.canExecute()) return dest
        return try {
            assets.open("tun2socks").use { inp ->
                dest.outputStream().use { out -> inp.copyTo(out) }
            }
            dest.setExecutable(true, false)
            dest
        } catch (e: Exception) {
            e.printStackTrace()
            null
        }
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID, "Sable Capture", NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java)
                .createNotificationChannel(ch)
        }
    }

    private fun buildNotification(): Notification {
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("Sable FF Capture")
            .setContentText("VPN + MITM active on 127.0.0.1:$PROXY_PORT")
            .setSmallIcon(android.R.drawable.ic_menu_compass)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        isRunning = false
        try { tun2socks?.destroy() } catch (_: Exception) {}
        proxy?.stop()
        try { tun?.close() } catch (_: Exception) {}
        super.onDestroy()
    }
}
