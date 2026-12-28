package com.sable.ffcapture

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.*
import androidx.appcompat.app.AppCompatActivity
import java.io.File

class MainActivity : AppCompatActivity() {

    private lateinit var listView: ListView
    private lateinit var startBtn: Button
    private lateinit var statusTv: TextView
    private val handler = Handler(Looper.getMainLooper())
    private val adapter by lazy {
        ArrayAdapter<String>(this, android.R.layout.simple_list_item_1, mutableListOf())
    }

    private val ticker = object : Runnable {
        override fun run() {
            refreshUi()
            handler.postDelayed(this, 1200)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 64, 32, 32)
        }

        statusTv = TextView(this).apply { textSize = 14f; text = "IDLE" }

        startBtn = Button(this).apply {
            text = "START / STOP CAPTURE"
            setOnClickListener { toggleCapture() }
        }

        val exportBtn = Button(this).apply {
            text = "EXPORT LOGS (log/decoded/url)"
            setOnClickListener { exportLogs() }
        }

        val caBtn = Button(this).apply {
            text = "GENERATE + EXPORT CA PEM"
            setOnClickListener { exportCa() }
        }

        listView = ListView(this).apply { adapter = this@MainActivity.adapter }

        root.addView(statusTv)
        root.addView(startBtn)
        root.addView(exportBtn)
        root.addView(caBtn)
        root.addView(listView, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)

        handler.post(ticker)
    }

    private fun toggleCapture() {
        if (CaptureVpnService.isRunning) {
            stopService(Intent(this, CaptureVpnService::class.java))
            statusTv.text = "STOPPED"
            return
        }
        val vpnIntent = VpnService.prepare(this)
        if (vpnIntent != null) startActivityForResult(vpnIntent, 100)
        else startCapture()
    }

    private fun startCapture() {
        startService(Intent(this, CaptureVpnService::class.java))
        statusTv.text = "CAPTURING — VPN active"
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100 && resultCode == RESULT_OK) startCapture()
    }

    private fun refreshUi() {
        statusTv.text = if (CaptureVpnService.isRunning)
            "CAPTURING — ${LogStore.snapshot().size} events"
        else "IDLE — ${LogStore.snapshot().size} events cached"

        adapter.clear()
        LogStore.snapshot().takeLast(300).forEach { e ->
            val tag = if (e.decodedJson != null) "DECODED" else "RAW"
            val preview = e.bodyPreview.replace("\n", " ").take(60)
            adapter.add("[${e.type}] ${e.method} ${e.url}\n→ $tag: $preview")
        }
        adapter.notifyDataSetChanged()
    }

    private fun exportLogs() {
        LogStore.writeFiles(this, 1)
        Toast.makeText(
            this,
            "Saved: filesDir/log/1.txt, decoded/1.txt, url/1.txt",
            Toast.LENGTH_LONG
        ).show()
    }

    private fun exportCa() {
        val (p12, pem) = CertManager.ensureCa(this)
        Toast.makeText(
            this,
            "CA PEM: ${pem.absolutePath}\nP12: ${p12.absolutePath}\nInstall PEM to system store",
            Toast.LENGTH_LONG
        ).show()
    }

    override fun onDestroy() {
        handler.removeCallbacks(ticker)
        super.onDestroy()
    }
}
