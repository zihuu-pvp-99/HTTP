package com.sable.ffcapture

import java.io.BufferedInputStream
import java.io.File
import java.io.InputStream
import java.net.*
import java.security.KeyStore
import java.util.concurrent.Executors
import javax.net.ssl.*

class MitmProxy(
    private val port: Int,
    private val caFile: File,
    private val storePass: String = "sable",
    private val alias: String = "sable_ca"
) {
    private var serverSocket: ServerSocket? = null
    private val pool = Executors.newCachedThreadPool()
    private var serverSslCtx: SSLContext? = null
    private var clientSslCtx: SSLContext? = null
    @Volatile var running = false

    fun start() {
        running = true
        serverSslCtx = buildServerContext()
        clientSslCtx = buildClientContext()

        pool.execute {
            serverSocket = ServerSocket(port, 50, InetAddress.getByName("127.0.0.1"))
            while (running) {
                try {
                    val client = serverSocket!!.accept()
                    pool.execute { handleClient(client) }
                } catch (e: Exception) {
                    if (running) e.printStackTrace()
                }
            }
        }
    }

    fun stop() {
        running = false
        try { serverSocket?.close() } catch (_: Exception) {}
        pool.shutdownNow()
    }

    private fun buildServerContext(): SSLContext {
        val ks = KeyStore.getInstance("PKCS12")
        caFile.inputStream().use { ks.load(it, storePass.toCharArray()) }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, storePass.toCharArray())
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(kmf.keyManagers, null, null)
        return ctx
    }

    private fun buildClientContext(): SSLContext {
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(TrustAllManager()), java.security.SecureRandom())
        return ctx
    }

    private fun handleClient(client: Socket) {
        try {
            val input = BufferedInputStream(client.getInputStream())
            val firstLine = readLine(input) ?: return
            val parts = firstLine.split(" ")
            if (parts.size < 3) return
            val method = parts[0]
            val path = parts[1]

            val headers = mutableListOf<Pair<String, String>>()
            while (true) {
                val line = readLine(input) ?: break
                if (line.isEmpty()) break
                val idx = line.indexOf(':')
                if (idx > 0) headers.add(
                    line.substring(0, idx).trim() to line.substring(idx + 1).trim()
                )
            }

            if (method.equals("CONNECT", true)) {
                val host = path.split(":")[0]
                client.getOutputStream().write(
                    "HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray()
                )
                client.getOutputStream().flush()
                handleTlsTunnel(client, host)
                return
            }

            val host = headers.firstOrNull { it.first.equals("Host", true) }
                ?.second?.split(":")?.get(0) ?: return

            val bodyLen = headers.firstOrNull { it.first.equals("Content-Length", true) }
                ?.second?.toIntOrNull() ?: 0
            val reqBody = ByteArray(bodyLen)
            var read = 0
            while (read < bodyLen) {
                val n = input.read(reqBody, read, bodyLen - read)
                if (n <= 0) break
                read += n
            }

            val url = "https://$host$path"
            logRequest(method, url, headers, reqBody)
            val (status, respBody, respHeaders) = forwardToServer(method, host, path, headers, reqBody)
            logResponse(status, respHeaders, respBody, url)

            val respOut = buildRawResponse(status, respHeaders, respBody)
            client.getOutputStream().write(respOut)
            client.getOutputStream().flush()
            client.close()
        } catch (e: Exception) {
            try { client.close() } catch (_: Exception) {}
        }
    }

    private fun handleTlsTunnel(client: Socket, host: String) {
        try {
            val factory = serverSslCtx!!.socketFactory
            val sslClient = factory.createSocket(client, host, 443, false) as SSLSocket
            sslClient.useClientMode = false
            sslClient.startHandshake()

            val input = BufferedInputStream(sslClient.inputStream)
            val output = sslClient.outputStream

            val firstLine = readLine(input) ?: return
            val parts = firstLine.split(" ")
            if (parts.size < 3) return
            val method = parts[0]
            val path = parts[1]

            val headers = mutableListOf<Pair<String, String>>()
            while (true) {
                val line = readLine(input) ?: break
                if (line.isEmpty()) break
                val idx = line.indexOf(':')
                if (idx > 0) headers.add(
                    line.substring(0, idx).trim() to line.substring(idx + 1).trim()
                )
            }
            val bodyLen = headers.firstOrNull { it.first.equals("Content-Length", true) }
                ?.second?.toIntOrNull() ?: 0
            val reqBody = ByteArray(bodyLen)
            var read = 0
            while (read < bodyLen) {
                val n = input.read(reqBody, read, bodyLen - read)
                if (n <= 0) break
                read += n
            }

            val url = "https://$host$path"
            logRequest(method, url, headers, reqBody)

            val (status, respBody, respHeaders) = forwardToServer(method, host, path, headers, reqBody)
            logResponse(status, respHeaders, respBody, url)

            val respOut = buildRawResponse(status, respHeaders, respBody)
            output.write(respOut)
            output.flush()
            sslClient.close()
        } catch (e: Exception) {
            try { client.close() } catch (_: Exception) {}
        }
    }

    private fun forwardToServer(
        method: String, host: String, path: String,
        headers: List<Pair<String, String>>, reqBody: ByteArray
    ): Triple<Int, ByteArray, List<Pair<String, String>>> {
        val conn = URL("https://$host$path").openConnection() as HttpsURLConnection
        conn.sslSocketFactory = clientSslCtx!!.socketFactory
        conn.hostnameVerifier = HostnameVerifier { _, _ -> true }
        conn.requestMethod = method
        conn.doOutput = reqBody.isNotEmpty()
        conn.connectTimeout = 20000
        conn.readTimeout = 20000
        conn.instanceFollowRedirects = false

        for ((k, v) in headers) {
            if (k.equals("Host", true) || k.equals("Content-Length", true) ||
                k.equals("Connection", true) || k.equals("Accept-Encoding", true)) continue
            conn.setRequestProperty(k, v)
        }
        if (reqBody.isNotEmpty()) {
            conn.outputStream.use { it.write(reqBody) }
        }

        val status = conn.responseCode
        val stream = if (status >= 400) conn.errorStream else conn.inputStream
        val respBody = stream?.readBytes() ?: ByteArray(0)
        val respHeaders = mutableListOf<Pair<String, String>>()
        for ((k, vs) in conn.headerFields) {
            if (k == null) continue
            for (v in vs) respHeaders.add(k to v)
        }
        return Triple(status, respBody, respHeaders)
    }

    private fun buildRawResponse(
        status: Int, headers: List<Pair<String, String>>, body: ByteArray
    ): ByteArray {
        val sb = StringBuilder()
        sb.append("HTTP/1.1 $status ${reason(status)}\r\n")
        for ((k, v) in headers) {
            val lk = k.lowercase()
            if (lk == "content-length" || lk == "connection" || lk == "transfer-encoding") continue
            sb.append("$k: $v\r\n")
        }
        sb.append("Content-Length: ${body.size}\r\n")
        sb.append("Connection: close\r\n\r\n")
        return sb.toString().toByteArray() + body
    }

    private fun reason(code: Int): String = when (code) {
        200 -> "OK"; 201 -> "Created"; 204 -> "No Content"
        301 -> "Moved Permanently"; 302 -> "Found"; 304 -> "Not Modified"
        400 -> "Bad Request"; 401 -> "Unauthorized"; 403 -> "Forbidden"
        404 -> "Not Found"; 500 -> "Internal Server Error"
        502 -> "Bad Gateway"; 503 -> "Service Unavailable"
        else -> "Status"
    }

    // ---- logging (same as python) ----

    private fun logRequest(
        method: String, url: String,
        headers: List<Pair<String, String>>, body: ByteArray
    ) {
        val ts = LogStore.now()
        val preview = formatBody(body)
        val decoded = tryDecode(body)
        LogStore.add(
            CapturedEntry(
                timestamp = ts, type = "REQUEST", method = method, url = url,
                headers = headers, rawBody = body, bodyPreview = preview, decodedJson = decoded
            )
        )
    }

    private fun logResponse(
        status: Int, headers: List<Pair<String, String>>, body: ByteArray, url: String
    ) {
        val ts = LogStore.now()
        val preview = formatBody(body)
        val decoded = tryDecode(body)
        LogStore.add(
            CapturedEntry(
                timestamp = ts, type = "RESPONSE", method = "POST", url = url,
                headers = headers, rawBody = body, bodyPreview = preview,
                decodedJson = decoded, status = status
            )
        )
    }

    private fun tryDecode(data: ByteArray): String? {
        if (data.isEmpty()) return null
        ProtoDecoder.decode(data)?.let { return it }
        if (CryptoEngine.isProbablyEncrypted(data)) {
            val dec = CryptoEngine.decryptAesCbc(data) ?: return null
            return ProtoDecoder.decode(dec)
        }
        return null
    }

    private fun formatBody(body: ByteArray): String =
        if (body.isEmpty()) "(empty)"
        else try { String(body, Charsets.UTF_8) }
        catch (e: Exception) {
            "<binary> " + body.joinToString("") { "%02x".format(it) }
        }

    private fun readLine(input: InputStream): String? {
        val sb = StringBuilder()
        var b = input.read()
        while (b != -1 && b != '\n'.code) {
            if (b != '\r'.code) sb.append(b.toChar())
            b = input.read()
        }
        return if (sb.isEmpty() && b == -1) null else sb.toString()
    }
}

class TrustAllManager : X509TrustManager {
    override fun checkClientTrusted(
        chain: Array<out java.security.cert.X509Certificate>?, authType: String?
    ) {}
    override fun checkServerTrusted(
        chain: Array<out java.security.cert.X509Certificate>?, authType: String?
    ) {}
    override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
}