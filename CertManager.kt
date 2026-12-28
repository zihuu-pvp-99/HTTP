package com.sable.ffcapture

import android.content.Context
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Date

object CertManager {
    private const val STORE_PASS = "sable"
    private const val ALIAS = "sable_ca"

    init {
        if (Security.getProvider("BC") == null) {
            Security.addProvider(BouncyCastleProvider())
        }
    }

    fun ensureCa(ctx: Context): Pair<File, File> {
        val p12 = File(ctx.filesDir, "sable_ca.p12")
        val pem = File(ctx.filesDir, "sable_ca.pem")
        if (p12.exists() && pem.exists()) return p12 to pem
        generate(p12, pem)
        return p12 to pem
    }

    private fun generate(p12: File, pem: File) {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val kp = kpg.generateKeyPair()

        val dn = "CN=Sable FF Capture CA, O=Sable, C=IN"
        val notBefore = Date(System.currentTimeMillis() - 86400_000L)
        val notAfter  = Date(System.currentTimeMillis() + 3650L * 86400_000L)

        val cert = buildSelfSigned(kp, dn, notBefore, notAfter)

        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, STORE_PASS.toCharArray())
        ks.setKeyEntry(ALIAS, kp.private, STORE_PASS.toCharArray(), arrayOf(cert))
        p12.outputStream().use { ks.store(it, STORE_PASS.toCharArray()) }

        val b64 = android.util.Base64.encodeToString(cert.encoded, android.util.Base64.NO_WRAP)
        pem.writeText("-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n")
    }

    private fun buildSelfSigned(kp: KeyPair, dn: String, nb: Date, na: Date): X509Certificate {
        val name = X500Name(dn)
        val serial = BigInteger.valueOf(System.currentTimeMillis())
        val builder = JcaX509v3CertificateBuilder(name, serial, nb, na, name, kp.public)
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        builder.addExtension(
            Extension.keyUsage, true,
            KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign or KeyUsage.digitalSignature)
        )
        val signer = JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(kp.private)
        return JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(signer))
    }
}
