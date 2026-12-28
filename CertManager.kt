package com.sable.ffcapture

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.math.BigInteger
import java.security.*
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import javax.security.auth.x500.X500Principal
import android.security.KeyChain

/**
 * Self-signed CA + leaf cert generator using BouncyCastle-free pure JCA
 * (Android's built-in BC provider handles X509v3).
 * Output:
 *   filesDir/sable_ca.p12   -> KeyStore (password: sable) used by MitmProxy
 *   filesDir/sable_ca.pem   -> public CA cert (user installs / system store)
 */
object CertManager {

    private const val STORE_PASS = "sable"
    private const val ALIAS = "sable_ca"

    fun ensureCa(ctx: Context): Pair<File, File> {
        val p12 = File(ctx.filesDir, "sable_ca.p12")
        val pem = File(ctx.filesDir, "sable_ca.pem")
        if (p12.exists() && pem.exists()) return p12 to pem
        generate(ctx, p12, pem)
        return p12 to pem
    }

    private fun generate(ctx: Context, p12: File, pem: File) {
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

    private fun buildSelfSigned(
        kp: KeyPair, dn: String, notBefore: Date, notAfter: Date
    ): X509Certificate {
        // Android ships BouncyCastle provider classes
        val bc = Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider")
        val provider = bc.getDeclaredConstructor().newInstance() as java.security.Provider

        val certBuilder = Class.forName("org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder")
        val nameBuilder = Class.forName("org.bouncycastle.asn1.x500.X500Name")
        val contentSignerCls = Class.forName("org.bouncycastle.operator.jcajce.JcaContentSignerBuilder")
        val converterCls = Class.forName("org.bouncycastle.cert.jcajce.JcaX509CertificateConverter")

        val x500Name = nameBuilder.getConstructor(String::class.java).newInstance(dn)
        val serial = BigInteger.valueOf(System.currentTimeMillis())

        val builder = certBuilder
            .getConstructor(nameBuilder, BigInteger::class.java, Date::class.java, Date::class.java, nameBuilder, java.security.PublicKey::class.java)
            .newInstance(x500Name, serial, notBefore, notAfter, x500Name, kp.public)

        val signer = contentSignerCls
            .getConstructor(String::class.java)
            .newInstance("SHA256withRSA")
            .javaClass
            .getMethod("setProvider", java.security.Provider::class.java)
            .invoke(contentSignerCls.getConstructor(String::class.java).newInstance("SHA256withRSA"), provider)
            ?: contentSignerCls.getConstructor(String::class.java).newInstance("SHA256withRSA")

        val finalSigner = contentSignerCls
            .getConstructor(String::class.java)
            .newInstance("SHA256withRSA")
        finalSigner.javaClass.getMethod("setProvider", String::class.java)
            .invoke(finalSigner, "BC")

        val signerObj = contentSignerCls
            .getMethod("build", java.security.PrivateKey::class.java)
            .invoke(contentSignerCls.getConstructor(String::class.java).newInstance("SHA256withRSA").also {
                it.javaClass.getMethod("setProvider", String::class.java).invoke(it, "BC")
            }, kp.private)

        val holder = builder.javaClass
            .getMethod("build", Class.forName("org.bouncycastle.operator.ContentSigner"))
            .invoke(builder, signerObj)

        return converterCls
            .getConstructor()
            .newInstance()
            .javaClass
            .getMethod("getCertificate", Class.forName("org.bouncycastle.cert.X509CertificateHolder"))
            .invoke(converterCls.getConstructor().newInstance(), holder) as X509Certificate
    }
}