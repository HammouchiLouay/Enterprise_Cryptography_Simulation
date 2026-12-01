package com.meridian.securechat.core;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * The cryptographic half of PROTOCOL.md: ECDH P-256, HKDF-SHA256 and level-dependent AES-GCM
 * envelopes. Uses only java.security and javax.crypto, available on Android API 29+ and any JDK.
 */
public final class Crypto {
    public static final byte[] SALT = "enterprise-lab-v1".getBytes(StandardCharsets.US_ASCII);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ECParameterSpec P256 = p256();

    private Crypto() {
    }

    private static ECParameterSpec p256() {
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec("secp256r1"));
            return parameters.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("P-256 is not available", e);
        }
    }

    // ---------- HKDF-SHA256 (RFC 5869) ----------

    public static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int length) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] out = new byte[length];
        byte[] block = new byte[0];
        int written = 0;
        for (int counter = 1; written < length; counter++) {
            mac.update(block);
            mac.update(info);
            mac.update((byte) counter);
            block = mac.doFinal();
            int take = Math.min(block.length, length - written);
            System.arraycopy(block, 0, out, written, take);
            written += take;
        }
        Arrays.fill(prk, (byte) 0);
        return out;
    }

    // ---------- ECDH P-256 ----------

    public static KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
        return generator.generateKeyPair();
    }

    /** The 65-byte uncompressed point 04 || X || Y, as WebCrypto and Python export it. */
    public static byte[] encodePoint(PublicKey key) {
        ECPoint w = ((ECPublicKey) key).getW();
        byte[] out = new byte[65];
        out[0] = 4;
        fixed(w.getAffineX(), out, 1);
        fixed(w.getAffineY(), out, 33);
        return out;
    }

    private static void fixed(BigInteger value, byte[] out, int offset) {
        byte[] raw = value.toByteArray();
        int skip = raw.length > 32 ? raw.length - 32 : 0;
        System.arraycopy(raw, skip, out, offset + 32 - (raw.length - skip), raw.length - skip);
    }

    public static PublicKey decodePoint(byte[] encoded) throws GeneralSecurityException {
        if (encoded.length != 65 || encoded[0] != 4) {
            throw new GeneralSecurityException("Expected an uncompressed P-256 point");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 33));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(encoded, 33, 65));
        BigInteger p = ((ECFieldFp) P256.getCurve().getField()).getP();
        BigInteger a = P256.getCurve().getA();
        BigInteger b = P256.getCurve().getB();
        // Reject points that are not on the curve (invalid-curve attacks).
        if (x.compareTo(p) >= 0 || y.compareTo(p) >= 0
                || !y.modPow(BigInteger.valueOf(2), p).equals(x.pow(3).add(a.multiply(x)).add(b).mod(p))) {
            throw new GeneralSecurityException("The point is not on P-256");
        }
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256));
    }

    public static PrivateKey privateKey(BigInteger scalar) throws GeneralSecurityException {
        return KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(scalar, P256));
    }

    public static byte[] agree(PrivateKey own, PublicKey peer) throws GeneralSecurityException {
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(own);
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    public static byte[] sessionSecret(byte[] shared, String workspace, byte[] clientPublic, byte[] serverPublic)
            throws GeneralSecurityException {
        byte[] context = ("session:" + workspace).getBytes(StandardCharsets.US_ASCII);
        byte[] info = new byte[context.length + clientPublic.length + serverPublic.length];
        System.arraycopy(context, 0, info, 0, context.length);
        System.arraycopy(clientPublic, 0, info, context.length, clientPublic.length);
        System.arraycopy(serverPublic, 0, info, context.length + clientPublic.length, serverPublic.length);
        return hkdf(shared, SALT, info, 32);
    }

    // ---------- Envelopes ----------

    public static int keyBytes(int level) {
        if (level == 1) return 16;
        if (level == 2 || level == 3) return 32;
        throw new IllegalArgumentException("Unknown trust level " + level);
    }

    public static String label(String direction, int level, String scope) {
        return "http:" + direction + ":" + level + ":" + scope;
    }

    public static byte[] routeKey(byte[] secret, String direction, int level, String scope)
            throws GeneralSecurityException {
        return hkdf(secret, SALT, label(direction, level, scope).getBytes(StandardCharsets.US_ASCII), keyBytes(level));
    }

    public static byte[] seal(byte[] secret, String direction, int level, String scope, byte[] plaintext, byte[] nonce)
            throws GeneralSecurityException {
        if (nonce == null) {
            nonce = new byte[12];
            RANDOM.nextBytes(nonce);
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(routeKey(secret, direction, level, scope), "AES"),
                new GCMParameterSpec(128, nonce));
        cipher.updateAAD(label(direction, level, scope).getBytes(StandardCharsets.US_ASCII));
        byte[] sealed = cipher.doFinal(plaintext);
        byte[] box = new byte[12 + sealed.length];
        System.arraycopy(nonce, 0, box, 0, 12);
        System.arraycopy(sealed, 0, box, 12, sealed.length);
        return box;
    }

    public static byte[] open(byte[] secret, String direction, int level, String scope, byte[] box)
            throws GeneralSecurityException {
        if (box.length < 28) throw new GeneralSecurityException("Incomplete envelope");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(routeKey(secret, direction, level, scope), "AES"),
                new GCMParameterSpec(128, box, 0, 12));
        cipher.updateAAD(label(direction, level, scope).getBytes(StandardCharsets.US_ASCII));
        return cipher.doFinal(box, 12, box.length - 12);
    }

    // ---------- Certificate pinning ----------

    public static String sha256Hex(byte[] data) throws GeneralSecurityException {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder out = new StringBuilder();
        for (byte b : digest) out.append(String.format("%02x", b & 0xff));
        return out.toString();
    }

    public static String normalizePin(String pin) {
        String hex = pin == null ? "" : pin.replaceAll("[^0-9a-fA-F]", "").toLowerCase();
        if (hex.length() != 64) throw new IllegalArgumentException("A SHA-256 fingerprint has 64 hex digits");
        return hex;
    }
}
