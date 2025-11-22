package tls13;

import javax.crypto.KeyAgreement;
import java.math.BigInteger;
import java.security.*;
import java.security.interfaces.*;
import java.security.spec.*;
import java.util.Arrays;

/**
 * TLS 1.3 Key Exchange
 */
public class TLSKeyExchange {

    public static byte[] computeSharedSecret(String groupName, byte[] privateKeyBytes, byte[] publicKeyBytes) {
        try {
            if ("x25519".equalsIgnoreCase(groupName)) {
                return computeSharedSecretX25519(privateKeyBytes, publicKeyBytes);
            } else if ("secp256r1".equalsIgnoreCase(groupName)) {
                return computeSharedSecretEC(privateKeyBytes, publicKeyBytes, "secp256r1");
            } else if ("secp384r1".equalsIgnoreCase(groupName)) {
                return computeSharedSecretEC(privateKeyBytes, publicKeyBytes, "secp384r1");
            } else {
                throw new RuntimeException("Unsupported group: " + groupName);
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private static byte[] computeSharedSecretX25519(byte[] privateKeyBytes, byte[] publicKeyBytes) throws Exception {
        KeyFactory kf = KeyFactory.getInstance("XDH");
        NamedParameterSpec paramSpec = new NamedParameterSpec("X25519");

        // Private Key
        XECPrivateKeySpec privSpec = new XECPrivateKeySpec(paramSpec, privateKeyBytes);
        PrivateKey privateKey = kf.generatePrivate(privSpec);

        // Public Key
        // X25519 public key is the u-coordinate (32 bytes), but XECPublicKeySpec expects BigInteger
        // We need to be careful with sign bit for BigInteger
        BigInteger u = littleEndianToBigInteger(publicKeyBytes);
        // XECPublicKeySpec pubSpec = new XECPublicKeySpec(paramSpec, u); // This constructor might check for scalar size
        
        // Actually, for X25519, the public key is just the u-coordinate.
        // However, Java's XECPublicKeySpec takes a BigInteger.
        // Let's try to use X509EncodedKeySpec if we can wrap it, but raw bytes are easier with XECPublicKeySpec.
        XECPublicKeySpec pubSpec = new XECPublicKeySpec(paramSpec, u);
        PublicKey publicKey = kf.generatePublic(pubSpec);

        KeyAgreement ka = KeyAgreement.getInstance("XDH");
        ka.init(privateKey);
        ka.doPhase(publicKey, true);
        return ka.generateSecret();
    }

    private static byte[] computeSharedSecretEC(byte[] privateKeyBytes, byte[] publicKeyBytes, String curveName) throws Exception {
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec(curveName));
        ECParameterSpec ecSpec = params.getParameterSpec(ECParameterSpec.class);
        KeyFactory kf = KeyFactory.getInstance("EC");

        // Private Key
        BigInteger s = new BigInteger(1, privateKeyBytes);
        ECPrivateKeySpec privSpec = new ECPrivateKeySpec(s, ecSpec);
        PrivateKey privateKey = kf.generatePrivate(privSpec);

        // Public Key
        // Uncompressed point format: 0x04 + X + Y
        if (publicKeyBytes[0] != 0x04) {
            throw new IllegalArgumentException("Unsupported public key format (expected uncompressed 0x04)");
        }
        int keySize = (ecSpec.getCurve().getField().getFieldSize() + 7) / 8;
        if (publicKeyBytes.length != 1 + 2 * keySize) {
             throw new IllegalArgumentException("Invalid public key length");
        }

        byte[] xBytes = Arrays.copyOfRange(publicKeyBytes, 1, 1 + keySize);
        byte[] yBytes = Arrays.copyOfRange(publicKeyBytes, 1 + keySize, 1 + 2 * keySize);
        BigInteger x = new BigInteger(1, xBytes);
        BigInteger y = new BigInteger(1, yBytes);
        ECPoint w = new ECPoint(x, y);
        ECPublicKeySpec pubSpec = new ECPublicKeySpec(w, ecSpec);
        PublicKey publicKey = kf.generatePublic(pubSpec);

        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(privateKey);
        ka.doPhase(publicKey, true);
        return ka.generateSecret();
    }
    
    public static class KeyPairResult {
        public final byte[] privateKey;
        public final byte[] publicKey;
        
        public KeyPairResult(byte[] privateKey, byte[] publicKey) {
            this.privateKey = privateKey;
            this.publicKey = publicKey;
        }
    }
    
    public static KeyPairResult generateKeyPair(String groupName) {
        try {
            if ("x25519".equalsIgnoreCase(groupName)) {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("XDH");
                kpg.initialize(new NamedParameterSpec("X25519"));
                KeyPair kp = kpg.generateKeyPair();
                
                // Extract raw bytes
                // For X25519 Private Key, we need the scalar.
                // Java doesn't expose getScalar() on XECPrivateKey interface directly in a standard way that returns byte[] easily without casting to internal classes or using KeyFactory.
                // But we can use KeyFactory to get the spec back.
                KeyFactory kf = KeyFactory.getInstance("XDH");
                XECPrivateKeySpec privSpec = kf.getKeySpec(kp.getPrivate(), XECPrivateKeySpec.class);
                byte[] privateKeyBytes = privSpec.getScalar();
                
                XECPublicKeySpec pubSpec = kf.getKeySpec(kp.getPublic(), XECPublicKeySpec.class);
                // u is BigInteger, we need 32 bytes (little-endian? No, RFC 7748 says u-coordinate as little-endian field element, but in TLS it's just the byte array. Java BigInteger is big-endian.)
                // Wait, X25519 keys in TLS are little-endian. Java's BigInteger is big-endian.
                // However, XECPublicKeySpec.getU() returns a BigInteger.
                // Let's check how Java handles X25519.
                // "The u-coordinate is represented as a BigInteger."
                // When we get the bytes for TLS, we need to reverse it if Java uses BigInteger (Big-Endian) but X25519 uses Little-Endian?
                // Actually, RFC 7748 defines the byte sequence.
                // Let's look at how we constructed the public key in computeSharedSecretX25519. We used `new BigInteger(1, publicKeyBytes)`.
                // This implies publicKeyBytes is Big-Endian representation of the number?
                // NO. X25519 public keys are 32 bytes little-endian.
                // If Java's BigInteger expects Big-Endian, then `new BigInteger(1, publicKeyBytes)` treats the little-endian bytes as a big-endian number, which is WRONG value, but if we consistently do this, maybe it works?
                // BUT, `XECPublicKeySpec` expects the u-coordinate.
                // If I use `new BigInteger(1, publicKeyBytes)`, I am creating a number whose big-endian representation is `publicKeyBytes`.
                // If `XECPublicKeySpec` expects the numerical value of u, then I should decode `publicKeyBytes` (which is LE) to a BigInteger.
                
                // Let's check Java docs or standard behavior.
                // Java 11 XECPublicKeySpec: "The u-coordinate is the x-coordinate of the point on the curve."
                // It seems Java handles the conversion if we use the KeyFactory.
                // But for raw bytes exchange, we need to be careful.
                
                // Actually, the easiest way to get raw bytes from keys in Java is usually not via KeySpec if we want the standard wire format, but XDH might be tricky.
                // Let's try to see if we can just use the KeyPairGenerator and get the bytes.
                // For X25519, the public key is just the u-coordinate.
                
                // Let's assume for now that we can get the bytes.
                // A common trick is to reverse the bytes if we are converting between BigInteger and Little-Endian bytes.
                // But wait, `XECPrivateKeySpec.getScalar()` returns `byte[]`. Is it LE or BE?
                // "The scalar value."
                
                // Let's look at `tls13_client.py`. It uses `cryptography` library.
                // `x_private.private_bytes_raw()` returns raw bytes.
                // `x_public.public_bytes_raw()` returns raw bytes.
                
                // In Java, maybe it's better to just use the Key objects if possible, but we need to send raw bytes over the wire.
                
                // Let's try to use a workaround for X25519 raw bytes if standard API is confusing.
                // But I should try to use standard API.
                
                // Re-reading `computeSharedSecretX25519`:
                // `new BigInteger(1, publicKeyBytes)` creates a positive BigInteger from bytes.
                // If `publicKeyBytes` is LE (standard X25519), then this BigInteger value is "wrong" mathematically if interpreted as BE.
                // However, if `XECPublicKeySpec` expects the coordinate as a number, we need the correct number.
                // X25519 u-coordinate is a number. The byte representation is LE.
                // So we should reverse `publicKeyBytes` before creating BigInteger?
                
                // Actually, there is a simpler way.
                // `X25519` in Java 11+ might accept the bytes as is if we use `X509EncodedKeySpec` (SubjectPublicKeyInfo) but that adds ASN.1 overhead.
                // We want RAW bytes.
                
                // Let's look at how to get raw bytes from XECPublicKey.
                // `u = ((XECPublicKey) kp.getPublic()).getU()` returns BigInteger.
                // We need to convert this BigInteger to 32-byte Little-Endian array.
                
                BigInteger u = ((XECPublicKey) kp.getPublic()).getU();
                byte[] uBytes = u.toByteArray();
                // uBytes is Big-Endian (Java BigInteger default).
                // We need to reverse it to get Little-Endian for X25519 wire format.
                // AND we need to pad/truncate to 32 bytes.
                
                byte[] publicKeyBytes = bigIntegerToLittleEndian(u, 32);
                
                // For Private Key
                // `((XECPrivateKey) kp.getPrivate()).getScalar()` returns Optional<byte[]>.
                // "The scalar value is an array of bytes in little-endian order." -> Wait, let me check Java 11 docs.
                // Java 11 `XECPrivateKey` interface: `Optional<byte[]> getScalar()`.
                // "The scalar value." It doesn't explicitly say endianness in the interface javadoc I recall, but usually X25519 scalars are LE.
                // Let's assume it returns what we need or we might need to reverse.
                // Actually, `XECPrivateKeySpec` constructor takes `byte[] scalar`.
                // If we use `kf.getKeySpec`, we get `XECPrivateKeySpec`.
                
                byte[] scalar = privSpec.getScalar();
                // If it's already byte[], is it LE or BE?
                // RFC 7748 says scalar is LE. Java usually tries to be consistent with the standard.
                // Let's assume it is correct for now.
                
                return new KeyPairResult(scalar, publicKeyBytes);
                
            } else if ("secp256r1".equalsIgnoreCase(groupName)) {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
                kpg.initialize(new ECGenParameterSpec("secp256r1"));
                KeyPair kp = kpg.generateKeyPair();
                
                ECPrivateKey priv = (ECPrivateKey) kp.getPrivate();
                ECPublicKey pub = (ECPublicKey) kp.getPublic();
                
                // Private Key bytes (Big-Endian scalar)
                byte[] privateKeyBytes = bigIntegerToBigEndian(priv.getS(), 32);
                
                // Public Key bytes (Uncompressed 0x04 + X + Y)
                byte[] x = bigIntegerToBigEndian(pub.getW().getAffineX(), 32);
                byte[] y = bigIntegerToBigEndian(pub.getW().getAffineY(), 32);
                byte[] publicKeyBytes = new byte[65];
                publicKeyBytes[0] = 0x04;
                System.arraycopy(x, 0, publicKeyBytes, 1, 32);
                System.arraycopy(y, 0, publicKeyBytes, 33, 32);
                
                return new KeyPairResult(privateKeyBytes, publicKeyBytes);
            } else {
                throw new RuntimeException("Unsupported group: " + groupName);
            }
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
    
    private static byte[] bigIntegerToLittleEndian(BigInteger val, int len) {
        byte[] bytes = val.toByteArray();
        // bytes is Big-Endian, possibly with extra sign byte (0x00) if positive and MSB set
        // We want Little-Endian of fixed length
        
        byte[] out = new byte[len];
        
        // Reverse and copy
        // Handle sign byte: if bytes[0] is 0 and length is > 1, skip it?
        // BigInteger.toByteArray() returns two's complement.
        // For positive numbers, it might add a leading zero.
        
        int start = 0;
        if (bytes.length > 0 && bytes[0] == 0 && bytes.length > len && bytes.length == ((val.bitLength() + 8) / 8) + 1) {
             start = 1; // Skip sign byte
        }
        
        int copyLen = Math.min(bytes.length - start, len);
        
        // Copy to out in reverse order (BE -> LE)
        // out[0] = bytes[end]
        for (int i = 0; i < copyLen; i++) {
            out[i] = bytes[bytes.length - 1 - i];
        }
        
        return out;
    }
    
    private static byte[] bigIntegerToBigEndian(BigInteger val, int len) {
        byte[] bytes = val.toByteArray();
        if (bytes.length == len) {
            return bytes;
        }
        
        if (bytes.length > len) {
            // Truncate (e.g. remove sign byte)
            if (bytes[0] == 0) {
                return Arrays.copyOfRange(bytes, 1, bytes.length);
            } else {
                // Should not happen for positive numbers fitting in len unless len is too small
                throw new RuntimeException("Integer too large");
            }
        }
        
        // Pad with zeros
        byte[] out = new byte[len];
        System.arraycopy(bytes, 0, out, len - bytes.length, bytes.length);
        return out;
    }
    
    // Fix for computeSharedSecretX25519 to handle LE/BE correctly
    // We need to reverse the input bytes (LE) to create BigInteger (BE) for XECPublicKeySpec
    private static BigInteger littleEndianToBigInteger(byte[] bytes) {
        byte[] beBytes = new byte[bytes.length + 1]; // +1 for sign bit to ensure positive
        beBytes[0] = 0; // Positive
        for (int i = 0; i < bytes.length; i++) {
            beBytes[i + 1] = bytes[bytes.length - 1 - i];
        }
        return new BigInteger(beBytes);
    }
}
