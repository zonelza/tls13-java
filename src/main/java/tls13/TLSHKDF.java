package tls13;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * TLS 1.3 HKDF (HMAC-based Key Derivation Function)
 */
public class TLSHKDF {

    public static byte[] hkdfExtract(byte[] salt, byte[] ikm, String hashAlgorithm) {
        try {
            String hmacAlgorithm;
            int hashLen;
            if ("sha256".equalsIgnoreCase(hashAlgorithm)) {
                hmacAlgorithm = "HmacSHA256";
                hashLen = 32;
            } else if ("sha384".equalsIgnoreCase(hashAlgorithm)) {
                hmacAlgorithm = "HmacSHA384";
                hashLen = 48;
            } else {
                throw new RuntimeException("Unsupported hash algorithm: " + hashAlgorithm);
            }

            if (salt == null || salt.length == 0) {
                salt = new byte[hashLen];
            }

            Mac mac = Mac.getInstance(hmacAlgorithm);
            mac.init(new SecretKeySpec(salt, hmacAlgorithm));
            return mac.doFinal(ikm);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] hkdfExpand(byte[] prk, byte[] info, int length, String hashAlgorithm) {
        try {
            String hmacAlgorithm;
            int hashLen;
            if ("sha256".equalsIgnoreCase(hashAlgorithm)) {
                hmacAlgorithm = "HmacSHA256";
                hashLen = 32;
            } else if ("sha384".equalsIgnoreCase(hashAlgorithm)) {
                hmacAlgorithm = "HmacSHA384";
                hashLen = 48;
            } else {
                throw new RuntimeException("Unsupported hash algorithm: " + hashAlgorithm);
            }

            if (length > 255 * hashLen) {
                throw new RuntimeException("Output length too long");
            }

            Mac mac = Mac.getInstance(hmacAlgorithm);
            mac.init(new SecretKeySpec(prk, hmacAlgorithm));

            byte[] okm = new byte[0];
            byte[] t = new byte[0];
            int n = (length + hashLen - 1) / hashLen;

            for (int i = 1; i <= n; i++) {
                mac.update(t);
                mac.update(info);
                mac.update((byte) i);
                t = mac.doFinal();
                okm = TLSUtils.concat(okm, t);
            }

            return Arrays.copyOf(okm, length);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] hkdfExpandLabel(byte[] prk, String label, byte[] context, int length, String hashAlgorithm) {
        // HkdfLabel = struct {
        //     uint16 length;
        //     uint8 label_length;
        //     opaque label<7..255>; // "tls13 " + label
        //     uint8 context_length;
        //     opaque context<0..255>;
        // };

        byte[] labelBytes = ("tls13 " + label).getBytes(StandardCharsets.US_ASCII);
        
        byte[] hkdfLabel = TLSUtils.concat(
                TLSUtils.toBytesUint16(length),
                TLSUtils.toBytesUint8(labelBytes.length),
                labelBytes,
                TLSUtils.toBytesUint8(context.length),
                context
        );

        return hkdfExpand(prk, hkdfLabel, length, hashAlgorithm);
    }

    public static byte[] deriveSecret(byte[] secret, String label, byte[] transcriptHash, String hashAlgorithm) {
        int hashLen = "sha256".equalsIgnoreCase(hashAlgorithm) ? 32 : 48;
        return hkdfExpandLabel(secret, label, transcriptHash, hashLen, hashAlgorithm);
    }

    public static class HandshakeSecretResult {
        public final byte[] earlySecret;
        public final byte[] derivedSecret;
        public final byte[] handshakeSecret;

        public HandshakeSecretResult(byte[] earlySecret, byte[] derivedSecret, byte[] handshakeSecret) {
            this.earlySecret = earlySecret;
            this.derivedSecret = derivedSecret;
            this.handshakeSecret = handshakeSecret;
        }
    }

    public static HandshakeSecretResult deriveHandshakeSecret(byte[] sharedSecret, String hashAlgorithm) {
        int hashLen = "sha256".equalsIgnoreCase(hashAlgorithm) ? 32 : 48;

        // 1. Early Secret
        byte[] salt = new byte[hashLen];
        byte[] ikm = new byte[hashLen];
        byte[] earlySecret = hkdfExtract(salt, ikm, hashAlgorithm);

        // 2. Derived Secret
        byte[] emptyHash;
        try {
            MessageDigest digest = MessageDigest.getInstance("sha256".equalsIgnoreCase(hashAlgorithm) ? "SHA-256" : "SHA-384");
            emptyHash = digest.digest(new byte[0]);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
        byte[] derivedSecret = hkdfExpandLabel(earlySecret, "derived", emptyHash, hashLen, hashAlgorithm);

        // 3. Handshake Secret
        byte[] handshakeSecret = hkdfExtract(derivedSecret, sharedSecret, hashAlgorithm);

        return new HandshakeSecretResult(earlySecret, derivedSecret, handshakeSecret);
    }

    public static byte[] deriveHandshakeTrafficSecret(byte[] handshakeSecret, byte[] transcriptHash, boolean isClient, String hashAlgorithm) {
        int hashLen = "sha256".equalsIgnoreCase(hashAlgorithm) ? 32 : 48;
        String label = isClient ? "c hs traffic" : "s hs traffic";
        return hkdfExpandLabel(handshakeSecret, label, transcriptHash, hashLen, hashAlgorithm);
    }

    public static byte[] deriveFinishedKey(byte[] trafficSecret, String hashAlgorithm) {
        int hashLen = "sha256".equalsIgnoreCase(hashAlgorithm) ? 32 : 48;
        return hkdfExpandLabel(trafficSecret, "finished", new byte[0], hashLen, hashAlgorithm);
    }

    public static class MasterSecretResult {
        public final byte[] derivedSecret;
        public final byte[] masterSecret;

        public MasterSecretResult(byte[] derivedSecret, byte[] masterSecret) {
            this.derivedSecret = derivedSecret;
            this.masterSecret = masterSecret;
        }
    }

    public static MasterSecretResult deriveMasterSecret(byte[] handshakeSecret, byte[] transcriptHash, String hashAlgorithm) {
        int hashLen = "sha256".equalsIgnoreCase(hashAlgorithm) ? 32 : 48;

        byte[] emptyHash;
        try {
            MessageDigest digest = MessageDigest.getInstance("sha256".equalsIgnoreCase(hashAlgorithm) ? "SHA-256" : "SHA-384");
            emptyHash = digest.digest(new byte[0]);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }

        // 1. Derived Secret
        byte[] derivedSecret = hkdfExpandLabel(handshakeSecret, "derived", emptyHash, hashLen, hashAlgorithm);

        // 2. Master Secret
        byte[] ikm = new byte[hashLen];
        byte[] masterSecret = hkdfExtract(derivedSecret, ikm, hashAlgorithm);

        return new MasterSecretResult(derivedSecret, masterSecret);
    }

    public static byte[] deriveApplicationTrafficSecret(byte[] masterSecret, byte[] transcriptHash, boolean isClient, String hashAlgorithm) {
        int hashLen = "sha256".equalsIgnoreCase(hashAlgorithm) ? 32 : 48;
        String label = isClient ? "c ap traffic" : "s ap traffic";
        return hkdfExpandLabel(masterSecret, label, transcriptHash, hashLen, hashAlgorithm);
    }

    public static class TrafficKeyIv {
        public final byte[] key;
        public final byte[] iv;

        public TrafficKeyIv(byte[] key, byte[] iv) {
            this.key = key;
            this.iv = iv;
        }
    }

    public static TrafficKeyIv deriveTrafficKeyIv(byte[] trafficSecret, int keyLength, int ivLength, String hashAlgorithm) {
        byte[] key = hkdfExpandLabel(trafficSecret, "key", new byte[0], keyLength, hashAlgorithm);
        byte[] iv = hkdfExpandLabel(trafficSecret, "iv", new byte[0], ivLength, hashAlgorithm);
        return new TrafficKeyIv(key, iv);
    }
}
