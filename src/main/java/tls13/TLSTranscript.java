package tls13;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * TLS 1.3 Transcript Hash Manager
 */
public class TLSTranscript {

    private String hashAlgorithm;
    private ByteArrayOutputStream messages;

    public TLSTranscript(String hashAlgorithm) {
        this.hashAlgorithm = hashAlgorithm;
        this.messages = new ByteArrayOutputStream();
    }

    public void addMessage(byte[] message) {
        try {
            messages.write(message);
        } catch (IOException e) {
            // Should not happen with ByteArrayOutputStream
            throw new RuntimeException(e);
        }
    }

    public byte[] getHash() {
        try {
            MessageDigest digest;
            if ("sha256".equalsIgnoreCase(hashAlgorithm)) {
                digest = MessageDigest.getInstance("SHA-256");
            } else if ("sha384".equalsIgnoreCase(hashAlgorithm)) {
                digest = MessageDigest.getInstance("SHA-384");
            } else {
                throw new RuntimeException("Unsupported hash algorithm: " + hashAlgorithm);
            }
            return digest.digest(messages.toByteArray());
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    public void setHashAlgorithm(String hashAlgorithm) {
        this.hashAlgorithm = hashAlgorithm;
    }

    public int getLength() {
        return messages.size();
    }
    
    public byte[] getMessages() {
        return messages.toByteArray();
    }
}
