package tls13;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.*;
import java.security.interfaces.RSAPublicKey;
import java.security.interfaces.ECPublicKey;

/**
 * TLS 1.3 Client Implementation
 */
public class TLS13Client {

    private String hostname;
    private int port;
    private String logFile;
    private Socket socket;
    private InputStream in;
    private OutputStream out;

    // Handshake State
    private byte[] clientRandom;
    private byte[] serverRandom;
    private Map<String, TLSKeyExchange.KeyPairResult> clientKeyShares = new HashMap<>();
    private byte[] serverPublicKey;
    private String selectedGroup;
    private int cipherSuite;

    // Key Material
    private byte[] sharedSecret;
    private byte[] handshakeSecret;
    private byte[] clientHandshakeTrafficSecret;
    private byte[] serverHandshakeTrafficSecret;
    private byte[] masterSecret;
    private byte[] clientApplicationTrafficSecret;
    private byte[] serverApplicationTrafficSecret;

    // Encryption Keys and IVs
    private byte[] clientHandshakeKey;
    private byte[] clientHandshakeIv;
    private byte[] serverHandshakeKey;
    private byte[] serverHandshakeIv;
    private byte[] clientApplicationKey;
    private byte[] clientApplicationIv;
    private byte[] serverApplicationKey;
    private byte[] serverApplicationIv;

    // Sequence Numbers
    private long clientHandshakeSeq = 0;
    private long serverHandshakeSeq = 0;
    private long clientApplicationSeq = 0;
    private long serverApplicationSeq = 0;

    // Transcript Hash
    private String hashAlgorithm = "sha256";
    private TLSTranscript transcript;
    private byte[] handshakeTranscriptHash; // Saved for key derivation

    // Certificates
    private List<X509Certificate> serverCertificateChain = new ArrayList<>();

    public TLS13Client(String hostname, int port, String logFile) {
        this.hostname = hostname;
        this.port = port;
        this.logFile = logFile;
        this.transcript = new TLSTranscript(hashAlgorithm);
        
        if (logFile != null) {
            try (FileWriter fw = new FileWriter(logFile)) {
                fw.write("=== TLS 1.3 Client Log: " + hostname + ":" + port + " ===\n");
            } catch (IOException e) {
                System.err.println("[WARN] Cannot create log file: " + e.getMessage());
                this.logFile = null;
            }
        }
    }

    private void log(String message) {
        System.out.println(message);
        if (logFile != null) {
            try (FileWriter fw = new FileWriter(logFile, true)) {
                fw.write(message + "\n");
            } catch (IOException e) {
                // ignore
            }
        }
    }
    
    private void logNoNewLine(String message) {
        System.out.print(message);
        if (logFile != null) {
            try (FileWriter fw = new FileWriter(logFile, true)) {
                fw.write(message);
            } catch (IOException e) {
                // ignore
            }
        }
    }

    public void connect() throws IOException {
        socket = new Socket(hostname, port);
        socket.setSoTimeout(30000);
        in = socket.getInputStream();
        out = socket.getOutputStream();
        log("[OK] TCP Connection established: " + hostname + ":" + port);
    }

    public void close() throws IOException {
        if (socket != null) {
            socket.close();
        }
    }

    // ============================================================================
    // Record Layer
    // ============================================================================

    private void sendRecord(int contentType, byte[] data) throws IOException {
        byte[] version = new byte[]{0x03, 0x03}; // TLS 1.2
        byte[] length = TLSUtils.toBytesUint16(data.length);
        byte[] record = TLSUtils.concat(TLSUtils.toBytesUint8(contentType), version, length, data);
        out.write(record);
        out.flush();
    }

    private static class Record {
        int contentType;
        int version;
        byte[] data;
        byte[] header;

        public Record(int contentType, int version, byte[] data, byte[] header) {
            this.contentType = contentType;
            this.version = version;
            this.data = data;
            this.header = header;
        }
    }

    private Record recvRecord() throws IOException {
        byte[] header = new byte[5];
        int read = 0;
        while (read < 5) {
            int count = in.read(header, read, 5 - read);
            if (count < 0) throw new EOFException("Connection closed while reading record header");
            read += count;
        }

        int contentType = header[0] & 0xFF;
        int version = ((header[1] & 0xFF) << 8) | (header[2] & 0xFF);
        int length = ((header[3] & 0xFF) << 8) | (header[4] & 0xFF);

        if (length > 18432) {
            throw new IOException("Record length too large: " + length);
        }

        byte[] data = new byte[length];
        read = 0;
        while (read < length) {
            int count = in.read(data, read, length - read);
            if (count < 0) throw new EOFException("Connection closed while reading record data");
            read += count;
        }

        return new Record(contentType, version, data, header);
    }

    // ============================================================================
    // Handshake Protocol
    // ============================================================================

    public void handshake() throws Exception {
        log("============================================================");
        log("Starting TLS 1.3 Handshake");
        log("============================================================");

        connect();

        // 1. Send ClientHello
        sendClientHello();

        // 2. Receive ServerHello
        recvServerHello();

        // 3. Compute Shared Secret & Handshake Secret
        byte[] sharedSecret = computeSharedSecret();
        TLSHKDF.HandshakeSecretResult hsResult = TLSHKDF.deriveHandshakeSecret(sharedSecret, hashAlgorithm);
        this.handshakeSecret = hsResult.handshakeSecret;

        // 4. Derive Handshake Keys
        deriveHandshakeKeys();

        // 5. Receive Encrypted Handshake Messages
        log("\nReceiving encrypted handshake messages...");
        boolean serverFinishedReceived = false;
        
        // Loop to handle multiple records and messages
        while (!serverFinishedReceived) {
            List<HandshakeMessage> messages = recvEncryptedHandshakeMessages();
            for (HandshakeMessage msg : messages) {
                if (msg.type == TLSConstants.HANDSHAKE_TYPE_ENCRYPTED_EXTENSIONS) {
                    transcript.addMessage(msg.raw);
                    log("[OK] EncryptedExtensions received (" + msg.body.length + " bytes):");
                    log(TLSUtils.bytesToHex(msg.body));
                } else if (msg.type == TLSConstants.HANDSHAKE_TYPE_CERTIFICATE) {
                    transcript.addMessage(msg.raw);
                    log("[OK] Certificate received (" + msg.body.length + " bytes):");
                    log(TLSUtils.bytesToHex(msg.body));
                    parseCertificateMessage(msg.body);
                } else if (msg.type == TLSConstants.HANDSHAKE_TYPE_CERTIFICATE_VERIFY) {
                    transcript.addMessage(msg.raw);
                    log("[OK] CertificateVerify received (" + msg.body.length + " bytes):");
                    log(TLSUtils.bytesToHex(msg.body));
                } else if (msg.type == TLSConstants.HANDSHAKE_TYPE_FINISHED) {
                    log("[OK] Server Finished received (" + msg.body.length + " bytes):");
                    log(TLSUtils.bytesToHex(msg.body));
                    if (!verifyServerFinished(msg.body)) {
                        throw new RuntimeException("Server Finished verification failed");
                    }
                    transcript.addMessage(msg.raw);
                    serverFinishedReceived = true;
                } else {
                    transcript.addMessage(msg.raw);
                    log("[WARN] Received unknown handshake message type: " + msg.type);
                }
            }
        }

        // 6. Send Client Finished
        // Save transcript hash before adding ClientFinished (needed for application keys)
        byte[] transcriptHashUpToServerFinished = transcript.getHash();
        sendFinished();

        // 7. Derive Application Keys
        deriveApplicationKeys(transcriptHashUpToServerFinished);

        log("\n============================================================");
        log("[OK] TLS 1.3 Handshake Completed");
        log("============================================================");
        
        printHandshakeDetails();
    }

    private void printHandshakeDetails() {
        log("");
        log("======================================================================");
        log("📋 TLS 1.3 Handshake Details");
        log("======================================================================");
        log("");

        // 1. Randoms
        log("1️⃣  Randoms:");
        log("   - Client Random: " + TLSUtils.bytesToHex(clientRandom));
        log("   - Server Random: " + TLSUtils.bytesToHex(serverRandom));
        log("");

        // 2. Key Exchange
        log("2️⃣  Key Exchange:");
        log("   - Selected Group: " + selectedGroup);
        if (selectedGroup != null && clientKeyShares.containsKey(selectedGroup)) {
            TLSKeyExchange.KeyPairResult share = clientKeyShares.get(selectedGroup);
            log("   - Client Private Key: " + TLSUtils.bytesToHex(share.privateKey));
            log("   - Client Public Key: " + TLSUtils.bytesToHex(share.publicKey));
        }
        if (serverPublicKey != null) {
            log("   - Server Public Key: " + TLSUtils.bytesToHex(serverPublicKey));
        }
        if (sharedSecret != null) {
            log("   - Shared Secret: " + TLSUtils.bytesToHex(sharedSecret));
        }
        log("");

        // 3. Cipher Suite
        log("3️⃣  Cipher Suite:");
        log(String.format("   - Cipher Suite: 0x%04x", cipherSuite));
        log("   - Hash Algorithm: " + hashAlgorithm);
        log("");

        // 4. Key Derivation
        log("4️⃣  Key Derivation:");
        if (handshakeSecret != null) log("   - Handshake Secret: " + TLSUtils.bytesToHex(handshakeSecret));
        if (clientHandshakeTrafficSecret != null) log("   - Client Handshake Traffic Secret: " + TLSUtils.bytesToHex(clientHandshakeTrafficSecret));
        if (serverHandshakeTrafficSecret != null) log("   - Server Handshake Traffic Secret: " + TLSUtils.bytesToHex(serverHandshakeTrafficSecret));
        if (masterSecret != null) log("   - Master Secret: " + TLSUtils.bytesToHex(masterSecret));
        if (clientApplicationTrafficSecret != null) log("   - Client Application Traffic Secret: " + TLSUtils.bytesToHex(clientApplicationTrafficSecret));
        if (serverApplicationTrafficSecret != null) log("   - Server Application Traffic Secret: " + TLSUtils.bytesToHex(serverApplicationTrafficSecret));
        log("");

        // 5. Encryption Keys and IVs
        log("5️⃣  Encryption Keys & IVs:");
        if (clientHandshakeKey != null) log("   - Client Handshake Key: " + TLSUtils.bytesToHex(clientHandshakeKey));
        if (clientHandshakeIv != null) log("   - Client Handshake IV: " + TLSUtils.bytesToHex(clientHandshakeIv));
        if (serverHandshakeKey != null) log("   - Server Handshake Key: " + TLSUtils.bytesToHex(serverHandshakeKey));
        if (serverHandshakeIv != null) log("   - Server Handshake IV: " + TLSUtils.bytesToHex(serverHandshakeIv));
        if (clientApplicationKey != null) log("   - Client Application Key: " + TLSUtils.bytesToHex(clientApplicationKey));
        if (clientApplicationIv != null) log("   - Client Application IV: " + TLSUtils.bytesToHex(clientApplicationIv));
        if (serverApplicationKey != null) log("   - Server Application Key: " + TLSUtils.bytesToHex(serverApplicationKey));
        if (serverApplicationIv != null) log("   - Server Application IV: " + TLSUtils.bytesToHex(serverApplicationIv));
        log("");

        // 6. Transcript Hash
        log("6️⃣  Transcript Hash:");
        log("   - Transcript Hash (" + hashAlgorithm + "): " + TLSUtils.bytesToHex(transcript.getHash()));
        log("");

        // 7. Certificates
        log("7️⃣  Certificate Info:");
        if (!serverCertificateChain.isEmpty()) {
            log("   - Certificate Chain Length: " + serverCertificateChain.size());
            for (int i = 0; i < serverCertificateChain.size(); i++) {
                X509Certificate cert = serverCertificateChain.get(i);
                log("   Certificate " + (i + 1) + ":");
                log("     - Subject: " + cert.getSubjectDN());
                log("     - Issuer: " + cert.getIssuerDN());
                log("     - Serial: " + cert.getSerialNumber());
                log("     - Valid: " + cert.getNotBefore() + " to " + cert.getNotAfter());
                
                PublicKey pubKey = cert.getPublicKey();
                if (pubKey instanceof RSAPublicKey) {
                    RSAPublicKey rsa = (RSAPublicKey) pubKey;
                    log("     - Public Key Type: RSA");
                    log("     - Modulus (n): " + rsa.getModulus());
                    log("     - Exponent (e): " + rsa.getPublicExponent());
                } else if (pubKey instanceof ECPublicKey) {
                    ECPublicKey ec = (ECPublicKey) pubKey;
                    log("     - Public Key Type: ECDSA");
                    log("     - Point (W): " + ec.getW());
                } else {
                    log("     - Public Key: " + pubKey.getAlgorithm());
                }
            }
        } else {
            log("   - No certificates received");
        }
        log("");
    }

    private void sendClientHello() throws IOException {
        clientRandom = TLSClientHello.generateClientRandom();
        
        // Generate Key Shares
        List<TLSExtensions.KeyShareEntry> keyShareEntries = new ArrayList<>();
        
        // X25519
        TLSKeyExchange.KeyPairResult x25519Kp = TLSKeyExchange.generateKeyPair("x25519");
        clientKeyShares.put("x25519", x25519Kp);
        keyShareEntries.add(new TLSExtensions.KeyShareEntry("x25519", x25519Kp.publicKey));
        
        // secp256r1
        TLSKeyExchange.KeyPairResult p256Kp = TLSKeyExchange.generateKeyPair("secp256r1");
        clientKeyShares.put("secp256r1", p256Kp);
        keyShareEntries.add(new TLSExtensions.KeyShareEntry("secp256r1", p256Kp.publicKey));

        List<String> cipherSuites = Arrays.asList(
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_AES_128_GCM_SHA256"
        );
        
        List<String> supportedGroups = Arrays.asList("x25519", "secp256r1", "secp384r1");
        
        List<String> signatureAlgorithms = Arrays.asList(
                "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512",
                "rsa_pss_pss_sha256", "rsa_pss_pss_sha384", "rsa_pss_pss_sha512",
                "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "ecdsa_secp521r1_sha512",
                "rsa_pkcs1_sha256", "rsa_pkcs1_sha384", "rsa_pkcs1_sha512"
        );

        byte[] clientHello = TLSClientHello.buildClientHello(
                clientRandom,
                cipherSuites,
                supportedGroups,
                signatureAlgorithms,
                signatureAlgorithms,
                new byte[32], // Session ID
                null, null,
                keyShareEntries,
                null, // supported versions default
                hostname,
                Arrays.asList("http/1.1"),
                Arrays.asList(0x01) // psk_key_exchange_modes
        );

        transcript.addMessage(clientHello);
        sendRecord(TLSConstants.CONTENT_TYPE_HANDSHAKE, clientHello);
        log("[OK] ClientHello sent (" + clientHello.length + " bytes):");
        log(TLSUtils.bytesToHex(clientHello));
    }

    private void recvServerHello() throws IOException {
        Record record = recvRecord();
        if (record.contentType != TLSConstants.CONTENT_TYPE_HANDSHAKE) {
            throw new IOException("Expected Handshake, got " + record.contentType);
        }

        // Parse Handshake Header
        int type = record.data[0] & 0xFF;
        int len = ((record.data[1] & 0xFF) << 16) | ((record.data[2] & 0xFF) << 8) | (record.data[3] & 0xFF);
        
        if (type != TLSConstants.HANDSHAKE_TYPE_SERVER_HELLO) {
            throw new IOException("Expected ServerHello, got " + type);
        }

        byte[] serverHelloMsg = new byte[4 + len];
        System.arraycopy(record.data, 0, serverHelloMsg, 0, 4 + len);

        TLSServerHello.ServerHello sh = TLSServerHello.parseServerHello(serverHelloMsg);
        
        this.serverRandom = sh.serverRandom;
        this.cipherSuite = sh.cipherSuite;
        
        // Update Hash Algorithm based on Cipher Suite
        String oldAlg = this.hashAlgorithm;
        if (cipherSuite == 0x1302) { // TLS_AES_256_GCM_SHA384
            this.hashAlgorithm = "sha384";
        } else {
            this.hashAlgorithm = "sha256";
        }
        
        // Add to transcript (using new hash algorithm for subsequent calculations, but message bytes are same)
        transcript.setHashAlgorithm(this.hashAlgorithm);
        transcript.addMessage(serverHelloMsg);

        // Extract Server Public Key
        if (sh.keyShare != null && !sh.keyShare.isEmpty()) {
            TLSExtensions.KeyShareEntryParsed entry = sh.keyShare.get(0);
            this.serverPublicKey = entry.key;
            this.selectedGroup = TLSConstants.NAMED_GROUPS_REVERSE.get(entry.group);
        }

        log("[OK] ServerHello received");
        log(TLSUtils.bytesToHex(serverHelloMsg));
        log("  - Cipher Suite: 0x" + Integer.toHexString(cipherSuite));
        log("  - Selected Group: " + selectedGroup);
    }

    private byte[] computeSharedSecret() {
        if (serverPublicKey == null || selectedGroup == null) {
            throw new RuntimeException("Missing key exchange info");
        }
        
        TLSKeyExchange.KeyPairResult clientShare = clientKeyShares.get(selectedGroup);
        if (clientShare == null) {
            throw new RuntimeException("No client share for group " + selectedGroup);
        }

        this.sharedSecret = TLSKeyExchange.computeSharedSecret(selectedGroup, clientShare.privateKey, serverPublicKey);
        log("[OK] Shared Secret computed");
        return this.sharedSecret;
    }

    private void deriveHandshakeKeys() {
        byte[] transcriptHash = transcript.getHash();
        this.handshakeTranscriptHash = transcriptHash;

        clientHandshakeTrafficSecret = TLSHKDF.deriveHandshakeTrafficSecret(handshakeSecret, transcriptHash, true, hashAlgorithm);
        serverHandshakeTrafficSecret = TLSHKDF.deriveHandshakeTrafficSecret(handshakeSecret, transcriptHash, false, hashAlgorithm);

        int keyLen = (cipherSuite == 0x1301) ? 16 : 32; // AES_128 vs AES_256
        int ivLen = 12;

        TLSHKDF.TrafficKeyIv clientKeys = TLSHKDF.deriveTrafficKeyIv(clientHandshakeTrafficSecret, keyLen, ivLen, hashAlgorithm);
        clientHandshakeKey = clientKeys.key;
        clientHandshakeIv = clientKeys.iv;

        TLSHKDF.TrafficKeyIv serverKeys = TLSHKDF.deriveTrafficKeyIv(serverHandshakeTrafficSecret, keyLen, ivLen, hashAlgorithm);
        serverHandshakeKey = serverKeys.key;
        serverHandshakeIv = serverKeys.iv;

        log("[OK] Handshake Keys derived");
    }

    private static class HandshakeMessage {
        int type;
        byte[] body;
        byte[] raw;

        public HandshakeMessage(int type, byte[] body, byte[] raw) {
            this.type = type;
            this.body = body;
            this.raw = raw;
        }
    }

    private List<HandshakeMessage> recvEncryptedHandshakeMessages() throws Exception {
        List<HandshakeMessage> messages = new ArrayList<>();
        
        // Read one record
        Record record = recvRecord();
        
        if (record.contentType == TLSConstants.CONTENT_TYPE_CHANGE_CIPHER_SPEC) {
            // Ignore CCS
            return recvEncryptedHandshakeMessages();
        }
        
        if (record.contentType == TLSConstants.CONTENT_TYPE_ALERT) {
             throw new IOException("Received Alert");
        }

        if (record.contentType != TLSConstants.CONTENT_TYPE_APPLICATION_DATA) {
            throw new IOException("Expected Application Data (Encrypted Handshake), got " + record.contentType);
        }

        // Decrypt
        byte[] plaintext = decryptTlsCiphertext(record.header, record.data, serverHandshakeKey, serverHandshakeIv, serverHandshakeSeq++);
        
        // Remove padding and get inner content type
        int i = plaintext.length - 1;
        while (i >= 0 && plaintext[i] == 0) {
            i--;
        }
        if (i < 0) throw new IOException("Decryption failed: all zeros");
        
        int innerType = plaintext[i] & 0xFF;
        byte[] content = Arrays.copyOf(plaintext, i);

        if (innerType == TLSConstants.CONTENT_TYPE_HANDSHAKE) {
            // Parse Handshake Messages
            int offset = 0;
            while (offset + 4 <= content.length) {
                int type = content[offset] & 0xFF;
                int len = ((content[offset+1] & 0xFF) << 16) | ((content[offset+2] & 0xFF) << 8) | (content[offset+3] & 0xFF);
                
                byte[] msgRaw = new byte[4 + len];
                System.arraycopy(content, offset, msgRaw, 0, 4 + len);
                
                byte[] msgBody = new byte[len];
                System.arraycopy(content, offset + 4, msgBody, 0, len);
                
                messages.add(new HandshakeMessage(type, msgBody, msgRaw));
                offset += 4 + len;
            }
        } else {
            throw new IOException("Expected Handshake message in encrypted record, got " + innerType);
        }

        return messages;
    }

    private byte[] decryptTlsCiphertext(byte[] header, byte[] ciphertext, byte[] key, byte[] iv, long seq) throws Exception {
        byte[] nonce = buildNonce(iv, seq);
        
        // AAD is the record header
        // Length in header must match ciphertext length
        
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce); // 128 bit tag
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), spec);
        cipher.updateAAD(header);
        return cipher.doFinal(ciphertext);
    }

    private byte[] encryptTlsPlaintext(int innerType, byte[] plaintext, byte[] key, byte[] iv, long seq) throws Exception {
        byte[] nonce = buildNonce(iv, seq);
        
        // Inner Plaintext = content + type + padding
        byte[] innerPlaintext = new byte[plaintext.length + 1];
        System.arraycopy(plaintext, 0, innerPlaintext, 0, plaintext.length);
        innerPlaintext[plaintext.length] = (byte) innerType;
        
        // Header for AAD
        // Length = innerPlaintext length + tag length (16)
        int ciphertextLen = innerPlaintext.length + 16;
        byte[] header = new byte[] {
            (byte) TLSConstants.CONTENT_TYPE_APPLICATION_DATA,
            0x03, 0x03,
            (byte) ((ciphertextLen >> 8) & 0xFF),
            (byte) (ciphertextLen & 0xFF)
        };
        
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), spec);
        cipher.updateAAD(header);
        byte[] ciphertext = cipher.doFinal(innerPlaintext);
        
        return TLSUtils.concat(header, ciphertext); // Return full record (header + ciphertext)
    }

    private byte[] buildNonce(byte[] iv, long seq) {
        byte[] nonce = new byte[12];
        System.arraycopy(iv, 0, nonce, 0, 12);
        
        // XOR last 8 bytes with seq
        for (int i = 0; i < 8; i++) {
            nonce[4 + i] ^= (byte) ((seq >> ((7 - i) * 8)) & 0xFF);
        }
        return nonce;
    }

    private void parseCertificateMessage(byte[] body) {
        // Parse Certificate Message
        // context_len (1) + context + cert_list_len (3) + certs
        int offset = 0;
        int contextLen = body[offset] & 0xFF;
        offset += 1 + contextLen;
        
        int listLen = ((body[offset] & 0xFF) << 16) | ((body[offset+1] & 0xFF) << 8) | (body[offset+2] & 0xFF);
        offset += 3;
        
        int end = offset + listLen;
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            while (offset < end) {
                int certLen = ((body[offset] & 0xFF) << 16) | ((body[offset+1] & 0xFF) << 8) | (body[offset+2] & 0xFF);
                offset += 3;
                
                byte[] certData = new byte[certLen];
                System.arraycopy(body, offset, certData, 0, certLen);
                offset += certLen;
                
                X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certData));
                serverCertificateChain.add(cert);
                log("  - Subject: " + cert.getSubjectDN());
                
                // Extensions length (2 bytes)
                int extLen = ((body[offset] & 0xFF) << 8) | (body[offset+1] & 0xFF);
                offset += 2 + extLen;
            }
        } catch (Exception e) {
            log("[WARN] Failed to parse certificates: " + e.getMessage());
        }
    }

    private boolean verifyServerFinished(byte[] finishedData) {
        byte[] transcriptHash = transcript.getHash();
        byte[] finishedKey = TLSHKDF.deriveFinishedKey(serverHandshakeTrafficSecret, hashAlgorithm);
        
        try {
            String hmacAlg = "sha256".equalsIgnoreCase(hashAlgorithm) ? "HmacSHA256" : "HmacSHA384";
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance(hmacAlg);
            mac.init(new SecretKeySpec(finishedKey, hmacAlg));
            byte[] expectedMac = mac.doFinal(transcriptHash);
            
            return Arrays.equals(finishedData, expectedMac);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    private void sendFinished() throws Exception {
        byte[] transcriptHash = transcript.getHash();
        byte[] finishedKey = TLSHKDF.deriveFinishedKey(clientHandshakeTrafficSecret, hashAlgorithm);
        
        String hmacAlg = "sha256".equalsIgnoreCase(hashAlgorithm) ? "HmacSHA256" : "HmacSHA384";
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance(hmacAlg);
        mac.init(new SecretKeySpec(finishedKey, hmacAlg));
        byte[] finishedMac = mac.doFinal(transcriptHash);
        
        byte[] handshakeMsg = TLSUtils.concat(
            TLSUtils.toBytesUint8(TLSConstants.HANDSHAKE_TYPE_FINISHED),
            TLSUtils.toBytesUint24(finishedMac.length),
            finishedMac
        );
        
        // Encrypt and send
        byte[] record = encryptTlsPlaintext(TLSConstants.CONTENT_TYPE_HANDSHAKE, handshakeMsg, clientHandshakeKey, clientHandshakeIv, clientHandshakeSeq++);
        out.write(record); // Header is already in record
        out.flush();
        
        transcript.addMessage(handshakeMsg);
        log("[OK] Client Finished sent");
    }

    private void deriveApplicationKeys(byte[] transcriptHash) {
        TLSHKDF.MasterSecretResult msResult = TLSHKDF.deriveMasterSecret(handshakeSecret, transcriptHash, hashAlgorithm);
        this.masterSecret = msResult.masterSecret;
        
        clientApplicationTrafficSecret = TLSHKDF.deriveApplicationTrafficSecret(masterSecret, transcriptHash, true, hashAlgorithm);
        serverApplicationTrafficSecret = TLSHKDF.deriveApplicationTrafficSecret(masterSecret, transcriptHash, false, hashAlgorithm);
        
        int keyLen = (cipherSuite == 0x1301) ? 16 : 32;
        int ivLen = 12;
        
        TLSHKDF.TrafficKeyIv clientKeys = TLSHKDF.deriveTrafficKeyIv(clientApplicationTrafficSecret, keyLen, ivLen, hashAlgorithm);
        clientApplicationKey = clientKeys.key;
        clientApplicationIv = clientKeys.iv;
        
        TLSHKDF.TrafficKeyIv serverKeys = TLSHKDF.deriveTrafficKeyIv(serverApplicationTrafficSecret, keyLen, ivLen, hashAlgorithm);
        serverApplicationKey = serverKeys.key;
        serverApplicationIv = serverKeys.iv;
        
        log("[OK] Application Keys derived");
    }

    public void sendApplicationData(byte[] data) throws Exception {
        byte[] record = encryptTlsPlaintext(TLSConstants.CONTENT_TYPE_APPLICATION_DATA, data, clientApplicationKey, clientApplicationIv, clientApplicationSeq++);
        out.write(record);
        out.flush();
    }

    public byte[] recvApplicationData() throws Exception {
        while (true) {
            Record record = recvRecord();
            
            if (record.contentType == TLSConstants.CONTENT_TYPE_CHANGE_CIPHER_SPEC) continue;
            if (record.contentType == TLSConstants.CONTENT_TYPE_ALERT) {
                // Handle alert?
                return new byte[0];
            }
            if (record.contentType != TLSConstants.CONTENT_TYPE_APPLICATION_DATA) {
                throw new IOException("Expected Application Data, got " + record.contentType);
            }
            
            byte[] plaintext = decryptTlsCiphertext(record.header, record.data, serverApplicationKey, serverApplicationIv, serverApplicationSeq++);
            
            // Remove padding
            int i = plaintext.length - 1;
            while (i >= 0 && plaintext[i] == 0) {
                i--;
            }
            if (i < 0) throw new IOException("Decryption failed: all zeros");
            
            int innerType = plaintext[i] & 0xFF;
            byte[] content = Arrays.copyOf(plaintext, i);
            
            if (innerType == TLSConstants.CONTENT_TYPE_HANDSHAKE) {
                // NewSessionTicket etc.
                log("[INFO] Received post-handshake handshake message, ignoring");
                continue;
            }
            
            if (innerType == TLSConstants.CONTENT_TYPE_APPLICATION_DATA) {
                return content;
            }
            
            if (innerType == TLSConstants.CONTENT_TYPE_ALERT) {
                log("[INFO] Received encrypted alert");
                return new byte[0];
            }
        }
    }
    
    public void saveKeyLog(String filename) {
        try (FileWriter fw = new FileWriter(filename, true)) {
            // NSS Key Log Format
            // CLIENT_RANDOM <client_random> <master_secret>
            // CLIENT_HANDSHAKE_TRAFFIC_SECRET <client_random> <client_handshake_traffic_secret>
            // SERVER_HANDSHAKE_TRAFFIC_SECRET <client_random> <server_handshake_traffic_secret>
            // CLIENT_TRAFFIC_SECRET_0 <client_random> <client_application_traffic_secret>
            // SERVER_TRAFFIC_SECRET_0 <client_random> <server_application_traffic_secret>
            // EXPORTER_SECRET <client_random> <exporter_secret>
            
            String cr = TLSUtils.bytesToHex(clientRandom);
            
            if (clientHandshakeTrafficSecret != null)
                fw.write("CLIENT_HANDSHAKE_TRAFFIC_SECRET " + cr + " " + TLSUtils.bytesToHex(clientHandshakeTrafficSecret) + "\n");
            if (serverHandshakeTrafficSecret != null)
                fw.write("SERVER_HANDSHAKE_TRAFFIC_SECRET " + cr + " " + TLSUtils.bytesToHex(serverHandshakeTrafficSecret) + "\n");
            if (clientApplicationTrafficSecret != null)
                fw.write("CLIENT_TRAFFIC_SECRET_0 " + cr + " " + TLSUtils.bytesToHex(clientApplicationTrafficSecret) + "\n");
            if (serverApplicationTrafficSecret != null)
                fw.write("SERVER_TRAFFIC_SECRET_0 " + cr + " " + TLSUtils.bytesToHex(serverApplicationTrafficSecret) + "\n");
            if (masterSecret != null)
                fw.write("EXPORTER_SECRET " + cr + " " + TLSUtils.bytesToHex(masterSecret) + "\n");
                
        } catch (IOException e) {
            e.printStackTrace();
        }
    }
    
    public static void main(String[] args) {
        try {
            TLS13Client client = new TLS13Client("halfrost.com", 443, "Tls13Client_Java.log");
            client.handshake();
            
            String request = "GET /tls1-3_start/ HTTP/1.1\r\n" +
                             "Host: halfrost.com\r\n" +
                             "User-Agent: TLS13Client/1.0\r\n" +
                             "Connection: close\r\n\r\n";
            
            client.sendApplicationData(request.getBytes(StandardCharsets.UTF_8));
            System.out.println("Sent HTTP Request");
            
            byte[] response = client.recvApplicationData();
            System.out.println("Received Response: " + response.length + " bytes");
            System.out.println(new String(response, StandardCharsets.UTF_8));
            
            // Save keys for Wireshark
            client.saveKeyLog("sslkeylog.log");
            System.out.println("Session keys saved to sslkeylog.log");
            
            client.close();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
