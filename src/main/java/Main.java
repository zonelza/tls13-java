import tls13.TLS13Client;
import java.nio.charset.StandardCharsets;

public class Main {
    public static void main(String[] args) {
        try {
            System.out.println("Starting TLS 1.3 Client (Java)...");
            TLS13Client client = new TLS13Client("halfrost.com", 443, "Tls13Client_Java.log");
            client.handshake();
            
            String request = "GET /tls1-3_start/ HTTP/1.1\r\n" +
                             "Host: halfrost.com\r\n" +
                             "User-Agent: TLS13Client/1.0\r\n" +
                             "Connection: close\r\n\r\n";
            
            System.out.println("Sending HTTP Request...");
            client.sendApplicationData(request.getBytes(StandardCharsets.UTF_8));
            
            System.out.println("Receiving Response...");
            byte[] response = client.recvApplicationData();
            System.out.println("Received " + response.length + " bytes");
            
            String responseText = new String(response, StandardCharsets.UTF_8);
            System.out.println("Response Body (first 1000 chars):");
            System.out.println(responseText.length() > 1000 ? responseText.substring(0, 1000) + "..." : responseText);
            
            client.close();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
