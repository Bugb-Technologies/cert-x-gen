// @id: d-java
// @name: d java
// @severity: high
public class Dj {
    public static void main(String[] args) throws Exception {
        var s = new java.net.Socket(System.getenv("CERT_X_GEN_TARGET_HOST"), Integer.parseInt(System.getenv("CERT_X_GEN_TARGET_PORT")));
        s.getOutputStream().write("GET /debug HTTP/1.0\r\n\r\n".getBytes());
        var b = new String(s.getInputStream().readAllBytes());
        System.out.println(b.contains("CXG-MARKER") ? "[{\"title\":\"debug page\",\"severity\":\"high\",\"description\":\"marker\"}]" : "[]");
    }
}
