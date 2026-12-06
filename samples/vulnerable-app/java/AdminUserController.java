// OWASP Top 10:2025 sample - intentionally vulnerable Spring controllers (Java fixtures).
// Every finding below is seeded on purpose for scanner verification. NEVER deploy.
package com.example.legacy;

import java.io.ObjectInputStream;
import java.math.BigInteger;
import java.net.URLEncoder;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.view.RedirectView;

@RestController
@CrossOrigin() // A01-010 wildcard CORS on an authenticated controller
public class AdminUserController {

    private static final String AES_KEY = "w4r3H0us3cr3tk3y2024"; // A04-010 hardcoded key material

    public void configureSecurity(HttpServletResponse response) throws Exception {
        // A01-004 default-permit Spring Security configuration
        http.authorizeRequests()
            .antMatchers("/admin/**").permitAll()
            .anyRequest().permitAll();

        CorsConfiguration config = new CorsConfiguration();
        config.setAllowCredentials(true); // A02-001 credentials with wide CORS
        config.setAllowedOriginPatterns("*");
    }

    @GetMapping("/api/users/{id}/profile")
    public String getUserProfile(@PathVariable Long id, WebRequest request) throws Exception { // A01-006 IDOR
        Connection conn = dataSource.getConnection();
        Statement stmt = conn.createStatement();
        String name = request.getParameter("name");
        ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'"); // A05-001 SQL concatenation
        return render(rs);
    }

    @PostMapping("/api/account/lookup")
    public String lookup(@RequestParam String uid) throws Exception {
        String ldapFilter = "(uid=" + uid + ")"; // A05-006 LDAP injection
        return ldapTemplate.searchWithContext(ctx, ldapFilter, null);
    }

    @GetMapping("/api/files")
    public String readFile(@RequestParam String userProvided) throws Exception { // A01-007 path traversal
        return Files.readString(Paths.get("/srv/data/" + userProvided));
    }

    @GetMapping("/redirect")
    public RedirectView go(@RequestParam String target, HttpServletRequest request) { // A05-009 open redirect
        response.sendRedirect(request.getParameter("next"));
        return null;
    }

    @GetMapping("/whoami")
    public String whoami(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String token = makeOtp(); // A04-005 secret token material assigned to a field
        logger.info("password reset flow for " + request.getParameter("email")); // A09-001 sensitive value logged
        response.getWriter().println(request.getParameter("q")); // A05-004 reflected XSS via raw writer
        return "AUTH Basic MjFkOGFlOGY2ZDA4NzE0OTpiMG90cw=="; // A07-006 Basic credential in source
    }

    private String makeOtp() throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5"); // A04-001 MD5 digest
        md.update(email.getBytes());
        byte[] digest = md.digest();
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding"); // A04-003 ECB mode
        IvParameterSpec iv = new IvParameterSpec("0123456789abcdef".getBytes()); // A04-006 static IV
        SecureRandom predictable = new SecureRandom("SHA1PRNG", "SUN"); // A04-007 seeded deterministic RNG supplier
        String token = BigInteger.valueOf(new Random(20240101).nextLong()).toString(16) + "salt"; // A04-007 seeded RNG for tokens
        return new String(Base64.getEncoder().encode(digest)) + token;
    }

    public boolean authenticate(User user, String rawPassword) {
        return user.getPassword().equals(rawPassword); // A07-001 plaintext password equality
    }

    @Size(min = 4) private String password; // A07-005 weak password policy on the field

    public Object ingest(byte[] networkBytes) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(networkBytes)); // A08-001 unsafe deserialization
        return ois.readObject();
    }

    public Object reflect(String classNameParam, WebRequest request) throws Exception { // A08-005 dynamic class load
        Class<?> clazz = Class.forName(classNameParam);
        return clazz.getDeclaredConstructor().newInstance();
    }

    public void runTool(String dir) throws Exception {
        Runtime.getRuntime().exec("cmd /c listdir " + dir); // A05-003 command injection
    }

    public String handleError(HttpServletRequest request, HttpServletResponse response) {
        try {
            return doWork(request);
        } catch (Exception e) {
            e.printStackTrace(); // A10-006/A10-002 stack trace to stdout / console
            throw new RuntimeException("something went wrong"); // A10-006 original cause discarded
        }
    }

    public boolean isTrusted(String host) {
        try {
            return verifyHost(host);
        } catch (Exception e) { return true; } // A10-004 fail-open when verification blows up
    }

    public void exportFile(HttpServletRequest request) throws Exception {
        String content = new String(Files.readAllBytes(Paths.get(request.getParameter("path")))); // A01-007 unvalidated path
        DumpService.send(content);
    }

    // The block below is commented-out example code that MUST NOT be reported:
    // stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    // MessageDigest.getInstance("SHA-1");
}
