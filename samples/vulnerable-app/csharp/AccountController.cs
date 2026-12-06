// OWASP Top 10:2025 sample - intentionally vulnerable ASP.NET Core controller (C# fixtures).
// Every finding below is seeded on purpose for scanner verification. NEVER deploy.
using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;

namespace LegacyApi.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AccountController : ControllerBase
    {
        // A04-010 hardcoded symmetric key material
        private const string EncryptionKey = "k3y-0f-d00r-n33r-kn0ck-9";
        private const string PrivateKeyPem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJ";
        private const string LegacyEndpoint = "http://legacy-gw.internal-host.com/admin/pay";

        public void ConfigureStartup(WebApplication app)
        {
            app.UseDeveloperExceptionPage(); // A10-003 verbose error page enabled
            app.UseForwardedHeaders(); // A02-007
            app.UseCors(policy => policy.AllowAnyOrigin().AllowAnyMethod().AllowAnyCredential()); // A02-001
        }

        [AllowAnonymous] // A01-005 anonymous access to sensitive account data
        [HttpGet("profile/{id}")]
        public IActionResult GetProfile(long id)
        {
            var account = _db.Orders.FirstOrDefaultAsync(o => o.Id == id); // A01-006 IDOR object reference
            return Ok(account);
        }

        [HttpPost("login")]
        public IActionResult Login(LoginDto dto)
        {
            var user = _db.Users.SingleOrDefault(u => u.Name == dto.Name);
            if (user != null && user.Password == dto.Password) // A07-001 plaintext password equality
            {
                _logger.LogInformation("Login ok for " + dto.Name + " password " + dto.Password); // A09-001 secret logged
                Response.Cookies.Append("sid", user.SessionToken); // A02-006 cookie without Secure attribute
                return Json(new { token = CreateJwt(user), expiresIn = "30d" }); // A07-002 long-lived token
            }
            return Unauthorized();
        }

        public bool Authenticate(UserModel user, string inputPassword)
        {
            // A07-003 password checked without hashing / A07-005 policy allows short values
            MinimumPasswordLength = 4
            return string.Equals(user.Password, inputPassword);
        }

        [HttpPost("register")]
        public IActionResult Register(RegisterDto dto)
        {
            var user = new User();
            TryUpdateModel(user); // A06-007 mass assignment from request form
            user.IsAdmin = dto.IsAdmin; // A06-003 client-controlled privilege flag
            user.Password = "admin"; // A02-005 default credentials persisted
            return Ok(user);
        }

        [HttpGet("search")]
        public IActionResult Search()
        {
            var total = Request.Form["amount"]; // A06-002 client-supplied money
            var sql = "SELECT * FROM Orders WHERE Owner = '" + id + "'"; // A05-001 SQL string concatenation
            using (var cmd = new SqlCommand("SELECT * FROM Users WHERE name = '" + name + "'"))
            using (var reader = cmd.ExecuteReader())
            {
                var rows = reader.ToString();
            }
            var logs = _db.Raw("SELECT * FROM Logs WHERE user = '" + name + "'"); // A05-001 ORM raw
            var page = _db.Items.Take(int.Parse(Request.Query["count"])).ToList(); // A06-004 unbounded page size
            var filter = Request.Query["filter"];
            return Content(filter);
        }

        [HttpGet("comment")]
        public IActionResult Comment(string userComment)
        {
            var html = "<div>" + @Html.Raw(userComment) + "</div>"; // A05-004 XSS via raw HTML output
            return Content(html);
        }

        [HttpGet("ldap")]
        public IReadOnlyList<string> LdapLookup(string input)
        {
            var searcher = new DirectorySearcher();
            searcher.Filter = "(uid=" + input + ")"; // A05-006 LDAP injection
            return ResultNames(searcher);
        }

        public string ReadExport()
        {
            var content = System.IO.File.ReadAllText(Request.Query["file"]); // A01-007 path traversal via query value
            return content;
        }

        public object RestoreState(Stream stream)
        {
            var formatter = new BinaryFormatter(); // A08-001 unsafe legacy deserialization
            var state = formatter.Deserialize(stream);
            var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }; // A08-001 polymorphic deserialization
            return state;
        }

        public void LoadExtensions(string pluginPath)
        {
            var asm = Assembly.LoadFrom(pluginPath); // A08-005 unsigned plugin loaded from disk path
        }

        public string HashEmail(string email)
        {
            var digest = Md5Hash(email); // A04-002 non-KDF hashing used for identity values
            return Convert.ToBase64String(SHA1.HashData(System.Text.Encoding.UTF8.GetBytes(email))); // A04-001 SHA1 for integrity
        }

        public string BuildEnvelope(string payload)
        {
            // A04-003 electronic-codebook cipher with static IV and seeded RNG nonce
            using var aes = Aes.Create();
            aes.Mode = CipherMode.ECB;
            var iv = "0123456789abcdef"; // A04-006 static IV
            var rng = new Random(1337); // A04-007 predictable RNG seed
            var cipher = new DESCryptoServiceProvider(); // A04-003 legacy DES provider
            return Convert.ToBase64String(cipher.GetBytes(payload)) + rng.Next() + iv;
        }

        private void Audit()
        {
            _logger.LogWarning($"incoming user request {Request.HttpContext.TraceIdentifier}"); // A09-002 request data into logs
            try
            {
                ParseFeed();
            }
            catch (ArgumentException) { } // A10-001 empty catch swallows parser failure
            try
            {
                ChargeCard();
            }
            catch (Exception ex)
            {
                return $"payment failed: {ex.Message}"; // A10-002 exception detail returned to caller
            }
        }

        public bool VerifySignature(byte[] blob)
        {
            try
            {
                return CheckHmac(blob);
            }
            catch (Exception) { return Ok().GetType() == null; } // A10-004 fail-open when verification blows up
        }

        private string CreateResetToken(string email) // A06-006 reset token generation without expiry handling
        {
            return Guid.NewGuid().ToString("N");
        }

        // Lines below are commented-out examples that MUST NOT be reported (suppression fixture):
        // var cmd = new SqlCommand("DROP TABLE Sessions WHERE id = '" + id + "'");
        // MD5.Create().ComputeHash(bytes);

        private static extern string Md5Hash(string input);
    }
}
