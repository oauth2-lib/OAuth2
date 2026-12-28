using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace OAuth2.Client
{
    /// <summary>
    /// A PKCE code verifier and its S256 code challenge for one authorization attempt.
    /// </summary>
    /// <remarks>
    /// Send <see cref="CodeChallenge"/> with the authorization request. Keep <see cref="CodeVerifier"/> secret,
    /// bind it to the initiating user-agent session, and use it once in the matching code exchange.
    /// </remarks>
    /// <seealso href="https://www.rfc-editor.org/rfc/rfc7636.html">RFC 7636: Proof Key for Code Exchange</seealso>
    public sealed class PkceCodePair
    {
        private const int VerifierByteCount = 32;

        /// <summary>
        /// Initializes a new instance of the <see cref="PkceCodePair"/> class from an existing code verifier.
        /// Use <see cref="Create"/> to generate a new verifier.
        /// </summary>
        /// <param name="codeVerifier">A high-entropy value of 43 to 128 unreserved URI characters.</param>
        /// <exception cref="ArgumentException">Thrown when <paramref name="codeVerifier"/> is malformed.</exception>
        public PkceCodePair(string codeVerifier)
        {
            ValidateCodeVerifier(codeVerifier, nameof(codeVerifier));

            CodeVerifier = codeVerifier;
            using (var sha256 = SHA256.Create())
            {
                CodeChallenge = ToBase64Url(sha256.ComputeHash(Encoding.ASCII.GetBytes(codeVerifier)));
            }
        }

        /// <summary>
        /// Secret value that proves the code exchange belongs to the authorization request.
        /// </summary>
        public string CodeVerifier { get; }

        /// <summary>
        /// S256 challenge derived from <see cref="CodeVerifier"/>. Safe to send in the authorization URI.
        /// </summary>
        public string CodeChallenge { get; }

        /// <summary>
        /// Generates a code pair from 32 cryptographically random bytes.
        /// </summary>
        public static PkceCodePair Create()
        {
            var bytes = new byte[VerifierByteCount];
            using (var random = RandomNumberGenerator.Create())
            {
                random.GetBytes(bytes);
            }

            return new PkceCodePair(ToBase64Url(bytes));
        }

        internal static void ValidateCodeChallenge(string codeChallenge, string paramName)
        {
            if (codeChallenge == null)
                throw new ArgumentNullException(paramName);

            // An S256 challenge is always a 32-byte hash, which is 43 base64url characters without padding.
            if (!Regex.IsMatch(codeChallenge, @"\A[A-Za-z0-9_-]{43}\z"))
                throw new ArgumentException("The S256 code challenge must be 43 base64url characters without padding.", paramName);
        }

        internal static void ValidateCodeVerifier(string codeVerifier, string paramName)
        {
            if (codeVerifier == null)
                throw new ArgumentNullException(paramName);

            // The message must not include the verifier because it is a secret.
            if (!Regex.IsMatch(codeVerifier, @"\A[A-Za-z0-9._~-]{43,128}\z"))
                throw new ArgumentException("The code verifier must be 43 to 128 unreserved URI characters.", paramName);
        }

        private static string ToBase64Url(byte[] bytes)
        {
            return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }
    }
}
