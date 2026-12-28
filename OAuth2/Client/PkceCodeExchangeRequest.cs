using System;
using System.Collections.Specialized;

namespace OAuth2.Client
{
    /// <summary>
    /// Values for one authorization-code exchange that uses PKCE.
    /// </summary>
    public sealed class PkceCodeExchangeRequest
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="PkceCodeExchangeRequest"/> class.
        /// </summary>
        /// <param name="parameters">Callback request payload (parameters), including the authorization code.</param>
        /// <param name="codeVerifier">The <see cref="PkceCodePair.CodeVerifier"/> kept from the matching authorization request.</param>
        /// <exception cref="ArgumentException">Thrown when a value is missing or malformed.</exception>
        public PkceCodeExchangeRequest(NameValueCollection parameters, string codeVerifier)
        {
            PkceCodePair.ValidateCodeVerifier(codeVerifier, nameof(codeVerifier));

            Parameters = parameters ?? throw new ArgumentNullException(nameof(parameters));
            CodeVerifier = codeVerifier;
        }

        /// <summary>
        /// Callback request payload (parameters).
        /// </summary>
        public NameValueCollection Parameters { get; }

        /// <summary>
        /// Code verifier that matches the challenge sent with the authorization request.
        /// </summary>
        public string CodeVerifier { get; }
    }
}
