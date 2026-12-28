using System;
using OAuth2.Infrastructure;

namespace OAuth2.Client
{
    /// <summary>
    /// Values for one authorization request that uses PKCE with the S256 challenge method.
    /// </summary>
    public sealed class PkceAuthorizationRequest
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="PkceAuthorizationRequest"/> class.
        /// </summary>
        /// <param name="state">
        /// A caller-generated, unpredictable, single-use value that will be posted back by the provider.
        /// Bind it to the initiating user-agent session and validate the callback value before the code exchange.
        /// </param>
        /// <param name="codeChallenge">The <see cref="PkceCodePair.CodeChallenge"/> of this attempt, never its verifier.</param>
        /// <exception cref="ArgumentException">Thrown when a value is missing or malformed.</exception>
        public PkceAuthorizationRequest(string state, string codeChallenge)
        {
            if (state.IsEmpty())
                throw new ArgumentException("A state value is required.", nameof(state));

            PkceCodePair.ValidateCodeChallenge(codeChallenge, nameof(codeChallenge));

            State = state;
            CodeChallenge = codeChallenge;
        }

        /// <summary>
        /// State that the provider returns with the callback.
        /// </summary>
        public string State { get; }

        /// <summary>
        /// S256 code challenge.
        /// </summary>
        public string CodeChallenge { get; }
    }
}
