using System;
using FluentAssertions;
using NUnit.Framework;
using OAuth2.Client;

namespace OAuth2.Tests.Client
{
    [TestFixture]
    public class PkceCodePairTests
    {
        [TestCase("short")]
        [TestCase("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX+")]
        [TestCase("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk\n")]
        public void Constructor_InvalidVerifier_ThrowsWithoutExposingValue(string codeVerifier)
        {
            // Act & Assert
            FluentActions.Invoking(() => new PkceCodePair(codeVerifier))
                .Should().Throw<ArgumentException>().Which.Message.Should().NotContain(codeVerifier);
        }

        [Test]
        public void Constructor_PublishedVerifier_ReturnsPublishedChallenge()
        {
            // Arrange
            // https://www.rfc-editor.org/rfc/rfc7636.html#appendix-B
            const string codeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

            // Act
            var pair = new PkceCodePair(codeVerifier);

            // Assert
            pair.CodeVerifier.Should().Be(codeVerifier);
            pair.CodeChallenge.Should().Be("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        }

        [TestCase(42, false)]
        [TestCase(43, true)]
        [TestCase(128, true)]
        [TestCase(129, false)]
        public void Constructor_VerifierLength_EnforcesRange(int length, bool isValid)
        {
            // Arrange
            var codeVerifier = new string('a', length);

            // Act & Assert
            var assertion = FluentActions.Invoking(() => new PkceCodePair(codeVerifier)).Should();
            if (isValid)
                assertion.NotThrow();
            else
                assertion.Throw<ArgumentException>();
        }

        [Test]
        public void Create_CalledTwice_ReturnsDifferentValidPairs()
        {
            // Act
            var first = PkceCodePair.Create();
            var second = PkceCodePair.Create();

            // Assert
            first.CodeVerifier.Should().MatchRegex("^[A-Za-z0-9_-]{43}$");
            first.CodeChallenge.Should().MatchRegex("^[A-Za-z0-9_-]{43}$").And.NotBe(first.CodeVerifier);
            second.CodeVerifier.Should().NotBe(first.CodeVerifier);
        }
    }
}
