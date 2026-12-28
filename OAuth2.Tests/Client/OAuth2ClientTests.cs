using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using FizzWare.NBuilder;
using FluentAssertions;
using NSubstitute;
using NUnit.Framework;
using OAuth2.Client;
using OAuth2.Configuration;
using OAuth2.Infrastructure;
using OAuth2.Models;
using OAuth2.Tests.TestHelpers;
using RestSharp;
using RestSharp.Authenticators.OAuth2;

namespace OAuth2.Tests.Client
{
    [TestFixture]
    public class OAuth2ClientTests
    {
        // https://www.rfc-editor.org/rfc/rfc7636.html#appendix-B
        private const string CodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        private const string CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        private OAuth2ClientDescendant _descendant = null!;
        private IRequestFactory _factory = null!;
        private MockHttpMessageHandler _handler = null!;
        private List<RestRequest> _capturedRequests = null!;

        [SetUp]
        public void SetUp()
        {
            _handler = new MockHttpMessageHandler();
            _capturedRequests = new List<RestRequest>();

            _factory = Substitute.For<IRequestFactory>();
            _factory.CreateClient(Arg.Any<string>()).Returns(callInfo =>
                new RestClient(new HttpClient(_handler), new RestClientOptions(callInfo.Arg<string>())));
            _factory.CreateRequest(Arg.Any<string>()).Returns(callInfo =>
            {
                var req = new RestRequest(callInfo.Arg<string>());
                _capturedRequests.Add(req);
                return req;
            });
            _factory.CreateRequest(Arg.Any<string>(), Arg.Any<Method>()).Returns(callInfo =>
            {
                var req = new RestRequest(callInfo.Arg<string>(), callInfo.Arg<Method>());
                _capturedRequests.Add(req);
                return req;
            });

            var configuration = Substitute.For<IClientConfiguration>();
            configuration.ClientId.Returns("client_id");
            configuration.ClientSecret.Returns("client_secret");
            configuration.RedirectUri.Returns("http://redirect-uri.net");
            configuration.Scope.Returns("scope");

            _descendant = new OAuth2ClientDescendant(_factory, configuration);
        }

        [Test]
        public Task GetUserInfo_StatusNotOk_ThrowsUnexpectedResponse()
        {
            // arrange
            _handler.EnqueueResponse(HttpStatusCode.InternalServerError, String.Empty);

            // act & assert
            return _descendant
                .Awaiting(x => x.GetUserInfoAsync(new NameValueCollection { { "code", "code" } }))
                .Should().ThrowAsync<UnexpectedResponseException>();
        }

        [Test]
        public Task GetUserInfo_EmptyResponse_ThrowsUnexpectedResponse()
        {
            // arrange
            _handler.EnqueueResponse(HttpStatusCode.OK, "");

            // act & assert
            return _descendant
                .Awaiting(x => x.GetUserInfoAsync(new NameValueCollection { { "code", "code" } }))
                .Should().ThrowAsync<UnexpectedResponseException>();
        }

        [Test]
        public async Task GetLoginLinkUri_Called_ReturnsCorrectUri()
        {
            // act
            var uri = await _descendant.GetLoginLinkUriAsync();

            // assert
            var parsedUri = new Uri(uri);
            parsedUri.Scheme.Should().Be("https");
            parsedUri.Host.Should().Be("accesscodeserviceendpoint");
            parsedUri.AbsolutePath.Should().Be("/AccessCodeServiceEndpoint");

            var queryParams = System.Web.HttpUtility.ParseQueryString(parsedUri.Query);
            queryParams["response_type"].Should().Be("code");
            queryParams["client_id"].Should().Be("client_id");
            queryParams["redirect_uri"].Should().Be("http://redirect-uri.net");
            queryParams["scope"].Should().Be("scope");
            queryParams["state"].Should().BeNull();

            _factory.Received(1).CreateClient("https://AccessCodeServiceEndpoint");
            _factory.Received(1).CreateRequest("/AccessCodeServiceEndpoint", Method.Get);
        }

        [Test]
        public async Task GetUserInfo_ErrorParameter_ThrowsUnexpectedResponse()
        {
            // arrange
            var parameters = new NameValueCollection { { "error", "access_denied" } };

            // act & assert
            var ex = await _descendant
                .Awaiting(x => x.GetUserInfoAsync(parameters))
                .Should().ThrowAsync<UnexpectedResponseException>();
            ex.And.FieldName.Should().Be("error");
            ex.And.ErrorCode.Should().Be("access_denied");
            ex.And.ErrorDescription.Should().BeNull();
            ex.And.Message.Should().Contain("access_denied");
        }

        [Test]
        public async Task GetUserInfo_ErrorWithDescription_ThrowsWithDetails()
        {
            // arrange
            var parameters = new NameValueCollection
            {
                { "error", "access_denied" },
                { "error_description", "The user denied the request." }
            };

            // act & assert
            var ex = await _descendant
                .Awaiting(x => x.GetUserInfoAsync(parameters))
                .Should().ThrowAsync<UnexpectedResponseException>();
            ex.And.ErrorCode.Should().Be("access_denied");
            ex.And.ErrorDescription.Should().Be("The user denied the request.");
            ex.And.Message.Should().Contain("access_denied");
            ex.And.Message.Should().Contain("The user denied the request.");
        }

        [Test]
        [TestCase("")]
        [TestCase(null)]
        public Task GetUserInfo_EmptyErrorParameter_DoesNotThrow(string error)
        {
            // arrange
            _handler.EnqueueResponse("access_token=token");
            _handler.EnqueueResponse("content");

            // act & assert
            return _descendant
                .Awaiting(x => x.GetUserInfoAsync(new NameValueCollection
                {
                    { "error", error },
                    { "code", "code" }
                }))
                .Should().NotThrowAsync();
        }

        [Test]
        public async Task GetUserInfo_Called_IssuesCorrectAccessTokenRequest()
        {
            // arrange
            _handler.EnqueueResponse("access_token=token");
            _handler.EnqueueResponse("content");

            // act
            await _descendant.GetUserInfoAsync(new NameValueCollection { { "code", "code" } });

            // assert
            _factory.Received().CreateClient("https://AccessTokenServiceEndpoint");
            _factory.Received().CreateRequest("/AccessTokenServiceEndpoint", Method.Post);

            var accessTokenRequest = _capturedRequests.First(r => r.Method == Method.Post);
            var parameters = accessTokenRequest.Parameters;
            parameters.FirstOrDefault(p => String.Equals(p.Name, "code", StringComparison.Ordinal))?.Value.Should().Be("code");
            parameters.FirstOrDefault(p => String.Equals(p.Name, "client_id", StringComparison.Ordinal))?.Value.Should().Be("client_id");
            parameters.FirstOrDefault(p => String.Equals(p.Name, "client_secret", StringComparison.Ordinal))?.Value.Should().Be("client_secret");
            parameters.FirstOrDefault(p => String.Equals(p.Name, "redirect_uri", StringComparison.Ordinal))?.Value.Should().Be("http://redirect-uri.net");
            parameters.FirstOrDefault(p => String.Equals(p.Name, "grant_type", StringComparison.Ordinal))?.Value.Should().Be("authorization_code");
        }

        [Test]
        [TestCase("access_token=token")]
        [TestCase(/* lang=json */ "{\"access_token\": \"token\"}")]
        public async Task GetUserInfo_Called_IssuesCorrectUserInfoRequest(string response)
        {
            // Arrange
            _handler.EnqueueResponse(response);
            _handler.EnqueueResponse("content");

            // Act
            await _descendant.GetUserInfoAsync(new NameValueCollection { { "code", "code" } });

            // Assert
            _factory.Received().CreateClient("https://UserInfoServiceEndpoint");
            _factory.Received().CreateRequest("/UserInfoServiceEndpoint", Method.Get);

            var userInfoRequest = _capturedRequests.Last();
            userInfoRequest.Authenticator.Should().BeOfType<OAuth2AuthorizationRequestHeaderAuthenticator>();
            _handler.SentRequests.Last().Headers.Authorization!.Scheme.Should().Be("OAuth");
            _handler.SentRequests.Last().Headers.Authorization!.Parameter.Should().Be("token");
        }

        [Test]
        public async Task GetCurrentToken_AfterPkceExchange_OmitsCodeVerifier()
        {
            // Arrange
            _handler.EnqueueResponse(/* lang=json */ """{"access_token":"token","refresh_token":"refresh-token"}""");
            _handler.EnqueueResponse(/* lang=json */ """{"access_token":"new-token"}""");
            await _descendant.GetTokenWithPkceAsync(new PkceCodeExchangeRequest(new NameValueCollection { { "code", "code" } }, CodeVerifier));

            // Act
            await _descendant.GetCurrentTokenAsync(forceUpdate: true);

            // Assert
            var form = System.Web.HttpUtility.ParseQueryString(_handler.SentBodies.Last()!);
            form.AllKeys.Should().BeEquivalentTo(new[] { "refresh_token", "client_id", "client_secret", "grant_type" });
        }

        [Test]
        public async Task GetCurrentToken_NewRefreshToken_UpdatesRefreshToken()
        {
            // arrange
            var newRefreshToken = "new-refresh-token";
            _handler.EnqueueResponse($@"{{""access_token"": ""abc123"", ""refresh_token"": ""{newRefreshToken}""}}");

            // act
            await _descendant.GetCurrentTokenAsync("old-refresh-token");

            // assert
            Assert.That(_descendant.RefreshToken, Is.EqualTo(newRefreshToken));
        }

        [Test]
        public async Task GetCurrentToken_NoRefreshTokenInResponse_KeepsExistingRefreshToken()
        {
            // arrange
            var currentRefreshToken = "refresh-token";
            var initialTokenResponse = $@"{{""access_token"": ""abc123"", ""refresh_token"": ""{currentRefreshToken}""}}";
            var refreshTokenResponse = @"{""access_token"": ""abc123""}";

            // simulate getting the initial token (to populate refresh token)
            _handler.EnqueueResponse(initialTokenResponse);
            await _descendant.GetTokenAsync(new NameValueCollection { { "code", "auth-code" } });
            Assert.That(_descendant.RefreshToken, Is.EqualTo(currentRefreshToken));

            // setup response for refresh token request
            _handler.EnqueueResponse(refreshTokenResponse);

            // act
            await _descendant.GetCurrentTokenAsync(currentRefreshToken);

            // assert
            Assert.That(_descendant.RefreshToken, Is.EqualTo(currentRefreshToken));
        }

        [TestCase("")]
        [TestCase("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk=")]
        [TestCase("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw/cM")]
        public void GetLoginLinkUriWithPkce_InvalidChallenge_Throws(string codeChallenge)
        {
            // Act & Assert
            FluentActions.Invoking(() => new PkceAuthorizationRequest("state", codeChallenge)).Should().Throw<ArgumentException>();
        }

        [Test]
        public void GetLoginLinkUriWithPkce_MissingState_Throws()
        {
            // Act & Assert
            FluentActions.Invoking(() => new PkceAuthorizationRequest("", CodeChallenge)).Should().Throw<ArgumentException>();
        }

        [Test]
        public async Task GetLoginLinkUriWithPkce_ValidRequest_AddsOnlyS256Challenge()
        {
            // Arrange
            var request = new PkceAuthorizationRequest("state+&=", CodeChallenge);

            // Act
            var uri = await _descendant.GetLoginLinkUriWithPkceAsync(request);

            // Assert
            var query = System.Web.HttpUtility.ParseQueryString(new Uri(uri).Query);
            query.AllKeys.Should().BeEquivalentTo(new[]
            {
                "response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method"
            });
            query["state"].Should().Be("state+&=");
            query["code_challenge"].Should().Be(CodeChallenge);
            query["code_challenge_method"].Should().Be("S256");
        }

        [Test]
        public async Task GetToken_WithoutPkce_OmitsCodeVerifier()
        {
            // Arrange
            _handler.EnqueueResponse("access_token=token");

            // Act
            await _descendant.GetTokenAsync(new NameValueCollection { { "code", "code" } });

            // Assert
            var form = System.Web.HttpUtility.ParseQueryString(_handler.SentBodies.Single()!);
            form.AllKeys.Should().BeEquivalentTo(new[] { "code", "client_id", "client_secret", "redirect_uri", "grant_type" });
        }

        [Test]
        public async Task GetTokenWithPkce_ErrorParameter_ThrowsBeforeRequest()
        {
            // Arrange
            var request = new PkceCodeExchangeRequest(new NameValueCollection { { "error", "access_denied" } }, CodeVerifier);

            // Act & Assert
            var exception = await _descendant.Awaiting(x => x.GetTokenWithPkceAsync(request)).Should().ThrowAsync<UnexpectedResponseException>();
            exception.Which.ErrorCode.Should().Be("access_denied");
            _handler.SentRequests.Should().BeEmpty();
        }

        [TestCase(null)]
        [TestCase("short")]
        public void GetTokenWithPkce_InvalidVerifier_Throws(string? codeVerifier)
        {
            // Act & Assert
            FluentActions.Invoking(() => new PkceCodeExchangeRequest(new NameValueCollection(), codeVerifier!)).Should().Throw<ArgumentException>();
        }

        [Test]
        public async Task GetTokenWithPkce_ValidRequest_SendsVerifierInBody()
        {
            // Arrange
            _handler.EnqueueResponse("access_token=token");
            var request = new PkceCodeExchangeRequest(new NameValueCollection { { "code", "code" }, { "state", "state" } }, CodeVerifier);

            // Act
            var token = await _descendant.GetTokenWithPkceAsync(request);

            // Assert
            token.Should().Be("token");
            _descendant.State.Should().Be("state");
            _handler.SentRequests.Single().RequestUri!.Query.Should().BeEmpty();
            var form = System.Web.HttpUtility.ParseQueryString(_handler.SentBodies.Single()!);
            form.AllKeys.Should().BeEquivalentTo(new[] { "code", "client_id", "client_secret", "redirect_uri", "grant_type", "code_verifier" });
            form["grant_type"].Should().Be("authorization_code");
            form["code_verifier"].Should().Be(CodeVerifier);
        }

        [Test]
        public async Task GetUserInfoWithPkce_ValidRequest_SendsVerifierOnlyInTokenRequest()
        {
            // Arrange
            _handler.EnqueueResponse("access_token=token");
            _handler.EnqueueResponse("content");
            var request = new PkceCodeExchangeRequest(new NameValueCollection { { "code", "code" } }, CodeVerifier);

            // Act
            var info = await _descendant.GetUserInfoWithPkceAsync(request);

            // Assert
            info.Id.Should().Be("content");
            info.ProviderName.Should().Be("OAuth2ClientTest");
            _handler.SentRequests.Should().HaveCount(2);
            _handler.SentBodies[0].Should().Contain("code_verifier=" + CodeVerifier);
            _handler.SentRequests[1].RequestUri!.AbsoluteUri.Should().NotContain(CodeVerifier);
            (_handler.SentBodies[1] ?? String.Empty).Should().NotContain(CodeVerifier);
        }

        class OAuth2ClientDescendant : OAuth2Client
        {
            public OAuth2ClientDescendant(IRequestFactory factory, IClientConfiguration configuration)
                : base(factory, configuration)
            {
            }

            protected override Endpoint AccessCodeServiceEndpoint
            {
                get
                {
                    return new Endpoint
                    {
                        BaseUri = "https://AccessCodeServiceEndpoint",
                        Resource = "/AccessCodeServiceEndpoint"
                    };
                }
            }

            protected override Endpoint AccessTokenServiceEndpoint
            {
                get
                {
                    return new Endpoint
                    {
                        BaseUri = "https://AccessTokenServiceEndpoint",
                        Resource = "/AccessTokenServiceEndpoint"
                    };
                }
            }

            protected override Endpoint UserInfoServiceEndpoint
            {
                get
                {
                    return new Endpoint
                    {
                        BaseUri = "https://UserInfoServiceEndpoint",
                        Resource = "/UserInfoServiceEndpoint"
                    };
                }
            }

            public override string Name
            {
                get { return "OAuth2ClientTest"; }
            }

            protected override UserInfo ParseUserInfo(string content)
            {
                return Builder<UserInfo>.CreateNew()
                    .With(x => x.Id = content)
                    .Build();
            }
        }
    }
}
