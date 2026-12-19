//
//	License type: BSD 3-Clause License
//	License copy: https://github.com/Telecominfraproject/wlan-cloud-ucentralgw/blob/master/LICENSE
//
//	OpenID Connect login support.
//
//	Two entry points end in a normal, opaque OWSEC token:
//	  1. Browser redirect flow driven by OWSEC (authorization code + PKCE):
//	       GET /api/v1/oidc/login -> IdP -> GET /api/v1/oidc/callback -> UI ?oidc_code=...
//	       UI: POST /api/v1/oauth2?grant_type=oidc_code {"code": "..."}
//	  2. RFC 8693 token exchange for a backend (e.g. NextAuth) that already holds an id_token:
//	       POST /api/v1/oauth2?grant_type=urn:ietf:params:oauth:grant-type:token-exchange
//

#pragma once

#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>

#include "Poco/Crypto/RSAKey.h"
#include "Poco/JSON/Object.h"
#include "Poco/SharedPtr.h"

#include "RESTObjects/RESTAPI_SecurityObjects.h"
#include "framework/SubSystemServer.h"
#include "framework/ow_constants.h"

namespace OpenWifi {

	class OIDCService : public SubSystemServer {
	  public:
		static const std::string TOKEN_EXCHANGE_GRANT;
		static const std::string ID_TOKEN_TYPE;
		static const std::string LOGIN_CODE_GRANT;
		static const std::string OAUTH_TYPE;
		static const std::string STATE_COOKIE;

		static auto instance() {
			static auto instance_ = new OIDCService;
			return instance_;
		}

		int Start() override;
		void Stop() override;

		[[nodiscard]] inline bool Enabled() const { return Enabled_; }

		//	Redirect flow, step 1: returns the IdP authorize URL to redirect the browser to, and the
		//	value of the state cookie to set. OWSEC keeps no server-side state for this step: the
		//	nonce, PKCE verifier, returnTo and the UI's code challenge travel in an encrypted,
		//	HttpOnly cookie, which also ties the callback to the browser that started the login.
		//	UIChallenge is the S256 challenge of a verifier the UI keeps, see RedeemLoginCode.
		bool BuildAuthorizeRedirect(const std::string &ReturnTo, const std::string &UIChallenge,
									std::string &RedirectURL, std::string &StateCookie,
									RESTAPI::Errors::msg &Error);

		//	Redirect flow, step 2: handles the IdP callback. Always produces a URL to send the
		//	browser to: the UI with either ?oidc_code=... or ?oidc_error=...
		void HandleCallback(const std::string &Code, const std::string &State,
							const std::string &IdPError, const std::string &StateCookie,
							std::string &RedirectURL);

		//	Redirect flow, step 3: the UI redeems the one-time code for an OWSEC token. Verifier
		//	must match the UIChallenge given in step 1, so a code only works in the browser that
		//	started the login (no login CSRF).
		bool RedeemLoginCode(const std::string &Code, const std::string &Verifier,
							 SecurityObjects::UserInfoAndPolicy &UInfo,
							 RESTAPI::Errors::msg &Error);

		//	Set-Cookie header value for the state cookie; an empty value clears the cookie.
		[[nodiscard]] std::string StateCookieHeader(const std::string &Value) const;

		//	Token exchange (RFC 8693) for trusted backends such as a NextAuth server.
		bool ExchangeIdToken(const std::string &IdToken, const std::string &AccessToken,
							 const std::string &ClientSecret,
							 SecurityObjects::UserInfoAndPolicy &UInfo,
							 RESTAPI::Errors::msg &Error);

	  private:
		struct PendingLogin {
			std::string State;
			std::string Nonce;
			std::string Verifier;
			std::string ReturnTo;
			std::string UIChallenge;
			std::uint64_t Created = 0;
		};

		struct LoginCode {
			std::string UserId;
			std::string UIChallenge;
			std::uint64_t Created = 0;
		};

		bool Enabled_ = false;
		bool AllowInsecure_ = false;
		std::string Issuer_;
		std::string DiscoveryURI_;
		std::string ClientId_;
		std::string ClientSecret_;
		std::string RedirectURI_;
		std::string Scopes_;
		std::vector<std::string> AllowedUIs_;
		std::set<std::string> ExchangeAudiences_;
		std::string ExchangeSecret_;
		bool LinkByEmail_ = false;
		bool RoleSync_ = true;
		std::string DefaultRole_;
		std::vector<std::pair<SecurityObjects::USER_ROLE, std::set<std::string>>> RoleMap_;
		std::set<std::string> AllowedOrganizations_;
		std::string UserOwner_;
		std::string RolesClaim_{"groups"};
		std::string EmailClaim_{"email"};
		std::string NameClaim_{"name"};
		std::string OrganizationClaim_;

		//	discovery document
		std::uint64_t DiscoveryLoaded_ = 0;
		std::string AuthorizationEndpoint_;
		std::string TokenEndpoint_;
		std::string UserInfoEndpoint_;
		std::string JwksURI_;

		//	JWKS cache
		std::map<std::string, Poco::SharedPtr<Poco::Crypto::RSAKey>> Keys_;
		std::uint64_t KeysLoaded_ = 0;

		//	AES-256-GCM key for the state cookie.
		std::vector<unsigned char> StateKey_;

		//	One-time codes. Only created after a successful IdP login, so unauthenticated
		//	clients cannot fill this table.
		std::map<std::string, LoginCode> LoginCodes_;

		static constexpr std::uint64_t PendingLoginTTL = 10 * 60;
		static constexpr std::uint64_t LoginCodeTTL = 60;
		static constexpr std::uint64_t ClockSkew = 120;

		bool LoadDiscovery();
		bool LoadKeys(bool Force);
		Poco::SharedPtr<Poco::Crypto::RSAKey> FindKey(const std::string &Kid);

		bool ValidateIdToken(const std::string &IdToken, const std::set<std::string> &Audiences,
							 const std::string &Nonce, Poco::JSON::Object::Ptr &Claims);
		bool FetchUserInfo(const std::string &AccessToken, Poco::JSON::Object::Ptr &Claims);
		bool RedeemAuthorizationCode(const std::string &Code, const std::string &Verifier,
									 std::string &IdToken, std::string &AccessToken);
		bool ResolveUser(const Poco::JSON::Object::Ptr &Claims, SecurityObjects::UserInfo &User,
						 RESTAPI::Errors::msg &Error);
		SecurityObjects::USER_ROLE MapRole(const Poco::JSON::Object::Ptr &Claims, bool &Matched);
		bool IssueToken(SecurityObjects::UserInfo &User, SecurityObjects::UserInfoAndPolicy &UInfo,
						RESTAPI::Errors::msg &Error);

		std::string SealPendingLogin(const PendingLogin &P) const;
		bool OpenPendingLogin(const std::string &Cookie, PendingLogin &P) const;

		bool IsAllowedReturnTo(const std::string &URL) const;
		void ExpireEntries();
		std::string UIErrorRedirect(const std::string &ReturnTo, const std::string &Reason) const;

		bool HttpGet(const std::string &URL, const std::string &BearerToken, std::string &Response);
		bool HttpPostForm(const std::string &URL,
						  const std::vector<std::pair<std::string, std::string>> &Fields,
						  std::string &Response);

		OIDCService() noexcept : SubSystemServer("OIDCService", "OIDC-SVR", "oidc") {}
	};

	inline auto OIDCService() { return OIDCService::instance(); }

} // namespace OpenWifi
