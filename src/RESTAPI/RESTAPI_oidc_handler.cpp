//
//	License type: BSD 3-Clause License
//	License copy: https://github.com/Telecominfraproject/wlan-cloud-ucentralgw/blob/master/LICENSE
//

#include "RESTAPI_oidc_handler.h"
#include "OIDCService.h"

#include "Poco/Net/NameValueCollection.h"

namespace OpenWifi {

	void RESTAPI_oidc_handler::Redirect(const std::string &URL, const std::string &SetCookie) {
		Response->setStatus(Poco::Net::HTTPResponse::HTTP_FOUND);
		SetCommonHeaders(true);
		if (!SetCookie.empty())
			Response->add("Set-Cookie", SetCookie);
		Response->setChunkedTransferEncoding(false);
		Response->setContentType("text/plain");
		Response->set("Location", URL);
		Response->set("Cache-Control", "no-store");
		Response->setContentLength(0);
		Response->send();
	}

	void RESTAPI_oidc_handler::DoGet() {
		auto Action = GetBinding("action", "");

		if (Action == "login") {
			std::string URL, StateCookie;
			RESTAPI::Errors::msg Error{RESTAPI::Errors::SUCCESS};
			if (!OIDCService()->BuildAuthorizeRedirect(GetParameter("returnTo", ""),
													   GetParameter("code_challenge", ""), URL,
													   StateCookie, Error)) {
				if (Error.err_num == RESTAPI::Errors::OIDC_INVALID_RETURN_URI.err_num ||
					Error.err_num == RESTAPI::Errors::OIDC_CHALLENGE_INVALID.err_num)
					return BadRequest(Error);
				return UnAuthorized(Error);
			}
			return Redirect(URL, OIDCService()->StateCookieHeader(StateCookie));
		}

		if (Action == "callback") {
			Poco::Net::NameValueCollection Cookies;
			Request->getCookies(Cookies);
			std::string URL;
			OIDCService()->HandleCallback(GetParameter("code", ""), GetParameter("state", ""),
										  GetParameter("error", ""),
										  Cookies.get(OIDCService::STATE_COOKIE, ""), URL);
			//	The state cookie is single use.
			return Redirect(URL, OIDCService()->StateCookieHeader(""));
		}

		return NotFound();
	}

} // namespace OpenWifi
