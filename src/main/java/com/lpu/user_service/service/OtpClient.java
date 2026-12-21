package com.lpu.user_service.service;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import java.time.Duration;
import java.util.Map;

/** Talks to the separate OTP service: it stores the OTP and later checks what the user typed. */
@Component
public class OtpClient {

	@Value("${otp.service.url:http://otp-service:8086}")
	private String baseUrl;

	@Value("${otp.portal.url:http://localhost:5176}")
	private String portalUrl;

	private final RestTemplate http;

	public OtpClient(RestTemplateBuilder builder) {
		this.http = builder.setConnectTimeout(Duration.ofSeconds(3)).setReadTimeout(Duration.ofSeconds(5)).build();
	}

	/** Asks the OTP service to generate and store an OTP for this mobile number. */
	public void issue(String mobileNumber, String purpose) {
		try {
			http.postForObject(baseUrl + "/api/otp/issue", Map.of("mobileNumber", mobileNumber, "purpose", purpose),
					Map.class);
		} catch (RestClientException e) {
			throw new RuntimeException("OTP service is not available right now. Please try again in a moment.");
		}
	}

	/** Returns OK, INVALID, EXPIRED, NOT_FOUND or TOO_MANY_ATTEMPTS. */
	@SuppressWarnings("unchecked")
	public String verify(String mobileNumber, String purpose, String code) {
		try {
			Map<String, Object> res = http.postForObject(baseUrl + "/api/otp/verify",
					Map.of("mobileNumber", mobileNumber, "purpose", purpose, "code", code == null ? "" : code),
					Map.class);
			return res == null || res.get("reason") == null ? "NOT_FOUND" : String.valueOf(res.get("reason"));
		} catch (RestClientException e) {
			throw new RuntimeException("OTP service is not available right now. Please try again in a moment.");
		}
	}

	/** Throws a user-friendly error unless the result is OK. */
	public static void requireOk(String reason) {
		if ("OK".equals(reason)) {
			return;
		}
		throw new RuntimeException(explain(reason));
	}

	public static String explain(String reason) {
		return switch (reason) {
		case "EXPIRED" -> "OTP expired. Please request a new OTP.";
		case "INVALID" -> "Invalid OTP. Please check the code in the OTP portal and try again.";
		case "TOO_MANY_ATTEMPTS" -> "Too many wrong attempts. Please request a new OTP.";
		default -> "No active OTP found. Please request a new OTP.";
		};
	}

	/** The text shown on screen instead of the code itself. */
	public String portalMessage(String what) {
		return what + ". Open the OTP portal (" + portalUrl
				+ "), enter your mobile number, and copy the code. It is valid for 2 minutes.";
	}
}
