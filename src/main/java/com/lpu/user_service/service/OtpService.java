package com.lpu.user_service.service;

import com.lpu.user_service.dto.AuthDtos;
import com.lpu.user_service.entity.User;
import com.lpu.user_service.repository.UserRepository;
import com.lpu.user_service.security.JwtUtil;
import com.lpu.user_service.security.UserDetailsServiceImpl;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/** Login with mobile OTP. The OTP itself is generated, stored and checked by the separate OTP service. */
@Service
@Slf4j
@RequiredArgsConstructor
public class OtpService {

	private final UserRepository userRepository;
	private final OtpClient otpClient;
	private final JwtUtil jwtUtil;
	private final UserDetailsServiceImpl userDetailsService;

	public String generateAndSendOtp(String mobileNumber) {
		User user = userRepository.findByMobileNumber(mobileNumber)
				.orElseThrow(() -> new RuntimeException("Mobile number not registered in OmniCharge"));

		if (!user.isEnabled()) {
			throw new RuntimeException("Account is disabled");
		}

		otpClient.issue(mobileNumber, "LOGIN");
		log.info("Login OTP requested for mobile: {}", mobileNumber);
		return otpClient.portalMessage("Login OTP generated");
	}

	public AuthDtos.AuthResponse verifyOtp(String mobileNumber, String otp) {
		User user = userRepository.findByMobileNumber(mobileNumber)
				.orElseThrow(() -> new RuntimeException("Mobile number not found"));

		OtpClient.requireOk(otpClient.verify(mobileNumber, "LOGIN", otp));

		String token = jwtUtil.generateToken(userDetailsService.loadUserByUsername(user.getEmail()));
		log.info("User {} logged in via OTP", user.getEmail());

		return new AuthDtos.AuthResponse(token, user.getId(), user.getEmail(), user.getFullName(),
				user.getRole().name(), "Login via OTP successful");
	}
}
