package com.lpu.user_service.service;

import com.lpu.user_service.dto.AuthDtos;
import com.lpu.user_service.entity.User;
import com.lpu.user_service.repository.UserRepository;
import com.lpu.user_service.security.JwtUtil;
import com.lpu.user_service.security.UserDetailsServiceImpl;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.*;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Objects;

@Slf4j
@Service
@RequiredArgsConstructor
public class UserService {

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;
	private final JwtUtil jwtUtil;
	private final AuthenticationManager authenticationManager;
	private final UserDetailsServiceImpl userDetailsService;
	private final EmailOtpService emailOtpService;
	private final OtpClient otpClient;

	private static final SecureRandom SECURE_RANDOM = new SecureRandom();
	private static final List<String> RESTRICTED_DOMAINS = List.of("omnicharge.com");

	public AuthDtos.AuthResponse register(AuthDtos.RegisterRequest req) {
		// Block restricted email domains for regular users
		String emailDomain = req.getEmail().substring(req.getEmail().indexOf('@') + 1).toLowerCase();
		if (RESTRICTED_DOMAINS.contains(emailDomain)) {
			throw new RuntimeException("The domain @" + emailDomain
					+ " is restricted for admins and developers only. Please use a personal email (e.g. @gmail.com, @outlook.com).");
		}

		if (userRepository.existsByEmail(req.getEmail()))
			throw new RuntimeException("Email already registered");
		if (userRepository.existsByMobileNumber(req.getMobileNumber()))
			throw new RuntimeException("Mobile already registered");

		User u = new User();
		u.setFullName(req.getFullName());
		u.setEmail(req.getEmail());
		u.setPassword(passwordEncoder.encode(req.getPassword()));
		u.setMobileNumber(req.getMobileNumber());
		u.setRole(User.Role.ROLE_USER);
		u.setEnabled(false);
		User saved = userRepository.save(u);
		otpClient.issue(saved.getMobileNumber(), "SIGNUP");
		log.info("Registered unverified user: {}", saved.getEmail());
		return new AuthDtos.AuthResponse(null, saved.getId(), saved.getEmail(), saved.getFullName(),
				saved.getRole().name(), buildOtpSentMessage(saved));
	}

	public AuthDtos.AuthResponse registerAdmin(AuthDtos.RegisterRequest req) {
		if (userRepository.existsByEmail(req.getEmail()))
			throw new RuntimeException("Email already registered");
		if (userRepository.existsByMobileNumber(req.getMobileNumber()))
			throw new RuntimeException("Mobile already registered");

		User u = new User();
		u.setFullName(req.getFullName());
		u.setEmail(req.getEmail());
		u.setPassword(passwordEncoder.encode(req.getPassword()));
		u.setMobileNumber(req.getMobileNumber());
		u.setRole(User.Role.ROLE_ADMIN);
		u.setEnabled(true);
		User saved = userRepository.save(u);
		String token = jwtUtil.generateToken(userDetailsService.loadUserByUsername(saved.getEmail()));
		log.info("Registered admin: {}", saved.getEmail());
		return new AuthDtos.AuthResponse(token, saved.getId(), saved.getEmail(), saved.getFullName(),
				saved.getRole().name(), "Admin registered successfully");
	}

	public AuthDtos.AuthResponse registerFirstAdmin(AuthDtos.RegisterRequest req) {
		long adminCount = userRepository.countByRole(User.Role.ROLE_ADMIN);
		if (adminCount > 0)
			throw new RuntimeException("An admin already exists. Use /register-admin with ADMIN JWT.");
		if (userRepository.existsByEmail(req.getEmail()))
			throw new RuntimeException("Email already registered");
		if (userRepository.existsByMobileNumber(req.getMobileNumber()))
			throw new RuntimeException("Mobile already registered");

		User u = new User();
		u.setFullName(req.getFullName());
		u.setEmail(req.getEmail());
		u.setPassword(passwordEncoder.encode(req.getPassword()));
		u.setMobileNumber(req.getMobileNumber());
		u.setRole(User.Role.ROLE_ADMIN);
		u.setEnabled(true);
		User saved = userRepository.save(u);
		String token = jwtUtil.generateToken(userDetailsService.loadUserByUsername(saved.getEmail()));
		log.info("First admin created: {}", saved.getEmail());
		return new AuthDtos.AuthResponse(token, saved.getId(), saved.getEmail(), saved.getFullName(),
				saved.getRole().name(), "First admin created successfully");
	}

	public AuthDtos.AuthResponse login(AuthDtos.LoginRequest req) {
		User u = userRepository.findByEmail(req.getEmail()).orElseThrow(() -> new RuntimeException("User not found"));
		if (!u.isEnabled()) {
			throw new IllegalArgumentException("Email is not verified. Please verify OTP before login.");
		}
		authenticationManager.authenticate(new UsernamePasswordAuthenticationToken(req.getEmail(), req.getPassword()));
		String token = jwtUtil.generateToken(userDetailsService.loadUserByUsername(u.getEmail()));
		log.info("Login: {}", u.getEmail());
		return new AuthDtos.AuthResponse(token, u.getId(), u.getEmail(), u.getFullName(), u.getRole().name(),
				"Login successful");
	}

	public AuthDtos.AuthResponse verifyEmailOtp(AuthDtos.VerifyEmailOtpRequest req) {
		User u = userRepository.findByEmail(req.getEmail()).orElseThrow(() -> new RuntimeException("User not found"));

		if (u.isEnabled()) {
			return authenticatedResponse(u, "Account is already verified");
		}
		OtpClient.requireOk(otpClient.verify(u.getMobileNumber(), "SIGNUP", req.getOtp()));

		u.setEnabled(true);
		u.setOtpCode(null);
		u.setOtpExpiryAt(null);
		User saved = userRepository.save(u);
		log.info("Verified account: {}", saved.getEmail());
		return authenticatedResponse(saved, "Email verified successfully");
	}

	public String resendEmailOtp(AuthDtos.ResendEmailOtpRequest req) {
		User u = findUserForOtp(req);
		if (u.isEnabled()) {
			return "Account is already verified. Please login.";
		}

		User saved = u;
		otpClient.issue(saved.getMobileNumber(), "SIGNUP");
		log.info("Resent account verification OTP to {}", saved.getEmail());
		return buildOtpSentMessage(saved);
	}

	public AuthDtos.AuthResponse googleLogin(AuthDtos.GoogleLoginRequest req) {
		User u = userRepository.findByEmail(req.getEmail()).orElse(null);
		if (u == null) {
			// Register user if not exists
			u = new User();
			u.setFullName(req.getName());
			u.setEmail(req.getEmail());
			u.setPassword(passwordEncoder.encode("GOOGLE_LOGIN_NOPASS"));
			u.setMobileNumber(generateGoogleLoginMobile(req.getEmail()));
			u.setRole(User.Role.ROLE_USER);
			u.setEnabled(true);
			u.setOtpCode(null);
			u.setOtpExpiryAt(null);
			u = userRepository.save(u);
			log.info("Registered new user via Google: {}", u.getEmail());
		} else if (!u.isEnabled()) {
			throw new RuntimeException("Account is disabled. Contact admin.");
		}

		String token = jwtUtil.generateToken(userDetailsService.loadUserByUsername(u.getEmail()));
		log.info("Google Login: {}", u.getEmail());
		return new AuthDtos.AuthResponse(token, u.getId(), u.getEmail(), u.getFullName(), u.getRole().name(),
				"Google login successful");
	}

	private User findUserForOtp(AuthDtos.ResendEmailOtpRequest req) {
		if (req.getEmail() != null && !req.getEmail().isBlank()) {
			return userRepository.findByEmail(req.getEmail()).orElseThrow(() -> new RuntimeException("User not found"));
		}
		if (req.getMobileNumber() != null && !req.getMobileNumber().isBlank()) {
			return userRepository.findByMobileNumber(req.getMobileNumber())
					.orElseThrow(() -> new RuntimeException("Mobile number not registered in OmniCharge"));
		}
		throw new RuntimeException("Email or mobile number is required");
	}

	private String buildOtpSentMessage(User user) {
		return otpClient.portalMessage("Verification OTP generated");
	}

	private String maskEmail(String email) {
		if (email == null || !email.contains("@")) {
			return "your email";
		}
		String[] parts = email.split("@", 2);
		String name = parts[0];
		String visible = name.length() <= 2 ? name.substring(0, 1) : name.substring(0, 2);
		return visible + "***@" + parts[1];
	}

	private AuthDtos.AuthResponse authenticatedResponse(User user, String message) {
		String token = jwtUtil.generateToken(userDetailsService.loadUserByUsername(user.getEmail()));
		return new AuthDtos.AuthResponse(token, user.getId(), user.getEmail(), user.getFullName(),
				user.getRole().name(), message);
	}

	public AuthDtos.UserProfileResponse getProfileFromToken(String token) {
		String email = jwtUtil.extractUsername(token);
		return getProfile(email);
	}

	public AuthDtos.UserProfileResponse getProfile(String email) {
		User u = userRepository.findByEmail(email).orElseThrow(() -> new RuntimeException("User not found"));
		return new AuthDtos.UserProfileResponse(u.getId(), u.getFullName(), u.getEmail(), u.getMobileNumber(),
				u.getRole().name(), u.isEnabled(), u.getCreatedAt() != null ? u.getCreatedAt().toString() : "");
	}

	public AuthDtos.UserProfileResponse updateProfile(String email, AuthDtos.UpdateProfileRequest req) {
		User u = userRepository.findByEmail(email).orElseThrow(() -> new RuntimeException("User not found"));
		if (req.getFullName() != null && !req.getFullName().isBlank())
			u.setFullName(req.getFullName());
		if (req.getMobileNumber() != null && !req.getMobileNumber().isBlank()) {
			if (userRepository.existsByMobileNumber(req.getMobileNumber())
					&& !u.getMobileNumber().equals(req.getMobileNumber()))
				throw new RuntimeException("Mobile number already in use");
			u.setMobileNumber(req.getMobileNumber());
		}
		User saved = userRepository.save(u);
		log.info("Profile updated for: {}", email);
		return new AuthDtos.UserProfileResponse(saved.getId(), saved.getFullName(), saved.getEmail(),
				saved.getMobileNumber(), saved.getRole().name(), saved.isEnabled(),
				saved.getCreatedAt() != null ? saved.getCreatedAt().toString() : "");
	}

	public String forgotPassword(AuthDtos.ForgotPasswordRequest req) {
		User u = userRepository.findByEmail(req.getEmail())
				.orElseThrow(() -> new RuntimeException("No account found with email: " + req.getEmail()));
		String resetToken = jwtUtil.generateToken(userDetailsService.loadUserByUsername(u.getEmail()));
		log.info("Password reset requested for: {}", u.getEmail());
		return resetToken;
	}

	public String resetPassword(AuthDtos.ResetPasswordRequest req) {
		if (!req.getNewPassword().equals(req.getConfirmPassword()))
			throw new RuntimeException("Passwords do not match");
		User u = userRepository.findByEmail(req.getEmail()).orElseThrow(() -> new RuntimeException("User not found"));
		u.setPassword(passwordEncoder.encode(req.getNewPassword()));
		userRepository.save(u);
		log.info("Password reset for: {}", u.getEmail());
		return "Password updated successfully";
	}

	public String updatePassword(String email, AuthDtos.UpdatePasswordRequest req) {
		User u = userRepository.findByEmail(email).orElseThrow(() -> new RuntimeException("User not found"));
		if (!passwordEncoder.matches(req.getCurrentPassword(), u.getPassword()))
			throw new RuntimeException("Current password is incorrect");
		u.setPassword(passwordEncoder.encode(req.getNewPassword()));
		userRepository.save(u);
		log.info("Password updated for: {}", email);
		return "Password updated successfully";
	}

	// Admin operations

	public com.lpu.user_service.dto.PaginatedResponse<AuthDtos.UserProfileResponse> getAllUsers(int page, int size,
			String sortBy, String dir) {
		org.springframework.data.domain.Sort sort = dir.equalsIgnoreCase("desc")
				? org.springframework.data.domain.Sort.by(sortBy).descending()
				: org.springframework.data.domain.Sort.by(sortBy).ascending();
		org.springframework.data.domain.Pageable pageable = org.springframework.data.domain.PageRequest.of(page, size,
				sort);
		org.springframework.data.domain.Page<User> userPage = userRepository.findAll(pageable);

		java.util.List<AuthDtos.UserProfileResponse> content = userPage.getContent().stream()
				.map(u -> new AuthDtos.UserProfileResponse(u.getId(), u.getFullName(), u.getEmail(),
						u.getMobileNumber(), u.getRole().name(), u.isEnabled(),
						u.getCreatedAt() != null ? u.getCreatedAt().toString() : ""))
				.toList();

		return new com.lpu.user_service.dto.PaginatedResponse<>(content, userPage.getNumber(), userPage.getSize(),
				userPage.getTotalElements(), userPage.getTotalPages(), userPage.isLast());
	}

	public AuthDtos.UserProfileResponse getUserById(Long id) {
		User u = userRepository.findById(id).orElseThrow(() -> new RuntimeException("User not found with id: " + id));
		return new AuthDtos.UserProfileResponse(u.getId(), u.getFullName(), u.getEmail(), u.getMobileNumber(),
				u.getRole().name(), u.isEnabled(), u.getCreatedAt() != null ? u.getCreatedAt().toString() : "");
	}

	public String deleteUser(Long id) {
		User u = userRepository.findById(id).orElseThrow(() -> new RuntimeException("User not found with id: " + id));
		userRepository.delete(u);
		log.info("User deleted. ID: {}", id);
		return "User deleted successfully";
	}

	public AuthDtos.UserProfileResponse toggleUserStatus(Long id) {
		User u = userRepository.findById(id).orElseThrow(() -> new RuntimeException("User not found with id: " + id));
		u.setEnabled(!u.isEnabled());
		User saved = userRepository.save(u);
		log.info("User {} status toggled to: {}", id, saved.isEnabled());
		return new AuthDtos.UserProfileResponse(saved.getId(), saved.getFullName(), saved.getEmail(),
				saved.getMobileNumber(), saved.getRole().name(), saved.isEnabled(),
				saved.getCreatedAt() != null ? saved.getCreatedAt().toString() : "");
	}

	public long getUserCount() {
		return userRepository.count();
	}

	private String generateGoogleLoginMobile(String email) {
		String normalizedEmail = email == null ? "google-user" : email.trim().toLowerCase();

		for (int attempt = 0; attempt < 100; attempt++) {
			int suffix = Math.floorMod(Objects.hash(normalizedEmail, attempt), 1_000_000_000);
			String candidate = String.format("9%09d", suffix);
			if (!userRepository.existsByMobileNumber(candidate)) {
				return candidate;
			}
		}

		throw new RuntimeException("Unable to create a unique mobile placeholder for Google login");
	}

	public com.lpu.user_service.dto.PaginatedResponse<AuthDtos.UserProfileResponse> searchByEmail(String keyword,
			int page, int size, String sortBy, String dir) {
		org.springframework.data.domain.Sort sort = dir.equalsIgnoreCase("desc")
				? org.springframework.data.domain.Sort.by(sortBy).descending()
				: org.springframework.data.domain.Sort.by(sortBy).ascending();
		org.springframework.data.domain.Pageable pageable = org.springframework.data.domain.PageRequest.of(page, size,
				sort);
		org.springframework.data.domain.Page<User> userPage = userRepository.findByEmailContainingIgnoreCase(keyword,
				pageable);

		java.util.List<AuthDtos.UserProfileResponse> content = userPage.getContent().stream()
				.map(u -> new AuthDtos.UserProfileResponse(u.getId(), u.getFullName(), u.getEmail(),
						u.getMobileNumber(), u.getRole().name(), u.isEnabled(),
						u.getCreatedAt() != null ? u.getCreatedAt().toString() : ""))
				.toList();

		return new com.lpu.user_service.dto.PaginatedResponse<>(content, userPage.getNumber(), userPage.getSize(),
				userPage.getTotalElements(), userPage.getTotalPages(), userPage.isLast());
	}
}
