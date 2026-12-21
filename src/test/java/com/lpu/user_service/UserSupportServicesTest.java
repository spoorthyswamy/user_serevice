package com.lpu.user_service;

import com.lpu.user_service.dto.AuthDtos;
import com.lpu.user_service.entity.User;
import com.lpu.user_service.repository.UserRepository;
import com.lpu.user_service.security.JwtUtil;
import com.lpu.user_service.security.UserDetailsServiceImpl;
import com.lpu.user_service.service.ConsoleSmsService;
import com.lpu.user_service.service.EmailOtpService;
import com.lpu.user_service.service.OtpClient;
import com.lpu.user_service.service.OtpService;
import com.lpu.user_service.validation.AllowedEmailDomain;
import com.lpu.user_service.validation.AllowedEmailDomainValidator;
import jakarta.validation.ConstraintValidatorContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class UserSupportServicesTest {

	@Mock
	private UserRepository userRepository;
	@Mock
	private OtpClient otpClient;
	@Mock
	private EmailOtpService emailOtpService;
	@Mock
	private JwtUtil jwtUtil;
	@Mock
	private UserDetailsServiceImpl userDetailsService;
	@Mock
	private JavaMailSender mailSender;

	private User user;

	@BeforeEach
	void setUp() {
		user = new User();
		user.setId(7L);
		user.setEmail("tester@gmail.com");
		user.setFullName("Tester");
		user.setMobileNumber("9876543210");
		user.setRole(User.Role.ROLE_USER);
		user.setEnabled(true);
		user.setOtpCode("654321");
	}

	@Test
	void generateAndSendOtp_issuesLoginOtpAndReturnsPortalMessage() {
		OtpService service = otpService();
		when(userRepository.findByMobileNumber("9876543210")).thenReturn(Optional.of(user));
		when(otpClient.portalMessage(anyString())).thenReturn("portal message");

		String message = service.generateAndSendOtp("9876543210");

		verify(otpClient).issue("9876543210", "LOGIN");
		assertEquals("portal message", message);
	}

	@Test
	void generateAndSendOtp_rejectsUnknownOrDisabledUser() {
		OtpService service = otpService();
		when(userRepository.findByMobileNumber("000")).thenReturn(Optional.empty());
		assertThrows(RuntimeException.class, () -> service.generateAndSendOtp("000"));

		user.setEnabled(false);
		when(userRepository.findByMobileNumber("9876543210")).thenReturn(Optional.of(user));
		assertThrows(RuntimeException.class, () -> service.generateAndSendOtp("9876543210"));
		verify(otpClient, never()).issue(anyString(), anyString());
	}

	@Test
	void verifyOtp_successReturnsToken() {
		OtpService service = otpService();
		UserDetails details = new org.springframework.security.core.userdetails.User(user.getEmail(), "password",
				List.of(new SimpleGrantedAuthority("ROLE_USER")));

		when(userRepository.findByMobileNumber("9876543210")).thenReturn(Optional.of(user));
		when(otpClient.verify("9876543210", "LOGIN", "123456")).thenReturn("OK");
		when(userDetailsService.loadUserByUsername(user.getEmail())).thenReturn(details);
		when(jwtUtil.generateToken(details)).thenReturn("jwt-token");

		AuthDtos.AuthResponse response = service.verifyOtp("9876543210", "123456");

		assertEquals("jwt-token", response.getToken());
		assertEquals(user.getEmail(), response.getEmail());
	}

	@Test
	void verifyOtp_rejectsInvalidExpiredOrMissingOtp() {
		OtpService service = otpService();
		when(userRepository.findByMobileNumber("9876543210")).thenReturn(Optional.of(user));

		for (String reason : List.of("INVALID", "EXPIRED", "NOT_FOUND", "TOO_MANY_ATTEMPTS")) {
			when(otpClient.verify("9876543210", "LOGIN", "000000")).thenReturn(reason);
			assertThrows(RuntimeException.class, () -> service.verifyOtp("9876543210", "000000"));
		}
		verify(jwtUtil, never()).generateToken(any());
	}

	@Test
	void verifyOtp_rejectsUnknownMobile() {
		OtpService service = otpService();
		when(userRepository.findByMobileNumber("000")).thenReturn(Optional.empty());
		assertThrows(RuntimeException.class, () -> service.verifyOtp("000", "123456"));
	}

	@Test
	void emailOtpService_sendsVerificationAndLoginEmailsWhenConfigured() {
		EmailOtpService service = emailOtpService("prod", "noreply@omnicharge.com");

		service.sendAccountVerificationOtp(user);
		service.sendLoginOtp(user, "111222");

		ArgumentCaptor<SimpleMailMessage> captor = ArgumentCaptor.forClass(SimpleMailMessage.class);
		verify(mailSender, times(2)).send(captor.capture());
		assertEquals("Verify your OmniCharge account", captor.getAllValues().get(0).getSubject());
		assertTrue(captor.getAllValues().get(0).getText().contains("654321"));
		assertEquals("Your OmniCharge login OTP", captor.getAllValues().get(1).getSubject());
		assertTrue(captor.getAllValues().get(1).getText().contains("111222"));
	}

	@Test
	void emailOtpService_skipsOrSwallowsMailFailures() {
		EmailOtpService missingUsername = emailOtpService("prod", "");
		missingUsername.sendLoginOtp(user, "111222");
		verifyNoInteractions(mailSender);

		EmailOtpService configured = emailOtpService("prod", "noreply@omnicharge.com");
		doThrow(new RuntimeException("smtp down")).when(mailSender).send(any(SimpleMailMessage.class));
		assertDoesNotThrow(() -> configured.sendAccountVerificationOtp(user));
	}

	@Test
	void emailOtpService_exposesOtpOnlyOutsideConfiguredProdMail() {
		assertTrue(emailOtpService("dev", "noreply@omnicharge.com").shouldExposeOtpInResponse());
		assertTrue(emailOtpService("prod", "").shouldExposeOtpInResponse());
		assertFalse(emailOtpService("prod", "noreply@omnicharge.com").shouldExposeOtpInResponse());
	}

	@Test
	void allowedEmailDomainValidator_acceptsAllowedDomainsAndRejectsOthers() {
		AllowedEmailDomainValidator validator = new AllowedEmailDomainValidator();
		AllowedEmailDomain annotation = mock(AllowedEmailDomain.class);
		when(annotation.allowedDomains()).thenReturn(new String[] { "gmail.com", "omnicharge.com" });
		validator.initialize(annotation);

		assertTrue(validator.isValid(null, null));
		assertTrue(validator.isValid("   ", null));
		assertTrue(validator.isValid("USER@GMAIL.COM", null));
		assertFalse(validator.isValid("missing-at", null));
		assertFalse(validator.isValid("user@example.com", violationContext()));
	}

	@Test
	void consoleSmsService_logsWithoutThrowing() {
		assertDoesNotThrow(() -> new ConsoleSmsService().sendSms("9876543210", "hello"));
	}

	private OtpService otpService() {
		return new OtpService(userRepository, otpClient, jwtUtil, userDetailsService);
	}

	private EmailOtpService emailOtpService(String profile, String username) {
		EmailOtpService service = new EmailOtpService(mailSender);
		ReflectionTestUtils.setField(service, "activeProfile", profile);
		ReflectionTestUtils.setField(service, "mailUsername", username);
		return service;
	}

	private ConstraintValidatorContext violationContext() {
		ConstraintValidatorContext context = mock(ConstraintValidatorContext.class);
		ConstraintValidatorContext.ConstraintViolationBuilder builder = mock(
				ConstraintValidatorContext.ConstraintViolationBuilder.class);
		when(context.buildConstraintViolationWithTemplate(anyString())).thenReturn(builder);
		when(builder.addConstraintViolation()).thenReturn(context);
		return context;
	}
}
