package com.lpu.user_service.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

/**
 * Validates that an email address belongs to one of the allowed domains.
 * Null/blank values are intentionally skipped here — use @NotBlank separately.
 */
public class AllowedEmailDomainValidator implements ConstraintValidator<AllowedEmailDomain, String> {

	private String[] allowedDomains;

	@Override
	public void initialize(AllowedEmailDomain annotation) {
		this.allowedDomains = annotation.allowedDomains();
	}

	@Override
	public boolean isValid(String email, ConstraintValidatorContext context) {
		// Let @NotBlank / @Email handle null or syntactically invalid emails
		if (email == null || email.isBlank()) {
			return true;
		}

		int atIndex = email.lastIndexOf('@');
		if (atIndex < 0) {
			return false; // malformed — @Email will already catch this
		}

		String domain = email.substring(atIndex + 1).toLowerCase();
		for (String allowed : allowedDomains) {
			if (domain.equals(allowed.toLowerCase())) {
				return true;
			}
		}

		// Build a helpful dynamic message listing the rejected domain
		context.disableDefaultConstraintViolation();
		context.buildConstraintViolationWithTemplate("Email domain '@" + domain + "' is not allowed. "
				+ "Accepted domains: @" + String.join(", @", allowedDomains))
				.addConstraintViolation();

		return false;
	}
}
