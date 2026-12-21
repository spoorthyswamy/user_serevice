package com.lpu.user_service.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;
import java.lang.annotation.*;

/**
 * Custom constraint that restricts email addresses to approved domains.
 * See {@link #allowedDomains()} for the list.
 */
@Documented
@Constraint(validatedBy = AllowedEmailDomainValidator.class)
@Target({ ElementType.FIELD, ElementType.PARAMETER })
@Retention(RetentionPolicy.RUNTIME)
public @interface AllowedEmailDomain {

	String message() default "Email must be from an allowed domain";

	Class<?>[] groups() default {};

	Class<? extends Payload>[] payload() default {};

	/** Override the permitted domains if needed. */
	String[] allowedDomains() default { "gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "omnicharge.com",
			"nomiso.io" };
}
