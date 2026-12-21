package com.lpu.user_service.exception;

import com.lpu.user_service.dto.ApiResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.validation.FieldError;
import org.springframework.validation.ObjectError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;

@RestControllerAdvice
public class GlobalExceptionHandler {

	/**
	 * Handles @Valid failures — both field-level and class-level constraint
	 * violations. Returns HTTP 400 with a map of { fieldName -> errorMessage }.
	 * Class-level violations (e.g. cross-field constraints) use the object name as
	 * key.
	 */
	@ExceptionHandler(MethodArgumentNotValidException.class)
	public ResponseEntity<ApiResponse<Map<String, String>>> handleValidation(MethodArgumentNotValidException ex) {

		Map<String, String> errors = new LinkedHashMap<>();

		// Field-level violations (e.g. @NotBlank, @Email, @AllowedEmailDomain)
		for (FieldError e : ex.getBindingResult().getFieldErrors()) {
			errors.put(e.getField(), e.getDefaultMessage());
		}

		// Class-level / global violations (e.g. cross-field constraints)
		for (ObjectError e : ex.getBindingResult().getGlobalErrors()) {
			errors.put(e.getObjectName(), e.getDefaultMessage());
		}

		return ResponseEntity.badRequest().body(new ApiResponse<>(false, "Validation failed", errors));
	}

	@ExceptionHandler(BadCredentialsException.class)
	public ResponseEntity<ApiResponse<Object>> handleBadCreds(BadCredentialsException ex) {
		return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(ApiResponse.error("Invalid email or password"));
	}

	@ExceptionHandler(RuntimeException.class)
	public ResponseEntity<ApiResponse<Object>> handleRuntime(RuntimeException ex) {
		return ResponseEntity.badRequest().body(ApiResponse.error(ex.getMessage()));
	}

	@ExceptionHandler({ org.springframework.dao.CannotAcquireLockException.class,
			org.springframework.dao.PessimisticLockingFailureException.class })
	public ResponseEntity<ApiResponse<Object>> handleDeadlockException(org.springframework.dao.DataAccessException ex) {
		return ResponseEntity.status(HttpStatus.CONFLICT)
				.body(ApiResponse.error("Transaction deadlock or lock timeout detected. Please retry."));
	}

	@ExceptionHandler(Exception.class)
	public ResponseEntity<ApiResponse<Object>> handleGeneral(Exception ex) {
		return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
				.body(ApiResponse.error("Something went wrong: " + ex.getMessage()));
	}
}
