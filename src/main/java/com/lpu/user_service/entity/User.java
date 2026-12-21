package com.lpu.user_service.entity;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;
import java.time.LocalDateTime;

@Data
@NoArgsConstructor
@Entity
@Table(name = "users")
public class User {
	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;
	@Column(nullable = false, unique = true, length = 100)
	private String email;
	@Column(nullable = false)
	private String password;
	@Column(nullable = false, length = 100)
	private String fullName;
	@Column(nullable = false, unique = true, length = 15)
	private String mobileNumber;
	@Enumerated(EnumType.STRING)
	@Column(nullable = false)
	private Role role;
	@Column(nullable = false)
	private boolean enabled;
	@Column(length = 6)
	private String otpCode;
	private LocalDateTime otpExpiryAt;
	@CreationTimestamp
	@Column(updatable = false)
	private LocalDateTime createdAt;
	@UpdateTimestamp
	private LocalDateTime updatedAt;

	public enum Role {
		ROLE_USER, ROLE_ADMIN
	}
}
