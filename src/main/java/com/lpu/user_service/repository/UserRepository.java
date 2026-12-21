package com.lpu.user_service.repository;

import com.lpu.user_service.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {

	Optional<User> findByEmail(String email);

	Optional<User> findByMobileNumber(String mobileNumber);

	boolean existsByEmail(String email);

	boolean existsByMobileNumber(String mobileNumber);

	long countByRole(User.Role role);

	org.springframework.data.domain.Page<User> findByEmailContainingIgnoreCase(String keyword,
			org.springframework.data.domain.Pageable pageable);
}
