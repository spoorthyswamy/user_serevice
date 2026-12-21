package com.lpu.user_service.repository;

import com.lpu.user_service.entity.OtpRecord;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.LocalDateTime;
import java.util.Optional;

public interface OtpRecordRepository extends JpaRepository<OtpRecord, Long> {
    Optional<OtpRecord> findFirstByMobileNumberOrderByCreatedAtDesc(String mobileNumber);
    void deleteByCreatedAtBefore(LocalDateTime expiryTime);
}
