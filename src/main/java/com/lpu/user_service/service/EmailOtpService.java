package com.lpu.user_service.service;

import com.lpu.user_service.entity.User;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

@Service
@Slf4j
@RequiredArgsConstructor
public class EmailOtpService {

    private final JavaMailSender mailSender;

    @Value("${spring.mail.username:}")
    private String mailUsername;

    @Value("${spring.profiles.active:dev}")
    private String activeProfile;

    @Async
    public void sendAccountVerificationOtp(User user) {
        sendOtpEmail(
                user.getEmail(),
                "Verify your OmniCharge account",
                "Your OmniCharge account verification OTP is " + user.getOtpCode()
                        + ". It is valid for 10 minutes. Do not share this code.",
                "account verification"
        );
    }

    @Async
    public void sendLoginOtp(User user, String otp) {
        sendOtpEmail(
                user.getEmail(),
                "Your OmniCharge login OTP",
                "Your OmniCharge login OTP is " + otp
                        + ". It is valid for 5 minutes. Do not share this code.",
                "login"
        );
    }

    private void sendOtpEmail(String to, String subject, String text, String purpose) {
        if (mailUsername == null || mailUsername.isBlank()) {
            log.warn("SMTP username is not configured. {} OTP email for {} was not sent.", purpose, to);
            return;
        }

        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setTo(to);
            message.setSubject(subject);
            message.setText(text);
            mailSender.send(message);
            log.info("{} OTP email sent to {}", purpose, to);
        } catch (Exception ex) {
            log.error("Failed to send {} OTP email to {}: {}", purpose, to, ex.getMessage());
        }
    }

    public boolean shouldExposeOtpInResponse() {
        return !"prod".equalsIgnoreCase(activeProfile) || mailUsername == null || mailUsername.isBlank();
    }
}
