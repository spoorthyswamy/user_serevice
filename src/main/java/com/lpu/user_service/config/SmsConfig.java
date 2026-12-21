package com.lpu.user_service.config;

import com.lpu.user_service.service.ConsoleSmsService;
import com.lpu.user_service.service.SmsService;
import com.lpu.user_service.service.TwilioSmsService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
@Slf4j
public class SmsConfig {

    @Value("${twilio.account-sid:}")
    private String accountSid;

    @Value("${twilio.auth-token:}")
    private String authToken;

    @Value("${twilio.phone-number:}")
    private String fromNumber;

    @Value("${spring.profiles.active:dev}")
    private String activeProfile;

    @Bean
    public SmsService smsService() {
        if ("prod".equalsIgnoreCase(activeProfile)) {
            if (accountSid.isEmpty() || authToken.isEmpty() || fromNumber.isEmpty()) {
                log.warn("Twilio credentials missing in prod profile! Falling back to ConsoleSmsService.");
                return new ConsoleSmsService();
            }
            log.info("Configuring TwilioSmsService for PROD profile.");
            return new TwilioSmsService(accountSid, authToken, fromNumber);
        } else {
            log.info("Configuring ConsoleSmsService for {} profile.", activeProfile);
            return new ConsoleSmsService();
        }
    }
}
