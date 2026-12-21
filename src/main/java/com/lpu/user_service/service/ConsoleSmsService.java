package com.lpu.user_service.service;

import lombok.extern.slf4j.Slf4j;

@Slf4j
public class ConsoleSmsService implements SmsService {
    @Override
    public void sendSms(String mobileNumber, String message) {
        log.info("============== DEV SMS ==============");
        log.info("To: {}", mobileNumber);
        log.info("Message: {}", message);
        log.info("=====================================");
    }
}
