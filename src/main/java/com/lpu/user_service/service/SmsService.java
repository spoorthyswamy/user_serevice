package com.lpu.user_service.service;

public interface SmsService {
    void sendSms(String mobileNumber, String message);
}
