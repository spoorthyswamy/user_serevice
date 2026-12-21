package com.lpu.user_service.service;

import com.twilio.Twilio;
import com.twilio.rest.api.v2010.account.Message;
import com.twilio.type.PhoneNumber;
import lombok.extern.slf4j.Slf4j;

@Slf4j
public class TwilioSmsService implements SmsService {

	private final String fromNumber;

	public TwilioSmsService(String accountSid, String authToken, String fromNumber) {
		this.fromNumber = fromNumber;
		Twilio.init(accountSid, authToken);
		log.info("Twilio SDK initialized with fromNumber: {}", fromNumber);
	}

	@Override
	public void sendSms(String mobileNumber, String message) {
		try {
			String toUrl = mobileNumber.startsWith("+") ? mobileNumber : "+91" + mobileNumber;
			Message twilioMessage = Message.creator(new PhoneNumber(toUrl), new PhoneNumber(fromNumber), message)
					.create();
			log.info("Twilio SMS sent to {} with SID {}", mobileNumber, twilioMessage.getSid());
		} catch (Exception e) {
			log.error("Failed to send Twilio SMS to {}: {}", mobileNumber, e.getMessage());
		}
	}
}
