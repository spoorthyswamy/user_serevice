package com.lpu.user_service.aspect;

import lombok.extern.slf4j.Slf4j;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.stereotype.Component;

@Aspect
@Component
@Slf4j
public class AuditAspect {

    @Around("execution(public * com.lpu.user_service.service..*(..))")
    public Object logAuditActivity(ProceedingJoinPoint joinPoint) throws Throwable {
        long startTime = System.currentTimeMillis();
        String methodName = joinPoint.getSignature().getName();
        String className = joinPoint.getTarget().getClass().getSimpleName();
        try {
            Object result = joinPoint.proceed();
            long timeTaken = System.currentTimeMillis() - startTime;
            log.info("AUDIT | service={} | method={} | status=SUCCESS | duration={}ms", className, methodName, timeTaken);
            return result;
        } catch (Throwable e) {
            long timeTaken = System.currentTimeMillis() - startTime;
            log.error("AUDIT | service={} | method={} | status=FAILURE | duration={}ms | error={}", className, methodName, timeTaken, e.getMessage());
            throw e;
        }
    }
}
