package auth_api.auth_api.client;

import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;

import java.util.Map;

@FeignClient(name = "notification-api", url = "${notification.api.url:http://localhost:8084}")
public interface NotificationApiClient {

    @PostMapping("/api/notify/otp/generate")
    Map<String, Object> generateOtp(@RequestBody Map<String, Object> otpRequest);

    @PostMapping("/api/notify/otp/verify")
    Map<String, Object> verifyOtp(@RequestBody Map<String, Object> verifyRequest);
}