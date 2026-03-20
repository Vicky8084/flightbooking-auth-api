package auth_api.auth_api.client;

import auth_api.auth_api.dto.response.UserResponse;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

@FeignClient(name = "db-api", url = "${db.api.url}")
public interface DbApiClient {

    @GetMapping("/users/email/{email}")
    UserResponse getUserByEmail(@PathVariable("email") String email);

    @GetMapping("/users/{id}")
    UserResponse getUserById(@PathVariable("id") Long id);

    @PutMapping("/users/{userId}/password")
    Void updatePassword(@PathVariable("userId") Long userId, @RequestParam("password") String password);
}